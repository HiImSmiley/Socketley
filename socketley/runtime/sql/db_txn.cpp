#include "db_txn.h"

#include "db_pages.h"
#include "db_slice.h"
#include "db_ssi.h"

#include <algorithm>

#include <fcntl.h>
#include <unistd.h>

#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

std::string standby_hint(const std::string& leader)
{
    return "This node follows its database's leader" + (leader.empty() ? std::string(", and none is known now") : ", " + leader) +
           "; connect there for writes, or with target_session_attrs=read-write.";
}

namespace
{

db_error err_of(std::string state, std::string message) { return db_error{std::move(state), std::move(message)}; }

bool lower_equals(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        const char c = a[i] >= 'A' && a[i] <= 'Z' ? static_cast<char>(a[i] | 0x20) : a[i];
        if (c != b[i])
            return false;
    }
    return true;
}

}   // namespace

bool isolation_of(std::string_view name, isolation& out, db_error& err)
{
    // Postgres takes the names with blanks or underscores between their words, in any case.
    std::string n;
    for (const char c : name)
        n += c == '_' || c == '-' ? ' ' : c;
    if (lower_equals(n, "read committed") || lower_equals(n, "read uncommitted") || lower_equals(n, "default"))
    {
        out = isolation::read_committed;
        return true;
    }
    if (lower_equals(n, "repeatable read"))
    {
        out = isolation::repeatable_read;
        return true;
    }
    if (lower_equals(n, "serializable"))
    {
        out = isolation::serializable;
        return true;
    }
    err = err_of("22023", "invalid value for parameter \"transaction_isolation\": \"" + std::string(name) + "\"");
    return false;
}

// ── manager ─────────────────────────────────────────────────────────────────

txn_manager::~txn_manager() = default;

void txn_manager::release_serializable()
{
    if (!m_ssi->any())
        return;
    uint64_t oldest = UINT64_MAX;
    for (const auto& [id, t] : m_live)
        if (const uint64_t ts = t->snapshot_ts())
            oldest = std::min(oldest, ts);
    m_ssi->release(oldest == UINT64_MAX ? m_store.latest().at().commit_ts : oldest);
}

txn_manager::txn_manager(store& s, lock_manager& l, options o)
    : m_store(s), m_locks(l), m_opt(std::move(o)), m_ssi(std::make_unique<ssi>())
{
    m_locks.set_spilled([this](uint32_t t, std::string_view key, uint64_t& owner, uint8_t& mode, uint32_t& level) {
        return spilled_lock(t, key, owner, mode, level);
    });
}

bool txn_manager::spilled_lock(tree_id t, std::string_view key, uint64_t& owner, uint8_t& mode, uint32_t& level)
{
    // The lock goes back into the table: the directory no longer answers for it.
    const auto take = [&](spilled_tree& st) {
        for (auto& d : st.dirs)
            if (const size_t i = d.find(key); i < d.size() && (d.flag(i) >> 2) != 0)
            {
                mode = static_cast<uint8_t>((d.flag(i) >> 2) - 1);
                d.flag(i) &= 3;
                return true;
            }
        return false;
    };
    for (txn* x : m_spilling)
        for (size_t l = 0; l < x->m_layers.size(); ++l)
            if (const auto sp = x->m_layers[l].spilled.find(t); sp != x->m_layers[l].spilled.end() && take(*sp->second))
            {
                owner = x->m_session;
                level = static_cast<uint32_t>(l);
                return true;
            }
    for (auto& [session, trees] : m_spill_held)
        for (const auto& st : trees)
            if (st->tree == t && take(*st))
            {
                owner = session;
                level = 0;
                return true;
            }
    return false;
}

std::vector<bool> spilled_tree::runs_between(std::string_view lo, std::string_view hi, bool hi_inclusive) const
{
    // Past this many entries the range is wide, and every run likely holds part of it.
    constexpr size_t most = 64;
    if (hi.empty())
        return {};
    std::vector<bool> in(runs.size(), false);
    size_t seen = 0;
    for (const dir& d : dirs)
        for (size_t i = d.lower_bound(lo); i < d.size(); ++i)
        {
            const std::string_view k = d.key(i);
            if (hi_inclusive ? k > hi : k >= hi)
                break;
            if (++seen > most)
                return {};
            if (kind_of(d.flag(i)) != lock_only)
                in[d.run_at(i)] = true;
        }
    return in;
}

size_t spilled_tree::dir::lower_bound(std::string_view k) const
{
    size_t lo = 0, hi = size();
    while (lo < hi)
    {
        const size_t mid = (lo + hi) / 2;
        if (key(mid) < k)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

size_t spilled_tree::dir::find(std::string_view k) const
{
    if (!size() || k < key(0) || k > key(size() - 1))
        return size();
    const size_t i = lower_bound(k);
    return i < size() && key(i) == k ? i : size();
}

bool spilled_tree::find(std::string_view k, size_t& d, size_t& i) const
{
    for (d = dirs.size(); d-- > 0;)
        if (i = dirs[d].find(k); i < dirs[d].size() && kind_of(dirs[d].flag(i)) != lock_only)
            return true;
    return false;
}

void spilled_tree::dir::push(std::string_view k, uint32_t r, uint8_t f)
{
    if (!(count & (block_entries - 1)))
    {
        if (!blocks.empty())
            blocks.back().keys.shrink_to_fit();
        block& b = blocks.emplace_back();
        b.ends.reserve(block_entries);
        b.run.reserve(block_entries);
        b.flags.reserve(block_entries);
    }
    block& b = blocks.back();
    b.keys += k;
    b.ends.push_back(static_cast<uint32_t>(b.keys.size()));
    b.run.push_back(r);
    b.flags.push_back(f);
    ++count;
}

void spilled_tree::dir::shift_runs(uint32_t by)
{
    for (block& b : blocks)
        for (uint32_t& r : b.run)
            r += by;
}

uint64_t spilled_tree::dir::bytes() const
{
    uint64_t n = 0;
    for (const block& b : blocks)
        n += b.keys.capacity() + b.ends.capacity() * 9;
    return n;
}

void spilled_tree::add(dir n)
{
    dirs.push_back(std::move(n));
    while (dirs.size() >= 2 && dirs[dirs.size() - 2].size() <= 2 * dirs.back().size() &&
           dirs[dirs.size() - 2].size() + dirs.back().size() <= max_merge)
    {
        dir& a = dirs[dirs.size() - 2];
        dir& b = dirs.back();
        dir m;
        // An input block passed is given back at once: the merge holds about its output, not twice its inputs.
        const auto pass = [](dir& d, size_t& i) {
            if (!(++i & (dir::block_entries - 1)))
                d.blocks[(i >> dir::block_bits) - 1] = dir::block{};
        };
        size_t x = 0, y = 0;
        if (a.size() && b.size() && a.key(a.size() - 1) < b.key(0))
        {
            // Apart, as ascending keys come: the newer entries follow the older ones, no key compared.
            while (y < b.size())
            {
                a.push(b.key(y), b.run_at(y), b.flag(y));
                pass(b, y);
            }
            dirs.pop_back();
            continue;
        }
        while (x < a.size() || y < b.size())
        {
            const int c = x == a.size() ? 1 : y == b.size() ? -1 : a.key(x).compare(b.key(y));
            if (c < 0)
            {
                m.push(a.key(x), a.run_at(x), a.flag(x));
                pass(a, x);
            }
            else if (c > 0)
            {
                m.push(b.key(y), b.run_at(y), b.flag(y));
                pass(b, y);
            }
            else
            {
                // The newer cell wins; a lock either one took out stays, the stronger mode.
                const bool newer = kind_of(b.flag(y)) != lock_only;
                const uint8_t f = static_cast<uint8_t>((newer ? kind_of(b.flag(y)) : kind_of(a.flag(x))) |
                                                       (std::max(a.flag(x) >> 2, b.flag(y) >> 2) << 2));
                m.push(b.key(y), newer ? b.run_at(y) : a.run_at(x), f);
                pass(a, x);
                pass(b, y);
            }
        }
        dirs.pop_back();
        dirs.back() = std::move(m);
    }
}

uint64_t spilled_tree::bytes() const
{
    uint64_t b = 128 * runs.size();
    for (const dir& d : dirs)
        b += d.bytes();
    return b;
}

void txn_manager::set_capture(bool on)
{
    m_capture = on;
    if (on)
        for (auto& [id, t] : m_live)
            t->m_capture |= !t->m_wrote;
}

bool txn_manager::captures_since(uint64_t before) const
{
    for (const auto& [id, t] : m_live)
        if (id >= before)
            break;
        else if (!t->m_capture)
            return false;
    return true;
}

std::shared_ptr<txn> txn_manager::begin(uint64_t session, const txn_options& o)
{
    auto t = std::make_shared<txn>(*this, m_next++, session, o);
    m_live[t->id()] = t.get();
    return t;
}

void txn_manager::tick()
{
    m_locks.expire(now());
    enforce_bound();
}

size_t txn_manager::snapshots_open() const
{
    size_t n = 0;
    for (const auto& [id, t] : m_live)
        n += t->m_snap.valid();
    return n;
}

void txn_manager::enforce_bound()
{
    while (m_store.retained_bytes() > m_store.retained_bound())
    {
        txn* oldest = nullptr;
        for (const auto& [id, t] : m_live)
            if (t->m_snap.valid() && (!oldest || t->m_snap.at().commit_ts < oldest->m_snap.at().commit_ts))
                oldest = t;
        if (!oldest)
            return;
        // A reader outside the transactions holding the oldest state as well: ending these would free nothing.
        const uint64_t ts = oldest->m_snap.at().commit_ts;
        size_t mine = 0;
        for (const auto& [id, t] : m_live)
            mine += t->m_snap.valid() && t->m_snap.at().commit_ts == ts;
        if (ts > m_store.oldest_snapshot_ts() || m_store.oldest_snapshot_pins() > mine)
            return;
        // A snapshot younger than min_snapshot_ms stays: ending the oldest at once under a fast writer would let
        // no statement longer than a few commits finish.
        if (now() - oldest->m_snap_ms < min_snapshot_ms)
            return;
        oldest->end_snapshot();
        ++m_ended;
    }
}

// ── cursor ──────────────────────────────────────────────────────────────────

step txn_cursor::next_merged(std::string_view& key, std::string_view& row)
{
    if (m_gone && *m_gone)
        return step::error;
    if (m_load && !m_store)
    {
        auto p = m_txn.lock();
        if (!p)
            return step::error;
        if (const step st = p->load_cursor(*this); st != step::row)
            return st;
    }
    for (;;)
    {
        if (!m_have && !m_store_end && m_store)
        {
            std::string_view k;
            row_view r;
            const step st = m_store->next(k, r);
            if (st == step::wait || st == step::error)
                return st;
            if (st == step::end)
                m_store_end = true;
            else
            {
                m_key = k;
                m_row = r.bytes;
                m_have = true;
            }
        }
        // The spilled runs' heads: a scan over many runs pays a heap step per row, not a comparison per run.
        const auto later = [this](uint32_t a, uint32_t b) { return after(a, b); };
        for (; !m_refill.empty(); m_refill.pop_back())
        {
            run_source& r = m_runs[m_refill.back()];
            std::string_view k;
            row_view v;
            const step st = r.cur->next(k, v);
            if (st == step::wait)
            {
                m_waiting = r.cur.get();
                return st;
            }
            if (st == step::error)
                return st;
            if (st == step::end || v.bytes.empty())
                continue;
            r.key.assign(k);
            r.cell.assign(v.bytes);
            m_heap.push_back(m_refill.back());
            std::push_heap(m_heap.begin(), m_heap.end(), later);
        }
        m_waiting = nullptr;
        run_source* best = m_heap.empty() ? nullptr : &m_runs[m_heap.front()];
        bool own = m_reverse ? m_rev != m_own.crend() : m_fwd != m_own.cend();
        const auto* entry = own ? (m_reverse ? &*m_rev : &*m_fwd) : nullptr;
        // A run's key the in-memory changes hold as well is older than them.
        if (best && entry && entry->first == best->key)
        {
            pass_run_key(entry->first);
            continue;
        }
        const bool from_run = best && (!entry || (m_reverse ? best->key > entry->first : best->key < entry->first));
        own = own || from_run;
        if (!own && !m_have)
            return step::end;
        if (!own)
        {
            m_have = false;
            key = m_key;
            row = m_row;
            return step::row;
        }
        const std::string_view okey = from_run ? std::string_view(best->key) : std::string_view(entry->first);
        // Which comes first in the scan's direction: our own change, or the store's row.
        const bool own_first = !m_have || (m_reverse ? okey > m_key : okey < m_key);
        const bool same = m_have && okey == m_key;
        if (own_first || same)
        {
            if (same)
                m_have = false;
            if (from_run)
            {
                const bool deleted = best->cell[0] == spill_deleted;
                m_run_key = best->key;
                m_run_row.assign(best->cell, 1);
                pass_run_key(m_run_key);
                if (deleted)
                    continue;
                key = m_run_key;
                row = m_run_row;
                return step::row;
            }
            if (m_reverse)
                ++m_rev;
            else
                ++m_fwd;
            if (!entry->second)
                continue;
            key = entry->first;
            row = *entry->second;
            return step::row;
        }
        m_have = false;
        key = m_key;
        row = m_row;
        return step::row;
    }
}

step txn_cursor::next(std::string_view& key, std::string_view& row)
{
    const step st = next_merged(key, row);
    if (!m_serial)
        return st;
    if (st == step::row)
    {
        m_last.assign(key);
        m_read_any = true;
    }
    else if (st == step::end || st == step::wait)
        if (db_error e = note_read(st == step::end))
        {
            if (auto p = m_txn.lock())
                p->m_read_error = p->fail_with(std::move(e));
            return step::error;
        }
    return st;
}

step txn_cursor::next_run(row_run& out, size_t max)
{
    const step st = next_run_merged(out, max);
    if (!m_serial)
        return st;
    if (st == step::row && out.n)
    {
        m_last.assign(out.keys[out.n - 1]);
        m_read_any = true;
    }
    else if (st == step::end || st == step::wait)
        if (db_error e = note_read(st == step::end))
        {
            if (auto p = m_txn.lock())
                p->m_read_error = p->fail_with(std::move(e));
            return step::error;
        }
    return st;
}

txn_cursor::~txn_cursor()
{
    if (!m_serial || m_noted_end)
        return;
    // A scan left early (a LIMIT): what it read counts; a cancel it calls for fails the transaction's next step.
    if (db_error e = note_read(false))
        if (auto p = m_txn.lock(); p && !p->m_unreported)
        {
            p->m_unreported = p->fail_with(std::move(e));
        }
}

db_error txn_cursor::note_read(bool end)
{
    if (m_noted_end)
        return {};
    auto p = m_txn.lock();
    if (!p || !p->m_sx)
        return {};
    m_noted_end = end;
    // Forward [from, last] (to the stop or the tree's end once it ended); backward [last, from] (from the stop).
    if (!m_reverse)
    {
        if (end)
            return p->serial_read(m_tree, m_from, m_stop, m_stop.empty());
        return m_read_any ? p->serial_read(m_tree, m_from, m_last, false) : db_error{};
    }
    const bool to_end = m_from.empty();
    if (end)
        return p->serial_read(m_tree, m_stop, m_from, to_end);
    return m_read_any ? p->serial_read(m_tree, m_last, m_from, to_end) : db_error{};
}

bool txn_cursor::after(uint32_t a, uint32_t b) const
{
    const int c = m_runs[a].key.compare(m_runs[b].key);
    if (c)
        return m_reverse ? c < 0 : c > 0;
    return a < b;
}

void txn_cursor::pass_run_key(std::string_view k)
{
    const auto later = [this](uint32_t a, uint32_t b) { return after(a, b); };
    while (!m_heap.empty() && m_runs[m_heap.front()].key == k)
    {
        std::pop_heap(m_heap.begin(), m_heap.end(), later);
        m_refill.push_back(m_heap.back());
        m_heap.pop_back();
    }
}

step txn_cursor::next_run_merged(row_run& out, size_t max)
{
    out.n = 0;
    const bool own = m_reverse ? m_rev != m_own.crend() : m_fwd != m_own.cend();
    // Own changes, spilled runs, a pending store row or a load go row by row through next(), which merges them.
    if (own || m_have || !m_store || m_store_end || (m_gone && *m_gone) || !m_runs.empty())
    {
        std::string_view k, r;
        const step st = next_merged(k, r);
        if (st == step::row)
        {
            out.keys[0] = k;
            out.rows[0] = r;
            out.n = 1;
        }
        return st;
    }
    const step st = m_store->next_run(out, max);
    if (st == step::end)
        m_store_end = true;
    return st;
}

bool txn_cursor::next_cells(cell_run& out, size_t max, step& st)
{
    out.n = 0;
    const bool own = m_reverse ? m_rev != m_own.crend() : m_fwd != m_own.cend();
    if (own || m_have || !m_store || m_store_end || (m_gone && *m_gone) || !m_runs.empty())
        return false;
    if (!m_store->next_cells(out, max, st))
        return false;
    if (st == step::end)
        m_store_end = true;
    if (!m_serial)
        return true;
    // SERIALIZABLE notes the whole run as read, as next_run does, even where the reader takes fewer of its cells.
    if (st == step::row && out.n)
    {
        m_last.assign(page_view(out.page).key(out.last()));
        m_read_any = true;
    }
    else if (st == step::end || st == step::wait)
        if (db_error e = note_read(st == step::end))
        {
            if (auto p = m_txn.lock())
                p->m_read_error = p->fail_with(std::move(e));
            st = step::error;
        }
    return true;
}

void txn_cursor::when_ready(std::function<void()> ready)
{
    if (m_waiting)
        return m_waiting->when_ready(std::move(ready));
    if (m_load && !m_store)
    {
        auto p = m_txn.lock();
        if (!p || p->load_ready(m_load, ready))
            ready();
        return;
    }
    if (m_store)
        m_store->when_ready(std::move(ready));
}

// ── transaction ─────────────────────────────────────────────────────────────

txn::txn(txn_manager& m, uint64_t id, uint64_t session, const txn_options& o)
    : m_mgr(m), m_id(id), m_session(session), m_opt(o), m_capture(m.m_capture)
{
    m_layers.emplace_back();
}

void txn::capture(tree_id t, char op, std::string_view key, std::string_view before, std::string_view after,
                  std::vector<std::pair<uint32_t, uint8_t>> passes)
{
    m_captured_bytes += key.size() + before.size() + after.size() + sizeof(captured);
    m_captured.push_back(captured{t, op, std::string(key), std::string(before), std::string(after), std::move(passes)});
    if (m_captured_bytes <= capture_bound)
        return;
    // Past the bound the changes so far go to a file of their own, as Postgres' reorder buffer spills to disk.
    if (!m_mgr.m_spill_dir.empty())
    {
        if (!m_spill)
        {
            m_spill = std::make_unique<capture_spill>();
            m_spill->path = m_mgr.m_spill_dir + "/xact-" + std::to_string(m_id) + "-" + std::to_string(++m_mgr.m_spill_seq) +
                            ".spill";
            m_spill->fd = ::open(m_spill->path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        }
        std::string out;
        out.reserve(m_captured_bytes);
        for (const captured& c : m_captured)
        {
            put_captured(c, out);
            if (std::find(m_spill->trees.begin(), m_spill->trees.end(), c.tree) == m_spill->trees.end())
                m_spill->trees.push_back(c.tree);
        }
        bool ok = m_spill->fd >= 0;
        for (size_t at = 0; ok && at < out.size();)
        {
            const ssize_t n = ::pwrite(m_spill->fd, out.data() + at, out.size() - at, static_cast<off_t>(m_spill->bytes + at));
            ok = n > 0;
            at += ok ? static_cast<size_t>(n) : 0;
        }
        if (ok)
        {
            m_spill->marks.emplace_back(m_spill->count, m_spill->bytes);
            m_spill->count += m_captured.size();
            m_spill->bytes += out.size();
            m_captured = {};
            m_captured_bytes = 0;
            return;
        }
    }
    m_capture_lost = true;
    m_captured = {};
    m_spill.reset();
}

txn::capture_spill::~capture_spill()
{
    if (fd >= 0)
        ::close(fd);
    if (!kept && !path.empty())
        ::unlink(path.c_str());
}

void txn::put_captured(const captured& c, std::string& out)
{
    socketley::bytes::append_uvarint(out, c.tree);
    out += c.op;
    for (const std::string* v : {&c.key, &c.before, &c.after})
    {
        socketley::bytes::append_uvarint(out, v->size());
        out += *v;
    }
    socketley::bytes::append_uvarint(out, c.passes.size());
    for (const auto& [pub, bits] : c.passes)
    {
        socketley::bytes::append_uvarint(out, pub);
        out += static_cast<char>(bits);
    }
}

bool txn::get_captured(std::string_view in, size_t& at, captured& c)
{
    const auto num = [&](uint64_t& v) { return socketley::bytes::load_uvarint(in.data(), in.size(), at, v); };
    uint64_t t = 0;
    if (!num(t) || t > UINT32_MAX || at >= in.size())
        return false;
    c.tree = static_cast<tree_id>(t);
    c.op = in[at++];
    for (std::string* v : {&c.key, &c.before, &c.after})
    {
        uint64_t n = 0;
        if (!num(n) || n > in.size() - at)
            return false;
        v->assign(in.substr(at, n));
        at += n;
    }
    uint64_t np = 0;
    if (!num(np) || np > in.size() - at)
        return false;
    c.passes.clear();
    for (uint64_t i = 0; i < np; ++i)
    {
        uint64_t pub = 0;
        if (!num(pub) || pub > UINT32_MAX || at >= in.size())
            return false;
        c.passes.emplace_back(static_cast<uint32_t>(pub), static_cast<uint8_t>(in[at++]));
    }
    return true;
}

void txn::cut_captured(size_t n)
{
    // A run of changes cut short keeps its catalog for what is left of it.
    while (!m_capture_views.empty() && m_capture_views.back().first > n)
    {
        const uint64_t from = m_capture_views.size() > 1 ? m_capture_views[m_capture_views.size() - 2].first : 0;
        if (n > from)
        {
            m_capture_views.back().first = n;
            break;
        }
        m_capture_views.pop_back();
    }
    const size_t spilled = m_spill ? m_spill->count : 0;
    if (n >= spilled)
    {
        m_captured.resize(std::min(m_captured.size(), n - spilled));
        return;
    }
    // Back into the file: cut it where change `n` begins, found from the write that holds it.
    m_captured = {};
    m_captured_bytes = 0;
    if (n == 0)
    {
        m_spill.reset();
        return;
    }
    auto mark = std::prev(std::upper_bound(m_spill->marks.begin(), m_spill->marks.end(), std::pair<uint64_t, uint64_t>{n, UINT64_MAX}));
    std::string data(static_cast<size_t>(m_spill->bytes - mark->second), '\0');
    bool ok = ::pread(m_spill->fd, data.data(), data.size(), static_cast<off_t>(mark->second)) == static_cast<ssize_t>(data.size());
    size_t at = 0;
    captured c;
    for (uint64_t i = mark->first; ok && i < n; ++i)
        ok = get_captured(data, at, c);
    if (!ok || ::ftruncate(m_spill->fd, static_cast<off_t>(mark->second + at)) != 0)
    {
        m_capture_lost = true;
        m_spill.reset();
        return;
    }
    m_spill->marks.erase(std::next(mark), m_spill->marks.end());
    m_spill->count = n;
    m_spill->bytes = mark->second + at;
}

txn::~txn()
{
    stop_waiting({});
    if (m_state == state::active || m_state == state::aborted)
        rollback();
    serial_end(false, 0);
    set_bytes(0);
    m_mgr.m_live.erase(m_id);
    m_mgr.m_spilling.erase(this);
}

db_error txn::fail_with(db_error e)
{
    db_error out = fail(std::move(e.sqlstate), std::move(e.message));
    out.detail = std::move(e.detail);
    out.hint = std::move(e.hint);
    return out;
}

db_error txn::serial_read(tree_id t, std::string_view lo, std::string_view hi, bool hi_end)
{
    if (!m_sx)
        return {};
    db_error e = m_mgr.m_ssi->read(*m_sx, t, lo, hi, hi_end);
    return e ? fail_with(std::move(e)) : db_error{};
}

db_error txn::serial_write(tree_id t, std::string_view key, bool record)
{
    if (!m_frozen.empty() && std::ranges::find(m_frozen, t) != m_frozen.end())
        return fail("40001", "could not serialize access due to concurrent update");
    if (!m_sx)
        return {};
    db_error e = m_mgr.m_ssi->write(*m_sx, t, key, record);
    return e ? fail_with(std::move(e)) : db_error{};
}

db_error txn::unique_violation(tree_id t, std::string_view key, bool soft)
{
    if (db_error e = serial_write(t, key, false))
        return e;
    return soft ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                : fail("23505", "duplicate key value violates unique constraint");
}

void txn::serial_end(bool committed, uint64_t commit_ts)
{
    if (!m_sx)
        return;
    ssi_txn* x = std::exchange(m_sx, nullptr);
    if (committed)
        m_mgr.m_ssi->committed(*x, commit_ts);
    else
        m_mgr.m_ssi->aborted(*x);
    m_mgr.release_serializable();
}

db_error txn::fail(std::string sqlstate, std::string message)
{
    if (m_state == state::active)
    {
        m_state = state::aborted;
        abort_level();
    }
    return err_of(std::move(sqlstate), std::move(message));
}

// Postgres undoes the failed (sub)transaction at the error, not at ROLLBACK: its changes and locks go at once.
void txn::abort_level()
{
    statement_view(false);
    drop_loads(depth());
    layer& top = m_layers.back();
    set_bytes(m_bytes - top.bytes);
    cut_captured(top.captured_from);
    top.rows.clear();
    top.spilled.clear();
    top.created.clear();
    top.dropped.clear();
    top.bytes = 0;
    if (depth() == 0)
    {
        drop_snapshot();
        m_mgr.m_locks.release_transaction(m_session);
    }
    else
        m_mgr.m_locks.release_from_level(m_session, depth());
}

db_error txn::usable()
{
    if (m_state == state::active)
        return {};
    if (m_ended_by && m_state == state::aborted)
        return *m_ended_by;
    if (m_unreported)
    {
        db_error e = std::move(m_unreported);
        m_unreported = {};
        return e;
    }
    if (m_state == state::aborted)
        return err_of("25P02", "current transaction is aborted, commands ignored until end of transaction block");
    return err_of("25000", "the transaction has ended");
}

db_error txn::writable()
{
    if (db_error e = usable())
        return e;
    if (m_opt.read_only && !m_writes_checked)
    {
        db_error e = fail("25006", "cannot execute a write in a read-only transaction");
        if (m_opt.standby)
            e.hint = standby_hint(m_opt.leader);
        return e;
    }
    if (m_mgr.mirror())
        return fail(std::string(needs_owner_state), "a write");
    return {};
}

void txn::take_snapshot(bool ranges)
{
    m_snap = m_mgr.m_store.latest();
    m_snap_ms = m_mgr.now();
    m_snap_schema = m_mgr.mirror() ? 0 : m_mgr.m_store.schema_gen();
    m_snap_gone = std::make_shared<bool>(false);
    if (ranges && m_opt.level == isolation::serializable && !m_sx && m_state == state::active)
        m_sx = m_mgr.m_ssi->begin(m_snap.at().commit_ts, m_opt.read_only);
}

void txn::safe_snapshot(std::function<void(db_error)> ready)
{
    // Safe at once or after the wait, it keeps no read ranges: no anomaly can reach it.
    take_snapshot(false);
    m_safe_wait = m_mgr.m_ssi->await_safe([this](bool safe) {
        m_safe_wait = 0;
        auto r = std::move(m_safe_ready);
        if (safe)
            return r({});
        drop_snapshot();
        safe_snapshot(std::move(r));
    });
    if (!m_safe_wait)
        return ready({});
    m_safe_ready = std::move(ready);
}

void txn::stop_waiting(db_error e)
{
    if (!m_safe_wait)
        return;
    m_mgr.m_ssi->cancel_wait(std::exchange(m_safe_wait, 0));
    drop_snapshot();
    auto r = std::move(m_safe_ready);
    if (r && !e.sqlstate.empty())
        r(std::move(e));
}

bool txn::snapshot_at(const root& r, uint64_t version, uint64_t gen)
{
    m_snap = m_mgr.m_store.taken_at(r, version);
    if (!m_snap.valid())
        return false;
    m_snap_ms = m_mgr.now();
    m_snap_gone = std::make_shared<bool>(false);
    m_snap_gen = gen;
    m_began = true;
    return true;
}

bool txn::shared_state(root& r, uint64_t& version, uint64_t& gen) const
{
    if (!m_snap.valid())
        return false;
    r = m_snap.at();
    version = m_snap.version();
    if (m_mgr.mirror())
    {
        gen = m_snap_gen;
        return version != 0;
    }
    return m_mgr.m_store.shown_at(version, gen);
}

void txn::ddl_snapshot(bool on)
{
    if (m_opt.level == isolation::read_committed || m_mgr.mirror())
        return;
    if (on && m_snap.valid() && !m_kept.valid())
    {
        m_kept = std::move(m_snap);
        m_kept_gone = std::move(m_snap_gone);
        m_kept_ms = m_snap_ms;
        m_kept_schema = m_snap_schema;
        take_snapshot(false);
    }
    else if (!on && m_kept.valid())
    {
        drop_snapshot();
        m_snap = std::move(m_kept);
        m_snap_gone = std::move(m_kept_gone);
        m_snap_ms = m_kept_ms;
        m_snap_schema = m_kept_schema;
    }
}

void txn::drop_snapshot()
{
    m_snap = snapshot();
    if (m_snap_gone)
        *m_snap_gone = true;
    m_snap_gone.reset();
}

db_error txn::statement_begin()
{
    if (db_error e = usable())
        return e;
    m_began = true;
    // A snapshot a writing transaction keeps for its whole length is taken where it can write.
    if (m_mgr.mirror() && m_opt.level != isolation::read_committed && (!m_opt.read_only || m_opt.level == isolation::serializable))
        return fail(std::string(needs_owner_state), "a writing or SERIALIZABLE transaction's snapshot");
    if (m_opt.standby && m_opt.level == isolation::serializable)
    {
        db_error e = fail("0A000", "cannot use serializable mode in a hot standby");
        e.hint = "You can use REPEATABLE READ instead.";
        return e;
    }
    if ((m_opt.level == isolation::read_committed && (!m_opt.held_snapshot || m_fresh)) || !m_snap.valid())
    {
        m_fresh = false;
        take_snapshot();
        if (m_mgr.mirror())
            m_snap_gen = m_mgr.m_store.taken_schema_gen();
    }
    // A DDL the owner committed between the statement's binding and its snapshot: its plan read another catalog.
    if (m_mgr.mirror() && m_snap_gen != m_mgr.m_view_gen)
        return m_opt.level == isolation::read_committed
                   ? fail(std::string(needs_owner_state), "a catalog changed meanwhile")
                   : fail("40001", "could not serialize access due to a concurrent change of the catalog");
    return {};
}

void txn::statement_end()
{
    statement_view(false);
    m_writes_checked = false;
    if (m_opt.level == isolation::read_committed && !m_opt.held_snapshot)
        drop_snapshot();
}

const std::optional<std::string>* txn::own(tree_id t, std::string_view key) const
{
    if (!m_spilled)
    {
        for (auto l = m_layers.rbegin(); l != m_layers.rend(); ++l)
        {
            const auto tr = l->rows.find(t);
            if (tr == l->rows.end())
                continue;
            const auto k = tr->second.find(key);
            if (k != tr->second.end())
                return &k->second;
        }
        return nullptr;
    }
    own_ref r;
    if (!own_at(t, key, r))
        return nullptr;
    if (r.mem)
        return r.mem;
    // A spilled row's bytes are on a page: this says only that it stands (get() and lock_row() read it).
    static const std::optional<std::string> gone, stands{std::string()};
    return r.deleted ? &gone : &stands;
}

bool txn::own_at(tree_id t, std::string_view key, own_ref& out) const
{
    for (auto l = m_layers.rbegin(); l != m_layers.rend(); ++l)
    {
        if (const auto tr = l->rows.find(t); tr != l->rows.end())
            if (const auto k = tr->second.find(key); k != tr->second.end())
            {
                out.mem = &k->second;
                out.deleted = !k->second;
                return true;
            }
        if (const auto sp = l->spilled.find(t); sp != l->spilled.end())
            if (size_t d = 0, x = 0; sp->second->find(key, d, x))
            {
                const auto& dir = sp->second->dirs[d];
                out.run = &sp->second->runs[dir.run_at(x)];
                out.deleted = spilled_tree::kind_of(dir.flag(x)) == spilled_tree::deleted;
                return true;
            }
    }
    return false;
}

void txn::read_run(std::shared_ptr<bulk_load> run, std::string key, std::function<void(step, std::string)> done)
{
    row_view rv;
    std::weak_ptr<txn> self = weak_from_this();
    const step st = m_mgr.m_store.get_at(run->root(), key, rv, [self, run, key, done]() mutable {
        if (auto p = self.lock())
            p->read_run(std::move(run), std::move(key), std::move(done));
    });
    if (st == step::wait)
        return;
    if (st == step::row && !rv.bytes.empty() && rv.bytes[0] == spill_row)
        return done(step::row, std::string(rv.bytes.substr(1)));
    done(st == step::error ? step::error : step::end, std::string());
}

bool txn::created_here(tree_id t) const
{
    for (const layer& l : m_layers)
        if (std::find(l.created.begin(), l.created.end(), t) != l.created.end())
            return true;
    return false;
}

bool txn::changed(tree_id t) const
{
    if (m_loads.count(t))
        return true;
    for (const layer& l : m_layers)
        if (l.rows.count(t) || l.spilled.count(t))
            return true;
    return created_here(t);
}

bool txn::own_keys(tree_id t, const std::function<void(std::string_view, bool)>& each) const
{
    if (m_loads.count(t))
        return false;
    for (const layer& l : m_layers)
        if (l.spilled.count(t))
            return false;
    std::set<std::string_view> seen;
    for (auto it = m_layers.rbegin(); it != m_layers.rend(); ++it)
        if (const auto r = it->rows.find(t); r != it->rows.end())
            for (const auto& [k, v] : r->second)
                if (seen.insert(k).second)
                    each(k, !v.has_value());
    return true;
}

bool txn::dropped(tree_id t) const
{
    for (const layer& l : m_layers)
        if (std::find(l.dropped.begin(), l.dropped.end(), t) != l.dropped.end())
            return true;
    return false;
}

step txn::get(tree_id t, std::string_view key, std::string& row, std::function<void()> ready, bool as_of_statement)
{
    if (db_error e = usable())
    {
        m_read_error = std::move(e);
        return step::error;
    }
    if (dropped(t))
        return step::end;
    const before_image* before = nullptr;
    if (as_of_statement && m_stmt_view)
        if (const auto tr = m_before.find(t); tr != m_before.end())
            if (const auto k = tr->second.find(key); k != tr->second.end())
                before = &k->second;
    const auto from_run = [&](const bulk_load& run) {
        row_view rv;
        const step st = m_mgr.m_store.get_at(run.root(), key, rv, std::move(ready));
        if (st != step::row)
            return st;
        if (rv.bytes.empty() || rv.bytes[0] != spill_row)
            return step::end;
        row.assign(rv.bytes.substr(1));
        return step::row;
    };
    if (before && before->own)
    {
        if (before->run)
            return from_run(*before->run);
        if (!before->row)
            return step::end;
        row = *before->row;
        return step::row;
    }
    if (own_ref o; !before && own_at(t, key, o))
    {
        if (o.deleted)
            return step::end;
        if (o.mem)
        {
            row = **o.mem;
            return step::row;
        }
        return from_run(**o.run);
    }
    // A loaded tree's base is its load, as the table was empty under this transaction's lock.
    if (const auto l = m_loads.find(t); l != m_loads.end())
    {
        if (!load_ready(t, ready))
            return step::wait;
        if (!l->second.failed.empty())
        {
            m_read_error = err_of(l->second.dup ? "23505" : "XX000", l->second.failed);
            return step::error;
        }
        row_view rv;
        const step st = m_mgr.m_store.get_at(l->second.load->root(), key, rv, std::move(ready));
        if (st == step::row)
            row.assign(rv.bytes);
        return st;
    }
    if (!m_snap.valid())
        take_snapshot();
    if (db_error e = serial_read(t, key, key, false))
    {
        m_read_error = std::move(e);
        return step::error;
    }
    row_view rv;
    const step st = m_mgr.m_store.get(m_snap, t, key, rv, std::move(ready));
    if (st == step::row)
        row.assign(rv.bytes);
    return st;
}

std::unique_ptr<txn_cursor> txn::scan(tree_id t, std::string_view from, bool reverse, std::string_view stop,
                                      bool as_of_statement)
{
    auto c = std::make_unique<txn_cursor>();
    c->m_reverse = reverse;
    if (!dropped(t))
    {
        // The own changes the scan can reach flattened, the newest layer winning: a probe copied them all, O(n) each.
        const bool none = !stop.empty() && !from.empty() && (reverse ? stop > from : stop <= from);
        const auto in_range = [&](const auto& rows) {
            auto it = reverse ? (stop.empty() ? rows.begin() : rows.lower_bound(stop)) : rows.lower_bound(from);
            const auto end = reverse ? (from.empty() ? rows.end() : rows.upper_bound(from))
                                     : (stop.empty() ? rows.end() : rows.lower_bound(stop));
            return std::make_pair(it, end);
        };
        for (const layer& l : m_layers)
        {
            // A spilled run is newer than the layers below it: their in-memory changes of its keys go, its cells come.
            if (const auto sp = none ? l.spilled.end() : l.spilled.find(t); sp != l.spilled.end())
            {
                std::erase_if(c->m_own, [&](const auto& e) {
                    size_t d = 0, x = 0;
                    return sp->second->find(e.first, d, x);
                });
                // A bounded scan reads only the runs its keys are in: a probe would otherwise descend into each.
                const std::vector<bool> in = sp->second->runs_between(reverse ? stop : from, reverse ? from : stop,
                                                                      reverse);
                for (size_t i = 0; i < sp->second->runs.size(); ++i)
                {
                    if (!in.empty() && !in[i])
                        continue;
                    const auto& r = sp->second->runs[i];
                    txn_cursor::run_source src;
                    src.run = r;
                    src.cur = m_mgr.m_store.scan_at(r->root(), from, reverse);
                    if (src.cur)
                    {
                        c->m_refill.push_back(static_cast<uint32_t>(c->m_runs.size()));
                        c->m_runs.push_back(std::move(src));
                    }
                }
            }
            const auto tr = l.rows.find(t);
            if (none || tr == l.rows.end())
                continue;
            for (auto [it, end] = in_range(tr->second); it != end; ++it)
                c->m_own[it->first] = it->second;
        }
        // The rows this statement changed, as they were before it: its own version then, or the snapshot's.
        if (const auto tr = as_of_statement && m_stmt_view && !none ? m_before.find(t) : m_before.end();
            tr != m_before.end())
            for (auto [it, end] = in_range(tr->second); it != end; ++it)
            {
                // A spilled row's run is still among the scan's runs, unchanged while the statement cannot spill.
                if (it->second.own && !it->second.run)
                    c->m_own[it->first] = it->second.row;
                else
                    c->m_own.erase(it->first);
            }
        // A snapshot ended from outside is not taken again: the scan says what ended it.
        if (m_fatal)
            c->m_gone = std::make_shared<const bool>(true);
        else if (m_loads.count(t))
        {
            c->m_txn = weak_from_this();
            c->m_load = t;
            c->m_from.assign(from);
        }
        else
        {
            if (!m_snap.valid())
                take_snapshot();
            c->m_store = m_mgr.m_store.scan(m_snap, t, from, reverse);
            c->m_gone = m_snap_gone;
        }
        if (m_sx)
        {
            c->m_serial = true;
            c->m_txn = weak_from_this();
            c->m_tree = t;
            c->m_from.assign(from);
            c->m_stop.assign(stop);
        }
    }
    const std::string f(from);
    if (!reverse)
        c->m_fwd = c->m_own.lower_bound(f);
    else
    {
        c->m_fwd = c->m_own.cend();
        c->m_rev = f.empty() ? c->m_own.crbegin() : std::make_reverse_iterator(c->m_own.upper_bound(f));
    }
    if (!reverse)
        c->m_rev = c->m_own.crend();
    return c;
}

uint64_t txn::deadline() const { return m_opt.lock_timeout_ms ? m_mgr.now() + m_opt.lock_timeout_ms : 0; }

lock_request txn::request(lock_kind kind, tree_id t, std::string_view key, uint8_t mode, lock_wait wait) const
{
    lock_request r;
    r.owner = m_session;
    r.kind = kind;
    r.tree = t;
    r.key = key;
    r.mode = mode;
    r.level = depth();
    r.wait = wait;
    r.deadline_ms = deadline();
    return r;
}

db_error txn::lock_error(lock_status st, bool row)
{
    switch (st)
    {
    case lock_status::busy:
        return fail("55P03", row ? "could not obtain lock on row in relation" : "could not obtain lock on relation");
    case lock_status::deadlock: return fail("40P01", "deadlock detected");
    case lock_status::timeout: return fail("55P03", "canceling statement due to lock timeout");
    case lock_status::canceled: return fail("57014", "canceling statement due to user request");
    default: return {};
    }
}

void txn::read_at(snapshot& s, tree_id t, std::string key, std::function<void(step, std::string)> done)
{
    // The snapshot ended while a page was on its way.
    if (!s.valid())
        return done(step::error, std::string());
    row_view rv;
    std::weak_ptr<txn> self = weak_from_this();
    snapshot* sp = &s;
    const step st = m_mgr.m_store.get(s, t, key, rv, [self, sp, t, key, done]() mutable {
        if (auto p = self.lock())
            p->read_at(*sp, t, std::move(key), std::move(done));
    });
    if (st == step::wait)
        return;
    done(st, st == step::row ? std::string(rv.bytes) : std::string());
}

void txn::lock_row(tree_id t, std::string_view key, row_mode mode, lock_wait wait, std::function<void(lock_outcome)> done)
{
    lock_outcome out;
    if (db_error e = usable())
    {
        out.k = lock_outcome::kind::error;
        out.err = std::move(e);
        return done(std::move(out));
    }
    if (m_mgr.mirror() && m_opt.read_only && mode >= row_mode::no_key_update)
    {
        out.k = lock_outcome::kind::error;
        out.err = fail("25006", "cannot execute SELECT FOR UPDATE in a read-only transaction");
        return done(std::move(out));
    }
    if (m_mgr.mirror())
    {
        out.k = lock_outcome::kind::error;
        out.err = fail(std::string(needs_owner_state), "a row lock");
        return done(std::move(out));
    }
    if (!m_frozen.empty() && std::ranges::find(m_frozen, t) != m_frozen.end())
    {
        out.k = lock_outcome::kind::error;
        out.err = fail("40001", "could not serialize access due to concurrent update");
        return done(std::move(out));
    }
    if (mode >= row_mode::no_key_update && m_opt.read_only && !m_writes_checked)
    {
        out.k = lock_outcome::kind::error;
        out.err = fail("25006", "cannot execute SELECT FOR UPDATE in a read-only transaction");
        return done(std::move(out));
    }
    // A row this transaction wrote is locked already, and its own version is the one to go on with.
    if (own_ref o; own_at(t, key, o))
    {
        if (o.run && !o.deleted)
            return read_run(*o.run, std::string(key), [done](step s, std::string row) {
                lock_outcome x;
                x.k = s == step::row ? lock_outcome::kind::ok : lock_outcome::kind::gone;
                x.row = std::move(row);
                done(std::move(x));
            });
        out.k = o.deleted ? lock_outcome::kind::gone : lock_outcome::kind::ok;
        if (!o.deleted)
            out.row = **o.mem;
        return done(std::move(out));
    }
    // So is a row of a tree it loads, which no one else writes.
    if (m_loads.count(t))
        return read_own(t, std::string(key), [done](step s, std::string row) {
            lock_outcome o;
            o.k = s == step::row ? lock_outcome::kind::ok : lock_outcome::kind::gone;
            o.row = std::move(row);
            done(std::move(o));
        });
    std::weak_ptr<txn> self = weak_from_this();
    std::string k(key);
    auto shared = std::make_shared<std::function<void(lock_outcome)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(
        request(lock_kind::row, t, k, static_cast<uint8_t>(mode), wait), [self, t, k, wait, shared](lock_status s) {
            if (auto p = self.lock())
                p->after_row_lock(t, k, wait, s, std::move(*shared));
        });
    if (st != lock_status::waiting)
        after_row_lock(t, std::move(k), wait, st, std::move(*shared));
}

void txn::after_row_lock(tree_id t, std::string key, lock_wait wait, lock_status st, std::function<void(lock_outcome)> done)
{
    lock_outcome out;
    if (st == lock_status::granted && m_state != state::active)
        st = lock_status::canceled;
    if (st != lock_status::granted)
    {
        if (st == lock_status::busy && wait == lock_wait::skip)
        {
            out.k = lock_outcome::kind::skipped;
            return done(std::move(out));
        }
        out.k = lock_outcome::kind::error;
        out.err = m_state == state::active ? lock_error(st, true) : usable();
        return done(std::move(out));
    }
    check_row(t, std::move(key), std::move(done));
}

// The first-updater check: the newest commit of the row against the snapshot.
void txn::check_row(tree_id t, std::string key, std::function<void(lock_outcome)> done)
{
    std::weak_ptr<txn> self = weak_from_this();
    uint64_t ts = 0;
    const step st = m_mgr.m_store.newest_ts(t, key, ts, [self, t, key, done]() mutable {
        if (auto p = self.lock())
            p->check_row(t, std::move(key), std::move(done));
    });
    if (st == step::wait)
        return;
    if (db_error e = usable())
    {
        lock_outcome out;
        out.k = lock_outcome::kind::error;
        out.err = std::move(e);
        return done(std::move(out));
    }
    if (!m_snap.valid())
        take_snapshot();
    // No committed row now (the store keeps no tombstones): a row the snapshot still has was deleted since.
    if (ts == 0)
    {
        read_at(m_snap, t, key, [self, done](step s, std::string) mutable {
            auto p = self.lock();
            if (!p)
                return;
            lock_outcome out;
            if (s == step::row && p->m_opt.level != isolation::read_committed)
            {
                out.k = lock_outcome::kind::error;
                out.err = p->fail("40001", "could not serialize access due to concurrent delete");
            }
            else
                out.k = lock_outcome::kind::gone;
            done(std::move(out));
        });
        return;
    }
    const bool newer = ts > m_snap.at().commit_ts;
    std::optional<std::string> in_flight;
    const bool pend = newer && pending_row(t, key, in_flight);
    if (pend)
    {
        lock_outcome out;
        if (m_opt.level != isolation::read_committed)
        {
            out.k = lock_outcome::kind::error;
            out.err = fail("40001", in_flight ? "could not serialize access due to concurrent update"
                                              : "could not serialize access due to concurrent delete");
        }
        else if (in_flight)
        {
            out.k = lock_outcome::kind::changed;
            out.row = std::move(*in_flight);
        }
        else
            out.k = lock_outcome::kind::gone;
        return done(std::move(out));
    }
    if (newer && m_opt.level != isolation::read_committed)
    {
        // Whether the newer commit changed or deleted it decides the message, as in Postgres.
        auto latest = std::make_shared<snapshot>(m_mgr.m_store.latest());
        read_at(*latest, t, key, [self, latest, done](step s, std::string) mutable {
            auto p = self.lock();
            if (!p)
                return;
            lock_outcome out;
            out.k = lock_outcome::kind::error;
            out.err = p->fail("40001", s == step::row ? "could not serialize access due to concurrent update"
                                                      : "could not serialize access due to concurrent delete");
            done(std::move(out));
        });
        return;
    }
    auto at = newer ? std::make_shared<snapshot>(m_mgr.m_store.latest()) : nullptr;
    snapshot& s = at ? *at : m_snap;
    read_at(s, t, key, [newer, at, done](step st2, std::string row) mutable {
        lock_outcome out;
        if (st2 == step::row)
        {
            out.k = newer ? lock_outcome::kind::changed : lock_outcome::kind::ok;
            out.row = std::move(row);
        }
        else
            out.k = lock_outcome::kind::gone;
        done(std::move(out));
    });
}

void txn::lock_table(tree_id t, table_mode mode, lock_wait wait, std::function<void(db_error)> done)
{
    if (db_error e = usable())
        return done(std::move(e));
    if (m_mgr.m_locks.acquire_fast(m_session, t, static_cast<uint8_t>(mode), depth()))
        return done({});
    std::weak_ptr<txn> self = weak_from_this();
    auto shared = std::make_shared<std::function<void(db_error)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::table, t, {}, static_cast<uint8_t>(mode), wait),
                                                 [self, shared](lock_status s) {
                                                     if (auto p = self.lock())
                                                     {
                                                         if (s == lock_status::granted && p->m_state != state::active)
                                                             s = lock_status::canceled;
                                                         (*shared)(s == lock_status::granted ? db_error{}
                                                                   : p->m_state == state::active ? p->lock_error(s, false)
                                                                                                 : p->usable());
                                                     }
                                                 });
    if (st != lock_status::waiting)
        (*shared)(st == lock_status::granted ? db_error{} : lock_error(st, false));
}

void txn::lock_advisory(uint32_t form, std::string_view key, advisory_mode mode, bool session, lock_wait wait,
                        std::function<void(db_error, bool)> done, uint64_t wait_ms)
{
    if (db_error e = usable())
        return done(std::move(e), false);
    lock_request r = request(lock_kind::advisory, form, key, static_cast<uint8_t>(mode), wait);
    r.session = session;
    // GET_LOCK's own timeout, inside lock_timeout's where that is set.
    if (wait_ms && (!r.deadline_ms || m_mgr.now() + wait_ms < r.deadline_ms))
        r.deadline_ms = m_mgr.now() + wait_ms;
    std::weak_ptr<txn> self = weak_from_this();
    auto shared = std::make_shared<std::function<void(db_error, bool)>>(std::move(done));
    const lock_status st = m_mgr.m_locks.acquire(r, [self, shared](lock_status s) {
        if (auto p = self.lock())
        {
            if (s == lock_status::granted && p->m_state != state::active)
                s = lock_status::canceled;
            (*shared)(s == lock_status::granted ? db_error{}
                      : p->m_state == state::active ? p->lock_error(s, false)
                                                    : p->usable(),
                      s == lock_status::granted);
        }
    });
    if (st == lock_status::busy)
        (*shared)({}, false);
    else if (st != lock_status::waiting)
        (*shared)(st == lock_status::granted ? db_error{} : lock_error(st, false), st == lock_status::granted);
}

std::optional<db_error> txn::insert_now(tree_id t, std::string_view key, std::string& row, bool probe, bool fresh,
                                        const load_hint* hint)
{
    // A key past the load's last goes into it, while the load is not behind; a load that would wait is insert()'s.
    const auto l = m_loads.find(t);
    if (l != m_loads.end())
    {
        if (probe || !takes_load(l->second) || l->second.load->kind() != bulk_load::order::ascending ||
            key <= l->second.load->last() || key.size() > max_key || load_waits())
            return std::nullopt;
        if (db_error e = writable())
            return e;
        if (db_error e = serial_write(t, key))
            return e;
        l->second.load->add(key, &row);
        return db_error{};
    }
    if (hint && !probe && wants_load(t, *hint))
        return std::nullopt;
    // A key no one else can have (a new row id) needs no lock and no look for a committed row, as Postgres takes no
    // lock on an inserted tuple; a tree made by this transaction holds its own rows alone.
    const std::optional<std::string>* o = fresh ? nullptr : own(t, key);
    if (!fresh && !o && !created_here(t))
        return std::nullopt;
    const bool duplicate = o && *o;
    if (db_error e = writable())
        return e;
    if (db_error e = serial_write(t, key))
        return e;
    if (duplicate)
        return probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                     : fail("23505", "duplicate key value violates unique constraint");
    return write(t, key, std::move(row));
}

void txn::insert(tree_id t, std::string key, std::string row, std::function<void(db_error)> done, bool probe,
                 bool fresh, const load_hint* hint)
{
    if (std::optional<db_error> now = insert_now(t, key, row, probe, fresh, hint))
        return done(std::move(*now));
    if (db_error e = writable())
        return done(std::move(e));
    if (db_error e = serial_write(t, key))
        return done(std::move(e));
    // A key past the load's last goes into it; any other is written over it.
    if (const auto l = m_loads.find(t); l != m_loads.end())
    {
        if (!probe && takes_load(l->second) && l->second.load->kind() == bulk_load::order::ascending &&
            key > l->second.load->last() && key.size() <= max_key)
        {
            l->second.load->add(key, &row);
            return after_load(std::move(done));
        }
        l->second.open = false;
        return insert_over_load(t, std::move(key), std::move(row), std::move(done), probe);
    }
    if (hint && !probe && wants_load(t, *hint))
    {
        std::weak_ptr<txn> self = weak_from_this();
        return try_load(t, *hint, [self, t, key = std::move(key), row = std::move(row), done = std::move(done), fresh]() mutable {
            if (auto p = self.lock())
                p->insert(t, std::move(key), std::move(row), std::move(done), false, fresh);
        });
    }
    std::weak_ptr<txn> self = weak_from_this();
    auto finish = [self, t, key, row = std::move(row), done, probe](lock_status st) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (st == lock_status::granted && p->m_state != state::active)
            st = lock_status::canceled;
        if (st != lock_status::granted)
            return done(p->m_state == state::active ? p->lock_error(st, true) : p->usable());
        // A committed row under the key, at the newest state, makes it a duplicate: a pending one first.
        std::optional<std::string> in_flight;
        if (p->pending_row(t, key, in_flight))
            return done(in_flight ? p->unique_violation(t, key, probe) : p->write(t, key, std::move(row)));
        auto latest = std::make_shared<snapshot>(p->m_mgr.m_store.latest());
        p->read_at(*latest, t, key, [self, latest, t, key, row = std::move(row), done, probe](step s, std::string) mutable {
            auto q = self.lock();
            if (!q)
                return;
            if (s == step::row)
                return done(q->unique_violation(t, key, probe));
            done(q->write(t, key, std::move(row)));
        });
    };
    auto shared = std::make_shared<decltype(finish)>(std::move(finish));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::row, t, key, static_cast<uint8_t>(row_mode::update),
                                                         lock_wait::block),
                                                 [shared](lock_status s) { (*shared)(s); });
    if (st != lock_status::waiting)
        (*shared)(st);
}

void txn::check_unique(tree_id index, std::string prefix, std::function<void(db_error)> done, bool probe)
{
    if (db_error e = writable())
        return done(std::move(e));
    // An own entry under the prefix that is not deleted is a duplicate already.
    std::map<std::string, std::optional<std::string>> mine;
    for (const layer& l : m_layers)
    {
        if (const auto sp = l.spilled.find(index); sp != l.spilled.end())
            for (const auto& d : sp->second->dirs)
                for (size_t i = d.lower_bound(prefix); i < d.size() && d.key(i).starts_with(prefix); ++i)
                    if (const uint8_t k = spilled_tree::kind_of(d.flag(i)); k != spilled_tree::lock_only)
                        mine[std::string(d.key(i))] =
                            k == spilled_tree::row ? std::optional<std::string>(std::string()) : std::nullopt;
        const auto tr = l.rows.find(index);
        if (tr == l.rows.end())
            continue;
        for (auto it = tr->second.lower_bound(prefix); it != tr->second.end() && it->first.starts_with(prefix); ++it)
            mine[it->first] = it->second;
    }
    for (const auto& [k, v] : mine)
        if (v)
            return done(probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                              : fail("23505", "duplicate key value violates unique constraint"));
    if (created_here(index))
        return done({});
    std::weak_ptr<txn> self = weak_from_this();
    auto after = [self, index, prefix, done, probe](lock_status st) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (st == lock_status::granted && p->m_state != state::active)
            st = lock_status::canceled;
        if (st != lock_status::granted)
            return done(p->m_state == state::active ? p->lock_error(st, true) : p->usable());
        size_t live = 0;
        auto skip = p->pending_under(index, prefix, live);
        if (live)
            return done(p->unique_violation(index, prefix, probe));
        auto latest = std::make_shared<snapshot>(p->m_mgr.m_store.latest());
        std::shared_ptr<cursor> c = p->m_mgr.m_store.scan(*latest, index, prefix, false);
        p->unique_scan(c, latest, index, prefix, std::move(skip), std::move(done), probe);
    };
    auto shared = std::make_shared<decltype(after)>(std::move(after));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::row, index, prefix,
                                                         static_cast<uint8_t>(row_mode::update), lock_wait::block),
                                                 [shared](lock_status s) { (*shared)(s); });
    if (st != lock_status::waiting)
        (*shared)(st);
}

std::unique_ptr<txn_cursor> txn::scan_newest(tree_id t, std::string_view from, std::string_view stop)
{
    std::unique_ptr<txn_cursor> c = scan(t, from, false, stop);
    // A dirty read is no read of the snapshot's: SERIALIZABLE notes nothing for it.
    c->m_serial = false;
    if (!c->m_store || m_mgr.mirror())
        return c;
    c->m_store.reset();
    c->m_newest = std::make_shared<snapshot>(m_mgr.m_store.latest());
    c->m_store = m_mgr.m_store.scan(*c->m_newest, t, from, false);
    // The rows of commits pending at the log, below the own changes; a common prefix of the range finds them.
    size_t common = 0;
    while (common < from.size() && common < stop.size() && from[common] == stop[common])
        ++common;
    m_mgr.m_store.pending(t, from.substr(0, common), false, [&](const store::pending_row& r) {
        if (r.key < from || (!stop.empty() && r.key >= stop))
            return true;
        for (const layer& l : m_layers)
            if (const auto sp = l.spilled.find(t); sp != l.spilled.end())
            {
                size_t d = 0, x = 0;
                if (sp->second->find(r.key, d, x))
                    return true;
            }
        m_depends_lsn = std::max(m_depends_lsn, r.lsn);
        c->m_own.emplace(std::string(r.key), *r.row);
        return true;
    });
    c->m_fwd = c->m_own.lower_bound(std::string(from));
    c->m_rev = c->m_own.crend();
    return c;
}

void txn::lock_key(tree_id t, std::string_view key, row_mode mode, std::function<void(db_error)> done)
{
    if (db_error e = writable())
        return done(std::move(e));
    std::weak_ptr<txn> self = weak_from_this();
    auto after = [self, done](lock_status st) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (st == lock_status::granted && p->m_state != state::active)
            st = lock_status::canceled;
        if (st != lock_status::granted)
            return done(p->m_state == state::active ? p->lock_error(st, true) : p->usable());
        done({});
    };
    auto shared = std::make_shared<decltype(after)>(std::move(after));
    const lock_status st = m_mgr.m_locks.acquire(request(lock_kind::row, t, key, static_cast<uint8_t>(mode),
                                                         lock_wait::block),
                                                 [shared](lock_status s) { (*shared)(s); });
    if (st != lock_status::waiting)
        (*shared)(st);
}

bool txn::try_lock_key(tree_id t, std::string_view key, row_mode mode)
{
    if (!writable().sqlstate.empty())
        return false;
    return m_mgr.m_locks.acquire(request(lock_kind::row, t, key, static_cast<uint8_t>(mode), lock_wait::skip),
                                 [](lock_status) {}) == lock_status::granted;
}

void txn::unique_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                      std::shared_ptr<std::set<std::string, std::less<>>> skip, std::function<void(db_error)> done,
                      bool probe)
{
    for (;;)
    {
        std::string_view k;
        row_view r;
        const step st = c->next(k, r);
        // Asked for only once the scan waits: a store without a ring answers at once, inside the call.
        if (st == step::wait)
        {
            std::weak_ptr<txn> self = weak_from_this();
            c->when_ready([self, c, s, index, prefix, skip, done, probe]() mutable {
                if (auto p = self.lock())
                    p->unique_scan(c, s, index, std::move(prefix), std::move(skip), std::move(done), probe);
            });
            return;
        }
        if (st != step::row || !k.starts_with(prefix))
            return done({});
        // A committed entry this transaction deleted is no duplicate; a pending one was judged before.
        const auto* o = own(index, k);
        if ((o && !*o) || skip->count(k))
            continue;
        return done(unique_violation(index, prefix, probe));
    }
}

db_error txn::write(tree_id t, std::string_view key, std::optional<std::string> row)
{
    const auto& top_rows = m_layers.back().rows;
    const auto in_top = top_rows.find(t);
    // A key past the tree's last one, as ascending keys come, is new without a search.
    const bool fresh = in_top == top_rows.end() || in_top->second.empty() ||
                       std::string_view(in_top->second.rbegin()->first) < key ||
                       in_top->second.find(key) == in_top->second.end();
    const uint64_t add = (fresh ? entry_cost + key.size() : 0) + (row ? row->size() : 0);
    // The bound holds for the open transactions together, so the worker's memory is bounded, not each one's; this
    // one's write set moves to pages first, which leaves its keys in memory.
    if (m_mgr.m_open_bytes + add > m_mgr.m_opt.max_tx_bytes &&
        (!spill() || m_mgr.m_open_bytes + add > m_mgr.m_opt.max_tx_bytes))
        return fail("54000", "the open transactions' changes exceed --max-tx-bytes (" +
                                 std::to_string(m_mgr.m_opt.max_tx_bytes) + " bytes)");
    if (m_stmt_view)
        if (auto& b = m_before[t]; b.find(key) == b.end())
        {
            own_ref o;
            before_image im;
            if (own_at(t, key, o))
            {
                im.own = true;
                if (o.mem)
                    im.row = *o.mem;
                else if (!o.deleted)
                    im.run = *o.run;
            }
            b.emplace(std::string(key), std::move(im));
        }
    set_bytes(m_bytes + add);
    layer& top = m_layers.back();
    top.bytes += add;
    auto& rows = top.rows[t];
    if (rows.empty() || std::string_view(rows.rbegin()->first) < key)
        rows.emplace_hint(rows.end(), std::string(key), std::move(row));
    else if (const auto it = rows.lower_bound(key); it != rows.end() && it->first == key)
        it->second = std::move(row);
    else
        rows.emplace_hint(it, std::string(key), std::move(row));
    if (m_bytes > m_kept_bytes + spill_at())
        spill();
    return {};
}

bool txn::spill()
{
    // Called at every write past spill_at(): a store without runs is answered before any tree's rows are walked.
    if (m_mgr.mirror() || m_stmt_view || m_state != state::active || !m_mgr.m_store.takes_runs())
        return false;
    // A tree of few own rows stays (a sequence's, the catalog's): its run would cost more than it saves.
    constexpr size_t min_rows = 256;
    bool moved = false;
    for (size_t level = 0; level < m_layers.size() && m_state == state::active; ++level)
    {
        layer& l = m_layers[level];
        for (auto it = l.rows.begin(); it != l.rows.end();)
        {
            const tree_id t = it->first;
            const auto& rows = it->second;
            if (t == catalog_tree || rows.size() < min_rows || m_loads.count(t) ||
                std::any_of(rows.begin(), rows.end(), [](const auto& e) { return e.first.size() > max_key; }))
            {
                ++it;
                continue;
            }
            auto load = m_mgr.m_store.spill_run();
            if (!load)
                break;
            // The row locks of this tree taken at this level go with the run, those of keys it did not write too.
            std::vector<std::pair<std::string, uint8_t>> locks;
            m_mgr.m_locks.take_rows(m_session, t, static_cast<uint32_t>(level), locks);
            std::sort(locks.begin(), locks.end());
            auto& st = l.spilled[t];
            if (!st)
            {
                st = std::make_shared<spilled_tree>();
                st->tree = t;
            }
            const auto r = static_cast<uint32_t>(st->runs.size());
            spilled_tree::dir d;
            const auto lock_bits = [](uint8_t mode) { return static_cast<uint8_t>((mode + 1) << 2); };
            auto lk = locks.begin();
            std::string cell;
            for (const auto& [k, v] : rows)
            {
                for (; lk != locks.end() && lk->first < k; ++lk)
                    d.push(lk->first, r, spilled_tree::lock_only | lock_bits(lk->second));
                uint8_t f = v ? spilled_tree::row : spilled_tree::deleted;
                if (lk != locks.end() && lk->first == k)
                    f |= lock_bits((lk++)->second);
                d.push(k, r, f);
                cell.assign(1, v ? spill_row : spill_deleted);
                if (v)
                    cell += *v;
                load->add(k, &cell);
            }
            for (; lk != locks.end(); ++lk)
                d.push(lk->first, r, spilled_tree::lock_only | lock_bits(lk->second));
            std::string why;
            load->seal([&why](std::string w, std::optional<bulk_load::duplicate>) { why = std::move(w); });
            st->runs.push_back(std::move(load));
            ++m_mgr.m_spill_runs;
            m_mgr.m_spill_rows += rows.size();
            st->add(std::move(d));
            if (!why.empty())
            {
                // The locks it took out are gone with the transaction, which ends here.
                if (fail("XX000", "could not move the write set to disk: " + why)) {}
                return true;
            }
            it = l.rows.erase(it);
            moved = true;
        }
    }
    if (!moved)
        return false;
    m_spilled = true;
    m_mgr.m_spilling.insert(this);
    // The bytes counted again: what stays in memory, and the spilled runs' keys.
    uint64_t total = 0;
    for (layer& l : m_layers)
    {
        uint64_t b = 0;
        for (const auto& [t, rows] : l.rows)
            for (const auto& [k, v] : rows)
                b += entry_cost + k.size() + (v ? v->size() : 0);
        for (const auto& [t, st] : l.spilled)
            b += st->bytes();
        l.bytes = b;
        total += b;
    }
    set_bytes(total);
    m_kept_bytes = total;
    return true;
}

db_error txn::put(tree_id t, std::string_view key, std::string row)
{
    if (db_error e = writable())
        return e;
    if (db_error e = serial_write(t, key))
        return e;
    m_schema_written = m_schema_written || t == catalog_tree;
    if (const auto l = m_loads.find(t); l != m_loads.end())
    {
        if (takes_load(l->second) && l->second.load->kind() == bulk_load::order::any && key.size() <= max_key)
        {
            l->second.load->add(key, &row);
            return {};
        }
        l->second.open = false;
    }
    return write(t, key, std::move(row));
}

db_error txn::erase(tree_id t, std::string_view key)
{
    if (db_error e = writable())
        return e;
    if (db_error e = serial_write(t, key))
        return e;
    m_schema_written = m_schema_written || t == catalog_tree;
    if (const auto l = m_loads.find(t); l != m_loads.end())
    {
        if (takes_load(l->second) && l->second.load->kind() == bulk_load::order::any)
        {
            l->second.load->add(key, nullptr);
            return {};
        }
        l->second.open = false;
    }
    return write(t, key, std::nullopt);
}

db_error txn::put_statistics(std::string_view key, std::optional<std::string> row)
{
    if (db_error e = writable())
        return e;
    return write(catalog_tree, key, std::move(row));
}

tree_id txn::create_tree()
{
    const tree_id t = m_mgr.m_store.new_tree();
    m_layers.back().created.push_back(t);
    return t;
}

db_error txn::drop_tree(tree_id t)
{
    if (db_error e = writable())
        return e;
    m_layers.back().dropped.push_back(t);
    return {};
}

db_error txn::savepoint(std::string name)
{
    if (db_error e = usable())
        return e;
    m_layers.push_back(layer{std::move(name), {}, {}, {}, 0, {}, captured_count(), {}});
    return {};
}

db_error txn::release(std::string_view name)
{
    if (db_error e = usable())
        return e;
    size_t i = m_layers.size();
    while (--i > 0 && m_layers[i].name != name)
    {
    }
    if (i == 0)
        return fail("3B001", "savepoint \"" + std::string(name) + "\" does not exist");
    // What the released savepoints wrote now belongs to the layer below them.
    layer& below = m_layers[i - 1];
    for (size_t k = i; k < m_layers.size(); ++k)
    {
        // Its spilled runs are newer than what the layer below holds in memory of their keys, which goes.
        for (auto& [t, up] : m_layers[k].spilled)
        {
            if (const auto br = below.rows.find(t); br != below.rows.end())
                for (const auto& d : up->dirs)
                    for (size_t x = 0; x < d.size(); ++x)
                        if (spilled_tree::kind_of(d.flag(x)) != spilled_tree::lock_only)
                            if (const auto e = br->second.find(d.key(x)); e != br->second.end())
                                br->second.erase(e);
            auto& to = below.spilled[t];
            if (!to)
            {
                to = up;
                continue;
            }
            const auto shift = static_cast<uint32_t>(to->runs.size());
            to->runs.insert(to->runs.end(), up->runs.begin(), up->runs.end());
            for (auto& d : up->dirs)
            {
                d.shift_runs(shift);
                to->add(std::move(d));
            }
        }
        for (auto& [t, rows] : m_layers[k].rows)
        {
            // The nodes move, the larger map stays: a statement's rows cost no copy and no allocation here.
            auto& to = below.rows[t];
            if (to.size() < rows.size())
            {
                rows.merge(to);
                to.swap(rows);
                continue;
            }
            to.merge(rows);
            for (auto& [key, row] : rows)
                to.find(key)->second = std::move(row);
        }
        below.created.insert(below.created.end(), m_layers[k].created.begin(), m_layers[k].created.end());
        below.dropped.insert(below.dropped.end(), m_layers[k].dropped.begin(), m_layers[k].dropped.end());
        below.bytes += m_layers[k].bytes;
        for (auto& c : m_layers[k].deferred)
            below.deferred.push_back(std::move(c));
    }
    m_layers.resize(i);
    for (auto& [t, l] : m_loads)
        if (l.level >= i)
            l.level = static_cast<uint32_t>(i - 1);
    m_mgr.m_locks.relevel(m_session, static_cast<uint32_t>(i), static_cast<uint32_t>(i - 1));
    return {};
}

db_error txn::rollback_to(std::string_view name)
{
    if (m_state != state::active && m_state != state::aborted)
        return usable();
    size_t i = m_layers.size();
    while (--i > 0 && m_layers[i].name != name)
    {
    }
    if (i == 0)
        return fail("3B001", "savepoint \"" + std::string(name) + "\" does not exist");
    if (m_fatal)
        return usable();
    for (size_t k = i; k < m_layers.size(); ++k)
        set_bytes(m_bytes - m_layers[k].bytes);
    statement_view(false);
    drop_loads(static_cast<uint32_t>(i));
    m_layers.resize(i + 1);
    cut_captured(m_layers[i].captured_from);
    m_layers[i].rows.clear();
    m_layers[i].spilled.clear();
    m_layers[i].created.clear();
    m_layers[i].dropped.clear();
    m_layers[i].deferred.clear();
    m_layers[i].bytes = 0;
    m_mgr.m_locks.release_from_level(m_session, static_cast<uint32_t>(i));
    m_state = state::active;
    m_unreported = {};
    return {};
}

void txn::defer(deferred_check check, std::string constraint, tree_id table)
{
    m_layers.back().deferred.push_back({std::move(constraint), table, std::move(check)});
}

bool txn::pending_on(tree_id table) const
{
    for (const layer& l : m_layers)
        for (const auto& p : l.deferred)
            if (p.table == table)
                return true;
    return false;
}

bool txn::deferred(std::string_view constraint, bool deferrable, bool initially_deferred) const
{
    if (!deferrable)
        return false;
    if (const auto it = m_named_deferred.find(constraint); it != m_named_deferred.end())
        return it->second;
    return m_all_deferred.value_or(initially_deferred);
}

void txn::set_constraints(std::vector<std::string> names, bool deferred, std::function<void(db_error)> done)
{
    if (names.empty())
    {
        m_all_deferred = deferred;
        m_named_deferred.clear();
    }
    else
        for (const std::string& n : names)
            m_named_deferred[n] = deferred;
    if (deferred)
        return done({});
    // Postgres' AfterTriggerSetState: the checks pending for constraints now IMMEDIATE run at once.
    std::vector<deferred_check> now;
    for (layer& l : m_layers)
    {
        auto keep = l.deferred.begin();
        for (auto it = l.deferred.begin(); it != l.deferred.end(); ++it)
        {
            if (names.empty() || std::find(names.begin(), names.end(), it->constraint) != names.end())
                now.push_back(std::move(it->check));
            else
                *keep++ = std::move(*it);
        }
        l.deferred.erase(keep, l.deferred.end());
    }
    std::weak_ptr<txn> self = weak_from_this();
    run_checks(std::move(now), [self, done = std::move(done)](db_error e) {
        auto p = self.lock();
        if (!p)
            return;
        if (!e)
            return done({});
        db_error f = p->fail(e.sqlstate, e.message);
        f.detail = std::move(e.detail);
        done(std::move(f));
    });
}

void txn::run_checks(std::vector<deferred_check> checks, std::function<void(db_error)> done)
{
    struct run
    {
        std::vector<deferred_check> checks;
        size_t at{0};
        db_error err;
        bool looping{false}, answered{false};
        std::function<void(db_error)> done;
    };
    auto r = std::make_shared<run>();
    r->checks = std::move(checks);
    r->done = std::move(done);
    // A check that answers at once is followed by the next in this loop, not a frame deeper: thousands overflowed the stack.
    auto drive = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_drive = drive;
    std::weak_ptr<txn> self = weak_from_this();
    *drive = [r, self, weak_drive] {
        auto keep = weak_drive.lock();
        for (;;)
        {
            if (r->answered)
            {
                r->answered = false;
                if (!self.lock())
                    return;
                if (r->err)
                    return r->done(std::move(r->err));
                ++r->at;
            }
            if (r->at == r->checks.size())
                return r->done({});
            r->looping = true;
            // The answer holds the run alive while the check waits.
            r->checks[r->at]([r, keep](db_error e) {
                r->err = std::move(e);
                r->answered = true;
                if (!r->looping)
                    (*keep)();
            });
            r->looping = false;
            if (!r->answered)
                return;
        }
    };
    (*drive)();
}

void txn::recheck_unique(tree_id index, std::string prefix, std::function<void(db_error)> done)
{
    if (db_error e = usable())
        return done(std::move(e));
    // The own entries under the prefix that stand, then the committed ones this transaction did not touch.
    std::map<std::string, std::optional<std::string>> mine;
    for (const layer& l : m_layers)
    {
        if (const auto sp = l.spilled.find(index); sp != l.spilled.end())
            for (const auto& d : sp->second->dirs)
                for (size_t i = d.lower_bound(prefix); i < d.size() && d.key(i).starts_with(prefix); ++i)
                    if (const uint8_t k = spilled_tree::kind_of(d.flag(i)); k != spilled_tree::lock_only)
                        mine[std::string(d.key(i))] =
                            k == spilled_tree::row ? std::optional<std::string>(std::string()) : std::nullopt;
        const auto tr = l.rows.find(index);
        if (tr == l.rows.end())
            continue;
        for (auto it = tr->second.lower_bound(prefix); it != tr->second.end() && it->first.starts_with(prefix); ++it)
            mine[it->first] = it->second;
    }
    size_t n = 0;
    for (const auto& [k, v] : mine)
        n += v.has_value();
    if (n > 1)
        return done(db_error{"23505", "duplicate key value violates unique constraint"});
    if (created_here(index))
        return done({});
    size_t live = 0;
    auto skip = pending_under(index, prefix, live);
    if (n + live > 1)
        return done(db_error{"23505", "duplicate key value violates unique constraint"});
    auto latest = std::make_shared<snapshot>(m_mgr.m_store.latest());
    std::shared_ptr<cursor> c = m_mgr.m_store.scan(*latest, index, prefix, false);
    recheck_scan(c, latest, index, std::move(prefix), n + live, std::move(skip), std::move(done));
}

void txn::recheck_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                       size_t count, std::shared_ptr<std::set<std::string, std::less<>>> skip,
                       std::function<void(db_error)> done)
{
    for (;;)
    {
        std::string_view k;
        row_view r;
        const step st = c->next(k, r);
        if (st == step::wait)
        {
            std::weak_ptr<txn> self = weak_from_this();
            c->when_ready([self, c, s, index, prefix, count, skip, done]() mutable {
                if (auto p = self.lock())
                    p->recheck_scan(c, s, index, std::move(prefix), count, std::move(skip), std::move(done));
            });
            return;
        }
        if (st != step::row || !k.starts_with(prefix))
            return done({});
        // An entry this transaction wrote or deleted was counted with its own, a pending one before the scan.
        if (own(index, k) || skip->count(k))
            continue;
        if (++count > 1)
            return done(db_error{"23505", "duplicate key value violates unique constraint"});
    }
}

bool txn::wrote() const
{
    if (m_layers.size() != 1 || m_spilled || !m_loads.empty() || !m_run_rows.empty() || !m_feed.empty() ||
        !m_captured.empty())
        return true;
    const layer& l = m_layers.front();
    return !l.rows.empty() || !l.created.empty() || !l.dropped.empty() || !l.spilled.empty() || !l.deferred.empty();
}

void txn::commit(std::function<void(db_error, uint64_t)> done)
{
    if (m_state == state::aborted)
    {
        rollback();
        return done({}, 0);
    }
    if (m_state != state::active)
        return done(usable(), 0);
    // The deferred checks first, each in turn; the first error rolls the transaction back.
    std::vector<deferred_check> checks;
    for (layer& l : m_layers)
        for (auto& c : l.deferred)
            checks.push_back(std::move(c.check));
    for (layer& l : m_layers)
        l.deferred.clear();
    if (checks.empty())
        return commit_now(std::move(done));
    std::weak_ptr<txn> self = weak_from_this();
    run_checks(std::move(checks), [self, done = std::move(done)](db_error e) {
        auto p = self.lock();
        if (!p)
            return;
        if (e)
        {
            p->rollback();
            return done(std::move(e), 0);
        }
        p->commit_now(std::move(done));
    });
}

void txn::commit_empty(std::function<void(db_error, uint64_t)> done)
{
    m_state = state::committed;
    serial_end(true, m_mgr.m_store.latest().at().commit_ts);
    m_mgr.m_locks.release_transaction(m_session);
    // What it read under a lock given up at the log is answered for once it is on the disk.
    if (m_depends_lsn)
        return m_mgr.m_store.when_durable(m_depends_lsn, [done](bool ok) {
            if (ok)
                return done({}, 0);
            done(err_of("53100", "could not write the commit: the disk is full; the database is read-only until there is space"), 0);
        });
    done({}, 0);
}

void txn::commit_now(std::function<void(db_error, uint64_t)> done)
{
    if (m_state != state::active)
    {
        m_build.reset();
        return done(usable(), 0);
    }
    if (!m_build)
    {
        // SERIALIZABLE's last check, after the deferred ones as Postgres makes it.
        if (m_sx)
            if (db_error e = m_mgr.m_ssi->precommit(*m_sx))
            {
                rollback();
                return done(std::move(e), 0);
            }
        // A log of every row cannot name a run's pages, which no restore holds: its rows go in.  A node's log takes
        // them from the pages itself; a prepared commit's record outlives the pages a restart frees, so it takes rows.
        if (m_spilled && !m_runs_read &&
            ((m_mgr.m_store.logs_rows() && !m_mgr.m_store.streams_runs()) || m_preparing))
        {
            auto runs = std::make_shared<run_list>();
            for (const layer& l : m_layers)
                for (const auto& [t, st] : l.spilled)
                    for (const auto& r : st->runs)
                        runs->emplace_back(t, r);
            return read_runs(std::move(runs), 0, nullptr, std::move(done));
        }
        const bool runs_read = std::exchange(m_runs_read, false);
        if ((!m_loads.empty() || (m_spilled && !runs_read)) && !m_loads_ready)
            return seal_loads(std::move(done));
        if (m_preparing && !m_loads.empty())
            return read_loads(std::move(done));
        m_loads_ready = false;
        // A transaction that wrote nothing ends here, without building the commit it does not have.
        if (!wrote())
        {
            set_bytes(0);
            m_mgr.m_spilling.erase(this);
            drop_snapshot();
            if (m_preparing)
            {
                m_prepared.emplace();
                m_prepared->txid = m_id;
                m_prepared->statistics_only = true;
                m_state = state::prepared;
                return done({}, 0);
            }
            return commit_empty(std::move(done));
        }
        m_build = std::make_unique<commit_build>();
        commit_build& b = *m_build;
        b.runs_read = runs_read;
        b.c.txid = m_id;
        b.c.statistics_only = !m_schema_written;
        b.c.feed = std::move(m_feed);
        // A layer's in-memory change of a key a higher layer's spilled run holds is older than the run: it goes, as
        // the runs are applied before the in-memory changes.
        if (m_spilled)
            for (size_t lo = 0; lo + 1 < m_layers.size(); ++lo)
                for (auto& [t, rows] : m_layers[lo].rows)
                    for (size_t hi = lo + 1; hi < m_layers.size(); ++hi)
                        if (const auto sp = m_layers[hi].spilled.find(t); sp != m_layers[hi].spilled.end())
                            std::erase_if(rows, [&](const auto& e) {
                                size_t d = 0, x = 0;
                                return sp->second->find(e.first, d, x);
                            });
        // The write set moved, not copied: a load of millions of rows holds each key and row once.
        b.flat = std::move(m_layers.front().rows);
        m_layers.front().rows.clear();
        std::vector<tree_id> created;
        for (layer& l : m_layers)
        {
            for (auto& [t, st] : l.spilled)
                b.runs.push_back(st);
            for (auto& [t, rows] : l.rows)
                for (auto& [k, v] : rows)
                    b.flat[t][k] = std::move(v);
            l.rows.clear();
            created.insert(created.end(), l.created.begin(), l.created.end());
            b.dropped_all.insert(b.dropped_all.end(), l.dropped.begin(), l.dropped.end());
        }
        const auto in = [](const std::vector<tree_id>& v, tree_id t) { return std::find(v.begin(), v.end(), t) != v.end(); };
        for (const tree_id t : created)
            if (!in(b.dropped_all, t))
                b.c.created.push_back(t);
        for (const tree_id t : b.dropped_all)
            if (!in(created, t))
                b.c.dropped.push_back(t);
        size_t total = 0;
        for (const auto& [t, rows] : b.flat)
            total += rows.size();
        for (const auto& [t, rows] : m_run_rows)
            total += rows.size();
        b.c.changes.reserve(total);
    }
    if (!build_changes())
    {
        std::weak_ptr<txn> self = weak_from_this();
        return m_mgr.m_store.next_turn([self, done] {
            if (auto p = self.lock())
                p->commit_now(done);
        });
    }
    const std::unique_ptr<commit_build> built = std::move(m_build);
    db::commit c = std::move(built->c);
    c.in_order = true;
    const std::vector<tree_id>& dropped_trees = built->dropped_all;
    std::vector<std::shared_ptr<spilled_tree>>& runs = built->runs;
    const bool runs_read = built->runs_read;
    const auto in = [](const std::vector<tree_id>& v, tree_id t) { return std::find(v.begin(), v.end(), t) != v.end(); };
    // The feed's rows named by reference get their places now that the changes are in order (logical_log::encode).
    for (const captured& x : m_captured)
        if (x.ref)
        {
            const auto it = std::lower_bound(c.changes.begin(), c.changes.end(), x, [](const change& a, const captured& k) {
                return a.tree != k.tree ? a.tree < k.tree : std::string_view(a.key) < std::string_view(k.key);
            });
            // A key not among them is named past their end, which its reader refuses rather than read another's row.
            const bool found = it != c.changes.end() && it->tree == x.tree && it->key == x.key;
            socketley::bytes::append_uvarint(c.feed, static_cast<uint64_t>(found ? it - c.changes.begin() : c.changes.size()));
        }
    // The loads, sealed and synced by now; one of a tree dropped again gives its pages back as it goes.
    std::vector<std::shared_ptr<bulk_load>> kept;
    for (const auto& st : runs)
        if (!runs_read && !in(dropped_trees, st->tree))
            for (const auto& r : st->runs)
            {
                c.deltas.push_back(loaded_tree{st->tree, r->root(), r->pages(), r->id()});
                kept.push_back(r);
            }
    for (auto& [t, l] : m_loads)
    {
        if (in(dropped_trees, t))
            continue;
        c.loaded.push_back(loaded_tree{t, l.load->root(), l.load->pages(), l.load->id()});
        kept.push_back(l.load);
    }
    m_loads.clear();
    // A load's rows and a catalog change are not pending ones: a waiter for its locks reads the published state.
    // Nor are a spilled run's rows, which the store reads from their pages only as it applies them.
    const bool late_locks = !c.loaded.empty() || !c.deltas.empty() || in(built->trees, catalog_tree);
    for (const loaded_tree& l : c.loaded)
        if (m_mgr.m_gone.count(l.tree))
        {
            rollback();
            return done(err_of("40001", "could not serialize access: a table this transaction changed has been dropped"), 0);
        }
    // A change of a tree an earlier commit dropped would reach the log and break the store; this commit fails alone.
    for (const tree_id t : built->trees)
        if (m_mgr.m_gone.count(t))
        {
            rollback();
            return done(err_of("40001", "could not serialize access: a table this transaction changed has been dropped"), 0);
        }
    for (const loaded_tree& x : c.deltas)
        if (m_mgr.m_gone.count(x.tree))
        {
            rollback();
            return done(err_of("40001", "could not serialize access: a table this transaction changed has been dropped"), 0);
        }
    // A prepared commit's drops are gone once COMMIT PREPARED hands it on.
    if (!m_preparing)
        m_mgr.m_gone.insert(c.dropped.begin(), c.dropped.end());
    m_layers.clear();
    m_layers.emplace_back();
    set_bytes(0);
    // The spilled runs answer for their row locks until the commit is published and the locks go.
    m_mgr.m_spilling.erase(this);
    m_spilled = false;
    // Prepared: the commit waits for COMMIT PREPARED, its rows all in it, its SERIALIZABLE record kept for then.
    if (m_preparing)
    {
        drop_snapshot();
        m_prepared = std::move(c);
        m_state = state::prepared;
        return done({}, 0);
    }
    if (!runs.empty())
        m_mgr.m_spill_held[m_session] = std::move(runs);
    drop_snapshot();
    lock_manager& locks = m_mgr.m_locks;
    const uint64_t session = m_session;
    if (c.changes.empty() && c.created.empty() && c.dropped.empty() && c.loaded.empty() && c.deltas.empty())
        return commit_empty(std::move(done));
    m_state = state::committing;
    std::weak_ptr<txn> self = weak_from_this();
    txn_manager& mgr = m_mgr;
    std::vector<db::commit> one;
    one.push_back(std::move(c));
    auto early = std::make_shared<bool>(false);
    ssi_txn* sx = std::exchange(m_sx, nullptr);
    m_mgr.m_store.commit(std::move(one), [self, &locks, &mgr, session, done, early, kept, sx](bool ok, std::vector<uint64_t> ts) {
        // A load its commit carries keeps its pages; one whose commit failed gives them back.
        if (ok)
            for (const auto& l : kept)
                l->keep();
        if (sx)
        {
            if (ok)
                mgr.m_ssi->committed(*sx, ts.empty() ? mgr.m_store.latest().at().commit_ts : ts[0]);
            else
                mgr.m_ssi->aborted(*sx);
            mgr.release_serializable();
        }
        if (auto p = self.lock())
        {
            p->m_state = ok ? state::committed : state::rolled_back;
            p->m_commit_lsn = ok ? mgr.m_store.answer_lsn() : 0;
        }
        mgr.m_spill_held.erase(session);
        if (!*early)
            locks.release_transaction(session);
        std::string state, message;
        if (ok)
            done({}, ts.empty() ? 0 : ts[0]);
        else if (mgr.m_store.commit_refusal(state, message))
            done(err_of(state, message), 0);
        else
            done(err_of("53100", "could not write the commit: the disk is full; the database is read-only until there is space"), 0);
        mgr.enforce_bound();
    });
    // In the log now (early lock release): a waiter reads these rows as pending, and its own answer, coming after
    // this bundle in the log, waits for the disk as this one's does.  The answer here still waits for the disk.
    if (auto p = self.lock(); p && !late_locks && p->m_state == state::committing && m_mgr.m_store.pending_at_log())
    {
        *early = true;
        locks.release_transaction(session);
    }
}

bool txn::build_changes()
{
    commit_build& b = *m_build;
    turn_slice slice;
    while (!b.flat.empty() || !m_run_rows.empty())
    {
        const bool f = !b.flat.empty(), r = !m_run_rows.empty();
        const tree_id t = f && (!r || b.flat.begin()->first <= m_run_rows.begin()->first) ? b.flat.begin()->first
                                                                                          : m_run_rows.begin()->first;
        auto* newer = f && b.flat.begin()->first == t ? &b.flat.begin()->second : nullptr;
        auto* older = r && m_run_rows.begin()->first == t ? &m_run_rows.begin()->second : nullptr;
        // A dropped tree's rows go with the drop.
        const bool dropped = std::find(b.dropped_all.begin(), b.dropped_all.end(), t) != b.dropped_all.end();
        for (;;)
        {
            const bool hn = newer && !newer->empty(), ho = older && !older->empty();
            if (!hn && !ho)
                break;
            if (slice.spent())
                return false;
            const int cmp = !hn ? 1 : !ho ? -1 : newer->begin()->first.compare(older->begin()->first);
            auto node = cmp <= 0 ? newer->extract(newer->begin()) : older->extract(older->begin());
            if (cmp == 0)
                older->erase(older->begin());
            if (dropped)
                continue;
            if (b.trees.empty() || b.trees.back() != t)
                b.trees.push_back(t);
            b.c.changes.push_back(change{t, std::move(node.key()), std::move(node.mapped())});
        }
        if (newer)
            b.flat.erase(b.flat.begin());
        if (older)
            m_run_rows.erase(m_run_rows.begin());
    }
    return true;
}

bool txn::pending_row(tree_id t, std::string_view key, std::optional<std::string>& row)
{
    bool found = false;
    m_mgr.m_store.pending(t, key, true, [&](const store::pending_row& r) {
        row = *r.row;
        m_depends_lsn = std::max(m_depends_lsn, r.lsn);
        found = true;
        return false;
    });
    return found;
}

std::shared_ptr<std::set<std::string, std::less<>>> txn::pending_under(tree_id t, std::string_view prefix, size_t& live)
{
    auto keys = std::make_shared<std::set<std::string, std::less<>>>();
    m_mgr.m_store.pending(t, prefix, false, [&](const store::pending_row& r) {
        keys->emplace(r.key);
        m_depends_lsn = std::max(m_depends_lsn, r.lsn);
        // An entry this transaction wrote or deleted since is its own, counted with its own.
        if (r.row->has_value() && !own(t, r.key))
            ++live;
        return true;
    });
    return keys;
}

void txn::prepare(std::function<void(db_error)> done)
{
    m_preparing = true;
    std::weak_ptr<txn> self = weak_from_this();
    commit([self, done = std::move(done)](db_error e, uint64_t) {
        if (auto p = self.lock(); p && !p->is_prepared())
            p->m_preparing = false;
        done(std::move(e));
    });
}

void txn::read_loads(std::function<void(db_error, uint64_t)> done)
{
    // Each load's rows into the commit as rows, its pages given back: a record cannot keep pages across a restart.
    auto loads = std::make_shared<run_list>();
    for (auto& [t, l] : m_loads)
        loads->emplace_back(t, l.load);
    m_loads.clear();
    m_loads_ready = false;
    struct reader
    {
        static void go(std::weak_ptr<txn> self, std::shared_ptr<run_list> loads, size_t i, std::shared_ptr<cursor> cur,
                       std::function<void(db_error, uint64_t)> done)
        {
            auto p = self.lock();
            if (!p)
                return;
            for (; i < loads->size(); ++i, cur.reset())
            {
                const auto& [t, load] = (*loads)[i];
                if (!cur)
                    cur = p->m_mgr.m_store.scan_at(load->root(), {}, false);
                auto& rows = p->m_run_rows[t];
                for (step st = step::row; cur && st != step::end;)
                {
                    std::string_view k;
                    row_view v;
                    st = cur->next(k, v);
                    if (st == step::wait)
                    {
                        cursor& c = *cur;
                        return c.when_ready([self, loads, i, cur = std::move(cur), done = std::move(done)]() mutable {
                            go(std::move(self), std::move(loads), i, std::move(cur), std::move(done));
                        });
                    }
                    if (st == step::error)
                        cur.reset();
                    else if (st == step::row)
                        rows.emplace(std::string(k), std::string(v.bytes));
                }
                if (!cur)
                {
                    p->m_run_rows.clear();
                    p->rollback();
                    return done(err_of("XX000", "could not read the rows this transaction loaded"), 0);
                }
            }
            p->commit_now(std::move(done));
        }
    };
    reader::go(weak_from_this(), std::move(loads), 0, nullptr, std::move(done));
}

void txn::rollback()
{
    if (finished() || m_state == state::committing)
        return;
    // The lock waits it cancels answer their statements, which may let go of this transaction before it returns.
    const auto keep = weak_from_this().lock();   // empty from ~txn, which has no owner left to drop it
    m_prepared.reset();
    m_preparing = false;
    m_loads.clear();
    m_layers.clear();
    m_layers.emplace_back();
    m_build.reset();
    m_run_rows.clear();
    m_spilled = false;
    m_mgr.m_spilling.erase(this);
    m_captured = {};
    m_captured_bytes = 0;
    m_spill.reset();
    set_bytes(0);
    drop_snapshot();
    m_state = state::rolled_back;
    serial_end(false, 0);
    m_mgr.m_locks.cancel(m_session);
    m_mgr.m_locks.release_transaction(m_session);
}

void txn::end_snapshot()
{
    drop_snapshot();
    m_fatal = true;
    if (m_state == state::active)
        m_unreported = err_of("72000", "snapshot too old: the version store reached its bound");
    // A statement waiting for a lock hears it now, which may let go of this transaction; then the changes and locks go.
    const auto keep = weak_from_this().lock();
    m_mgr.m_locks.cancel(m_session);
    m_state = state::aborted;
    m_loads.clear();
    while (m_layers.size() > 1)
        m_layers.pop_back();
    m_layers[0] = layer{};
    m_spilled = false;
    m_mgr.m_spilling.erase(this);
    m_captured = {};
    m_captured_bytes = 0;
    m_spill.reset();
    set_bytes(0);
    m_mgr.m_locks.release_transaction(m_session);
}

// ── loads (db_bulk.h) ───────────────────────────────────────────────────────

bool txn::load_ready(tree_id t, std::function<void()> then)
{
    const auto it = m_loads.find(t);
    if (it == m_loads.end())
        return true;
    loaded& l = it->second;
    if (l.load->sealed() || !l.failed.empty())
        return true;
    l.open = false;
    if (!l.sealing)
    {
        l.sealing = true;
        std::weak_ptr<txn> self = weak_from_this();
        std::weak_ptr<bulk_load> wl = l.load;
        auto sync = std::make_shared<bool>(true);
        l.load->seal([self, t, wl, sync](std::string why, std::optional<bulk_load::duplicate> dup) {
            auto p = self.lock();
            auto load = wl.lock();
            if (!p || !load)
                return;
            const auto at = p->m_loads.find(t);
            if (at == p->m_loads.end() || at->second.load != load)
                return;
            loaded& x = at->second;
            x.sealing = false;
            if (dup)
            {
                x.dup = std::move(dup);
                x.failed = "duplicate key value violates unique constraint";
            }
            else if (!why.empty())
                x.failed = std::move(why);
            if (*sync)
                return;
            for (auto& w : std::exchange(x.waiting, {}))
                w();
        });
        *sync = false;
        if (l.load->sealed() || !l.failed.empty())
            return true;
    }
    if (then)
        l.waiting.push_back(std::move(then));
    return false;
}

step txn::load_cursor(txn_cursor& c)
{
    const auto it = m_loads.find(c.m_load);
    if (it == m_loads.end())
        return step::error;
    if (!load_ready(c.m_load, {}))
        return step::wait;
    if (!it->second.failed.empty())
    {
        m_read_error = err_of(it->second.dup ? "23505" : "XX000", it->second.failed);
        return step::error;
    }
    c.m_store = m_mgr.m_store.scan_at(it->second.load->root(), c.m_from, c.m_reverse);
    return c.m_store ? step::row : step::error;
}

void txn::drop_loads(uint32_t from_level)
{
    std::erase_if(m_loads, [from_level](const auto& l) { return l.second.level >= from_level; });
}

bool txn::wants_load(tree_id t, const load_hint& hint) const
{
    // A store that logs every row (--archive, a node of a cluster) takes none: asked at each row, the look over the
    // own rows before it made a large COPY quadratic.
    if (m_stmt_view || m_mgr.mirror() || dropped(t) || !m_mgr.m_store.takes_loads())
        return false;
    const auto& top = m_layers.back().rows;
    const auto rows = top.find(t);
    const size_t n = rows == top.end() ? 0 : rows->second.size();
    if (n < load_after)
        return false;
    if (const auto r = m_load_refused.find(t); r != m_load_refused.end() && n < 2 * r->second)
        return false;
    return hint.copy || created_here(t);
}

void txn::try_load(tree_id t, load_hint hint, std::function<void()> then)
{
    auto trees = std::make_shared<std::vector<tree_id>>();
    trees->push_back(t);
    for (const tree_id x : hint.indexes)
        trees->push_back(x);
    const auto refuse = [this, t, &then] {
        const auto& top = m_layers.back().rows;
        const auto rows = top.find(t);
        m_load_refused[t] = rows == top.end() ? load_after : rows->second.size();
        then();
    };
    // Every own row of the trees is in the newest layer, which the loads then belong to; no key is too long for one.
    for (const tree_id x : *trees)
    {
        if (m_loads.count(x) || dropped(x) ||
            std::ranges::any_of(m_layers, [x](const layer& l) { return l.spilled.count(x) != 0; }))
            return refuse();
        for (size_t k = 0; k + 1 < m_layers.size(); ++k)
            if (m_layers[k].rows.count(x))
                return refuse();
        if (const auto r = m_layers.back().rows.find(x); r != m_layers.back().rows.end())
            for (const auto& [k, v] : r->second)
                if (k.size() > max_key)
                    return refuse();
    }
    // A table made here is this transaction's alone, its indexes too.
    if (created_here(t))
    {
        for (const tree_id x : *trees)
            if (!created_here(x))
                return refuse();
        start_loads(*trees);
        return then();
    }
    // Another table must be empty, and stay so: a lock that lets readers in and no other writer, taken only if no
    // writer holds the table now, so a load never waits.  Empty before the lock and again under it.
    std::weak_ptr<txn> self = weak_from_this();
    empty_trees(trees, 0, [self, t, trees, then](bool empty) {
        auto p = self.lock();
        if (!p)
            return;
        const auto no = [&] {
            const auto& top = p->m_layers.back().rows;
            const auto rows = top.find(t);
            p->m_load_refused[t] = rows == top.end() ? load_after : rows->second.size();
            then();
        };
        if (!empty || p->m_state != state::active)
            return no();
        const lock_status st = p->m_mgr.m_locks.acquire(
            p->request(lock_kind::table, t, {}, static_cast<uint8_t>(table_mode::share_row_exclusive), lock_wait::nowait),
            [](lock_status) {});
        if (st != lock_status::granted)
            return no();
        p->empty_trees(trees, 0, [self, trees, then, t](bool still) {
            auto q = self.lock();
            if (!q)
                return;
            if (!still || q->m_state != state::active)
            {
                const auto& top = q->m_layers.back().rows;
                const auto rows = top.find(t);
                q->m_load_refused[t] = rows == top.end() ? load_after : rows->second.size();
                return then();
            }
            q->start_loads(*trees);
            then();
        });
    });
}

void txn::empty_trees(std::shared_ptr<std::vector<tree_id>> trees, size_t i, std::function<void(bool)> done)
{
    for (; i < trees->size(); ++i)
    {
        const tree_id x = (*trees)[i];
        bool pending = false;
        m_mgr.m_store.pending(x, {}, false, [&](const store::pending_row&) {
            pending = true;
            return false;
        });
        if (pending)
            return done(false);
        // No row at the newest state, nor at this transaction's snapshot, which its reads of the tree would show.
        auto latest = std::make_shared<snapshot>(m_mgr.m_store.latest());
        for (snapshot* s : {latest.get(), m_snap.valid() ? &m_snap : nullptr})
        {
            if (!s)
                continue;
            std::shared_ptr<cursor> c = m_mgr.m_store.scan(*s, x, {}, false);
            std::string_view k;
            row_view r;
            const step st = c->next(k, r);
            if (st == step::wait)
            {
                std::weak_ptr<txn> self = weak_from_this();
                return c->when_ready([self, c, latest, trees, i, done]() mutable {
                    if (auto p = self.lock())
                        p->empty_trees(std::move(trees), i, std::move(done));
                });
            }
            if (st != step::end)
                return done(false);
        }
    }
    done(true);
}

void txn::start_loads(const std::vector<tree_id>& trees)
{
    std::vector<std::shared_ptr<bulk_load>> loads;
    for (size_t k = 0; k < trees.size(); ++k)
    {
        // The table's keys come in order; its index entries in any.
        auto l = m_mgr.m_store.load(k == 0);
        if (!l)
            return;
        loads.push_back(std::move(l));
    }
    constexpr uint64_t entry_cost = 448;
    layer& top = m_layers.back();
    for (size_t k = 0; k < trees.size(); ++k)
    {
        // The own rows so far go first, in their order; a deletion of one leaves nothing, as the tree was empty.
        if (const auto r = top.rows.find(trees[k]); r != top.rows.end())
        {
            uint64_t freed = 0;
            for (const auto& [key, row] : r->second)
            {
                freed += entry_cost + key.size() + (row ? row->size() : 0);
                if (row)
                    loads[k]->add(key, &*row);
            }
            top.rows.erase(r);
            freed = std::min(freed, top.bytes);
            top.bytes -= freed;
            set_bytes(m_bytes - std::min(freed, m_bytes));
        }
        loaded l;
        l.load = std::move(loads[k]);
        l.level = depth();
        m_loads[trees[k]] = std::move(l);
    }
}

void txn::read_own(tree_id t, std::string key, std::function<void(step, std::string)> done)
{
    std::weak_ptr<txn> self = weak_from_this();
    std::string row;
    const step st = get(t, key, row, [self, t, key, done]() mutable {
        if (auto p = self.lock())
            p->read_own(t, std::move(key), std::move(done));
    });
    if (st != step::wait)
        done(st, std::move(row));
}

void txn::insert_over_load(tree_id t, std::string key, std::string row, std::function<void(db_error)> done, bool probe)
{
    std::weak_ptr<txn> self = weak_from_this();
    read_own(t, key, [self, t, key, row = std::move(row), done, probe](step s, std::string) mutable {
        auto p = self.lock();
        if (!p)
            return;
        if (s == step::error)
            return done(p->m_state == state::active ? p->fail(p->read_error().sqlstate.empty() ? "XX000" : p->read_error().sqlstate,
                                                            p->read_error().message)
                                                    : p->usable());
        if (s == step::row)
            return done(probe ? db_error{"23505", "duplicate key value violates unique constraint", {}}
                              : p->fail("23505", "duplicate key value violates unique constraint"));
        done(p->write(t, key, std::move(row)));
    });
}

void txn::after_load(std::function<void(db_error)> done)
{
    if (!load_behind([self = weak_from_this(), done]() mutable {
            if (auto p = self.lock())
                p->after_load(std::move(done));
        }))
        done({});
}

bool txn::store_held_back() const
{
    return m_mgr.m_store.held_back();
}

void txn::when_caught_up(std::function<void()> then)
{
    m_mgr.m_store.when_caught_up(std::move(then));
}

bool txn::load_waits() const
{
    return held_back() || std::ranges::any_of(m_loads, [](const auto& x) { return x.second.load->busy(); });
}

bool txn::load_behind(std::function<void()> then)
{
    if (held_back())
    {
        when_caught_up(std::move(then));
        return true;
    }
    for (auto& [t, l] : m_loads)
        if (l.load->busy())
        {
            l.load->when_idle(std::move(then));
            return true;
        }
    return false;
}

bool txn::load_tree(tree_id t, bool ascending)
{
    if (m_state != state::active || m_stmt_view || m_mgr.mirror() || !created_here(t) || m_loads.count(t) ||
        std::ranges::any_of(m_layers, [t](const layer& l) { return l.rows.count(t) != 0 || l.spilled.count(t) != 0; }))
        return false;
    auto l = m_mgr.m_store.load(ascending);
    if (!l)
        return false;
    loaded x;
    x.load = std::move(l);
    x.level = depth();
    m_loads[t] = std::move(x);
    return true;
}

db_error txn::load_put(tree_id t, std::string_view key, std::string row, uint32_t unique)
{
    if (db_error e = writable())
        return e;
    if (db_error e = serial_write(t, key))
        return e;
    if (const auto l = m_loads.find(t); l != m_loads.end())
    {
        bulk_load& b = *l->second.load;
        if (takes_load(l->second) && key.size() <= max_key &&
            (b.kind() == bulk_load::order::any || b.rows() == 0 || key > b.last()))
        {
            b.add(key, &row, unique);
            return {};
        }
        l->second.open = false;
    }
    return write(t, key, std::move(row));
}

void txn::finish_load(tree_id t, std::function<void(db_error, std::optional<bulk_load::duplicate>)> done)
{
    const auto it = m_loads.find(t);
    if (it == m_loads.end())
        return done({}, std::nullopt);
    std::weak_ptr<txn> self = weak_from_this();
    if (!load_ready(t, [self, t, done] {
            if (auto p = self.lock())
                p->finish_load(t, done);
        }))
        return;
    if (it->second.dup)
    {
        // Not failed yet: the caller reads the rows the duplicate names for its message first.
        auto dup = it->second.dup;
        return done(err_of("23505", it->second.failed), std::move(dup));
    }
    if (!it->second.failed.empty())
        return done(fail("XX000", it->second.failed), std::nullopt);
    done({}, std::nullopt);
}

void txn::read_runs(std::shared_ptr<run_list> runs, size_t i, std::shared_ptr<cursor> cur,
                    std::function<void(db_error, uint64_t)> done)
{
    turn_slice slice;
    for (; i < runs->size(); ++i, cur.reset())
    {
        if (m_state != state::active)
        {
            m_run_rows.clear();
            return done(usable(), 0);
        }
        const auto& [t, run] = (*runs)[i];
        if (!cur)
            cur = m_mgr.m_store.scan_at(run->root(), {}, false);
        auto& rows = m_run_rows[t];
        for (step st = step::row; cur && st != step::end;)
        {
            // Past the turn's slice the rest goes on in the next turn, as a page still to read would.
            if (slice.spent())
            {
                std::weak_ptr<txn> self = weak_from_this();
                return m_mgr.m_store.next_turn([self, runs, i, cur, done] {
                    if (auto p = self.lock())
                        p->read_runs(runs, i, cur, done);
                });
            }
            std::string_view k;
            row_view v;
            st = cur->next(k, v);
            if (st == step::wait)
            {
                std::weak_ptr<txn> self = weak_from_this();
                cursor& c = *cur;
                return c.when_ready([self, runs, i, cur = std::move(cur), done = std::move(done)]() mutable {
                    if (auto p = self.lock())
                        p->read_runs(std::move(runs), i, std::move(cur), std::move(done));
                });
            }
            if (st == step::error)
                cur.reset();
            else if (st == step::row && !v.bytes.empty())
                rows.insert_or_assign(rows.end(), std::string(k), v.bytes[0] == spill_deleted
                                                          ? std::nullopt
                                                          : std::optional<std::string>(v.bytes.substr(1)));
        }
        if (!cur)
        {
            m_run_rows.clear();
            rollback();
            return done(err_of("XX000", "could not read the rows this transaction moved to pages"), 0);
        }
    }
    m_runs_read = true;
    commit_now(std::move(done));
}

void txn::seal_loads(std::function<void(db_error, uint64_t)> done)
{
    std::weak_ptr<txn> self = weak_from_this();
    for (auto& [t, l] : m_loads)
    {
        if (!load_ready(t, [self, done] {
                if (auto p = self.lock())
                    p->seal_loads(done);
            }))
            return;
        if (!l.failed.empty())
        {
            db_error e = err_of(l.dup ? "23505" : "XX000", l.failed);
            rollback();
            return done(std::move(e), 0);
        }
    }
    // Every page on the disk and synced before the commit that names them goes into the log.
    std::vector<std::shared_ptr<bulk_load>> runs;
    for (const layer& l : m_layers)
        for (const auto& [t, st] : l.spilled)
            runs.insert(runs.end(), st->runs.begin(), st->runs.end());
    auto left = std::make_shared<size_t>(m_loads.size() + runs.size() + 1);
    auto good = std::make_shared<bool>(true);
    const auto full = [] {
        return err_of("53100", "could not write the commit: the disk is full; the database is read-only until there is space");
    };
    auto all = [self, done, left, good, full](bool ok) {
        *good = *good && ok;
        if (--*left != 0)
            return;
        auto p = self.lock();
        if (!p)
            return;
        if (!*good || p->m_state != state::active)
        {
            db_error e = p->m_state == state::active ? full() : p->usable();
            p->rollback();
            return done(std::move(e), 0);
        }
        p->m_mgr.m_store.sync_loads([self, done, full](bool synced) {
            auto q = self.lock();
            if (!q)
                return;
            if (!synced || q->m_state != state::active)
            {
                db_error e = q->m_state == state::active ? full() : q->usable();
                q->rollback();
                return done(std::move(e), 0);
            }
            q->m_loads_ready = true;
            q->commit_now(done);
        });
    };
    for (auto& [t, l] : m_loads)
        l.load->when_written(all);
    for (const auto& r : runs)
        r->when_written(all);
    all(true);
}

}   // namespace socketley::sql::db
