#include "fs_handles.h"

#include <algorithm>

#include "../util/byte_codec.h"

namespace socketley::fs
{

namespace
{

// The file a key of the table is of: itself, or the file of a named stream's `<file>\0\0<stream>` (table_key).
std::string_view file_part(std::string_view k)
{
    const size_t stream = k.find(std::string_view("\0\0", 2));
    return stream == std::string_view::npos ? k : k.substr(0, stream);
}

constexpr uint32_t read_data = 0x00000001, write_data = 0x00000002, append_data = 0x00000004, execute = 0x00000020,
                   del = 0x00010000, maximum_allowed = 0x02000000, generic_all = 0x10000000,
                   generic_execute = 0x20000000, generic_write = 0x40000000, generic_read = 0x80000000;

// A key's locks a message may carry, far past what one file is locked in.
constexpr uint32_t max_ranges = 1u << 16;
constexpr size_t max_key = 4096, max_lease_key = 64;

// What a lease may be granted as: reading first, then handles or writes or both (MS-SMB2 2.2.13.2.8).
uint32_t grantable(uint32_t s)
{
    s &= cache_read | cache_handle | cache_write;
    return s & cache_read ? s : 0;
}

// The last byte of a range as MS-FSA 2.1.4.10 counts it, offset + length - 1 (the byte before it for a range of no
// length), held at the end of the 64-bit space by a range an I/O would carry past it.
uint64_t last_of(uint64_t off, uint64_t len)
{
    if (len == 0)
        return off - 1;
    return off + (len - 1) < off ? ~uint64_t{0} : off + (len - 1);
}

// MS-FSA 2.1.4.10: the range {0, 0} meets no lock, and two ranges meet when each begins at or before the other's
// last byte.
bool overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen)
{
    if ((a == 0 && alen == 0) || (b == 0 && blen == 0))
        return false;
    return a <= last_of(b, blen) && last_of(a, alen) >= b;
}

// MS-FSA 2.1.4.10 with lock intent: another open's exclusive lock refuses every lock, an exclusive one refuses even
// its own open's exclusive request, and a shared one refuses any exclusive request.
bool refuses(const range_lock& held, uint64_t id, const range_req& want)
{
    if (!overlap(want.off, want.len, held.off, held.len))
        return false;
    return want.exclusive || (held.exclusive && held.id != id);
}

const std::vector<range_lock> no_ranges;

}   // namespace

bool range_blocked(const std::vector<range_lock>& held, uint64_t id, uint64_t off, uint64_t len, bool write)
{
    // MS-FSA 2.1.4.10 without lock intent: exclusive locks block all access of other opens, shared ones every write;
    // a read or a write of no bytes completes before locks are looked at (MS-FSA 2.1.5.2, 2.1.5.3).
    if (len == 0)
        return false;
    for (const range_lock& l : held)
    {
        if (!overlap(off, len, l.off, l.len))
            continue;
        if (write ? !(l.exclusive && l.id == id) : (l.exclusive && l.id != id))
            return true;
    }
    return false;
}

std::string encode_state(std::string_view key, const std::vector<range_lock>& held, const std::vector<lease_entry>& leases)
{
    bytes::writer w;
    w.bytes(key);
    w.u32(static_cast<uint32_t>(held.size()));
    for (const range_lock& l : held)
    {
        w.u64(l.id);
        w.u64(l.off);
        w.u64(l.len);
        w.flag(l.exclusive);
    }
    w.u32(static_cast<uint32_t>(leases.size()));
    for (const lease_entry& l : leases)
    {
        w.bytes(l.key);
        w.u32(l.state);
        w.flag(l.level_only);
    }
    return w.take();
}

bool decode_state(std::string_view in, std::string& key, std::vector<range_lock>& held, std::vector<lease_entry>& leases)
{
    bytes::reader r(in);
    uint32_t n = 0;
    if (!r.bytes(key, max_key) || !r.u32(n) || n > max_ranges || r.left() < 25ull * n)
        return false;
    held.clear();
    held.reserve(n);
    for (uint32_t i = 0; i < n; ++i)
    {
        range_lock l;
        if (!r.u64(l.id) || !r.u64(l.off) || !r.u64(l.len) || !r.flag(l.exclusive))
            return false;
        held.push_back(l);
    }
    if (!r.u32(n) || n > max_ranges || r.left() < 9ull * n)
        return false;
    leases.clear();
    leases.reserve(n);
    for (uint32_t i = 0; i < n; ++i)
    {
        lease_entry l;
        if (!r.bytes(l.key, max_lease_key) || !r.u32(l.state) || l.state > (cache_read | cache_handle | cache_write) ||
            !r.flag(l.level_only))
            return false;
        leases.push_back(std::move(l));
    }
    return r.left() == 0;
}

bool breaks_on_write(const std::vector<lease_entry>& leases, std::string_view mine)
{
    for (const lease_entry& l : leases)
        if ((mine.empty() || l.key != mine || l.level_only) && (l.state & (cache_read | cache_write)))
            return true;
    return false;
}

uint32_t uses_of_access(uint32_t a, bool writable)
{
    uint32_t u = 0;
    if (a & (read_data | execute | generic_read | generic_execute | generic_all | maximum_allowed))
        u |= use_read;
    if (a & (write_data | append_data | generic_write | generic_all) || (writable && (a & maximum_allowed)))
        u |= use_write;
    if (a & (del | generic_all) || (writable && (a & maximum_allowed)))
        u |= use_delete;
    return u;
}

fs_err handle_table::admit(std::string_view key, uint64_t id, uint32_t uses, uint32_t shares)
{
    if (moving(key))
        return fs_err::sharing;
    if (m_delete_pending.contains(std::string(key)))
        return fs_err::delete_pending;
    uses &= use_all;
    shares &= use_all;
    auto& list = m_opens[std::string(key)];
    if (uses != 0)
        for (const open_entry& e : list)
            if (e.uses != 0 && ((uses & ~e.shares) != 0 || (e.uses & ~shares) != 0))
            {
                if (list.empty())
                    m_opens.erase(std::string(key));
                return fs_err::sharing;
            }
    open_entry e;
    e.id = id;
    e.uses = uses;
    e.shares = shares;
    list.push_back(std::move(e));
    m_keys[id] = std::string(key);
    return fs_err::ok;
}

bool handle_table::drop_ranges(uint64_t id, const std::string& key)
{
    const auto it = m_ranges.find(key);
    if (it == m_ranges.end())
        return false;
    const size_t n = std::erase_if(it->second, [id](const range_lock& l) { return l.id == id; });
    if (it->second.empty())
        m_ranges.erase(it);
    return n != 0;
}

std::vector<std::string> handle_table::release(uint64_t id)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return {};
    std::vector<std::string> changed;
    bool lease_gone = false;
    const auto it = m_opens.find(k->second);
    if (it != m_opens.end())
        for (const open_entry& e : it->second)
            if (e.id == id && !e.lease.empty())
                lease_gone = let_go_lease(k->second, e.lease, id);
    if (drop_ranges(id, k->second) || lease_gone)
        changed.push_back(k->second);
    if (it != m_opens.end())
    {
        std::erase_if(it->second, [id](const open_entry& e) { return e.id == id; });
        if (it->second.empty())
        {
            // A stream's last open: its file no longer judges a delete against it.
            if (const std::string_view file = file_part(k->second); file.size() != k->second.size())
                if (const auto st = m_streams_of.find(std::string(file)); st != m_streams_of.end())
                {
                    st->second.erase(k->second);
                    if (st->second.empty())
                        m_streams_of.erase(st);
                }
            m_opens.erase(it);
        }
    }
    m_keys.erase(k);
    return changed;
}

fs_err handle_table::set_delete_pending(uint64_t id, bool on)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    if (on)
        m_delete_pending.insert(k->second);
    else
        m_delete_pending.erase(k->second);
    return fs_err::ok;
}

fs_err handle_table::set_delete_pending(uint64_t id, bool on, int64_t now_ms, std::vector<lease_break>& breaks,
                                        std::string& key)
{
    const fs_err e = set_delete_pending(id, on);
    if (e != fs_err::ok || !on)
        return e;
    key = m_keys.at(id);
    std::string mine;
    if (const auto op = m_opens.find(key); op != m_opens.end())
        for (const open_entry& o : op->second)
            if (o.id == id)
                mine = o.lease;
    if (const auto ls = m_leases.find(key); ls != m_leases.end())
        for (lease& l : ls->second)
            if (l.key != mine && !l.breaking && !l.level_only && (l.state & cache_handle))
                break_to(l, grantable(l.state & ~cache_handle), now_ms, breaks);
    return fs_err::ok;
}

std::vector<std::string> handle_table::release(uint64_t id, bool& remove_now, bool* remove_stream)
{
    remove_now = false;
    if (remove_stream)
        *remove_stream = false;
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return {};
    // The file an entry is of goes once neither it nor any of its named streams is open (MS-FSA 2.1.5.4: a stream's
    // open keeps its file; smbtorture smb2.streams.delete), whichever of them closes last.
    const std::string key = k->second;
    const std::string file(file_part(key));
    std::vector<std::string> changed = release(id);
    // A stream set to be removed (delete-on-close of the stream) is no longer pending once its last open closed; its
    // bytes are its protocol's to remove, never the file.
    if (file.size() != key.size() && m_delete_pending.contains(key) && !m_opens.contains(key))
    {
        m_delete_pending.erase(key);
        // ...and its closer removes it now (smbtorture smb2.streams.io: a stream's delete-on-close).
        if (remove_stream)
            *remove_stream = true;
    }
    if (m_delete_pending.contains(file) && !m_opens.contains(file) && !m_streams_of.contains(file))
    {
        m_delete_pending.erase(file);
        remove_now = true;
    }
    return changed;
}

std::vector<std::string> handle_table::rename(uint64_t id, std::string_view key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end() || k->second == key)
        return {};
    std::vector<std::string> changed;
    if (const auto r = m_ranges.find(k->second); r != m_ranges.end())
    {
        std::vector<range_lock> mine;
        for (const range_lock& l : r->second)
            if (l.id == id)
                mine.push_back(l);
        if (!mine.empty())
        {
            drop_ranges(id, k->second);
            auto& to = m_ranges[std::string(key)];
            to.insert(to.end(), mine.begin(), mine.end());
            changed = {k->second, std::string(key)};
        }
    }
    open_entry moved{};
    if (const auto it = m_opens.find(k->second); it != m_opens.end())
    {
        for (const open_entry& e : it->second)
            if (e.id == id)
                moved = e;
        // Its lease goes with it, as a copy where other opens of the old name hold it too.
        if (!moved.lease.empty())
            if (const auto ls = m_leases.find(k->second); ls != m_leases.end())
                for (const lease& l : ls->second)
                    if (l.key == moved.lease)
                    {
                        lease copy = l;
                        copy.holder = id;
                        copy.breaking = false;
                        let_go_lease(k->second, moved.lease, id);
                        m_lease_files[copy.key] = std::string(key);
                        m_leases[std::string(key)].push_back(std::move(copy));
                        if (changed.empty())
                        {
                            changed.push_back(k->second);
                            changed.emplace_back(key);
                        }
                        break;
                    }
        std::erase_if(it->second, [id](const open_entry& e) { return e.id == id; });
        if (it->second.empty())
            m_opens.erase(it);
    }
    moved.id = id;
    m_opens[std::string(key)].push_back(moved);
    k->second = std::string(key);
    return changed;
}

std::vector<std::string> handle_table::drop_shard(uint32_t shard, uint32_t epoch)
{
    std::vector<uint64_t> gone;
    for (const auto& [id, key] : m_keys)
        if (static_cast<uint32_t>(id >> 48) == shard && static_cast<uint32_t>((id >> 32) & 0xFFFF) != epoch)
            gone.push_back(id);
    std::vector<std::string> changed;
    for (const uint64_t id : gone)
        for (std::string& k : release(id))
            if (std::find(changed.begin(), changed.end(), k) == changed.end())
                changed.push_back(std::move(k));
    return changed;
}

fs_err handle_table::lock(uint64_t id, const std::vector<range_req>& want, std::string& key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    auto& held = m_ranges[key];
    const size_t before = held.size();
    // Each range against those held and those this request took before it, all of them let go at the first refused.
    for (const range_req& r : want)
    {
        for (const range_lock& l : held)
            if (refuses(l, id, r))
            {
                held.resize(before);
                if (held.empty())
                    m_ranges.erase(key);
                return fs_err::lock_conflict;
            }
        if (held.size() >= handle_table::max_locks_per_key)
        {
            held.resize(before);
            if (held.empty())
                m_ranges.erase(key);
            return fs_err::busy;
        }
        held.push_back({id, r.off, r.len, r.exclusive});
    }
    if (held.empty())
        m_ranges.erase(key);
    return fs_err::ok;
}

fs_err handle_table::unlock(uint64_t id, const std::vector<range_req>& ranges, std::string& key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    const auto it = m_ranges.find(key);
    fs_err out = fs_err::ok;
    for (const range_req& r : ranges)
    {
        if (it == m_ranges.end())
            return fs_err::not_locked;
        auto& held = it->second;
        const auto l = std::find_if(held.begin(), held.end(),
                                    [&](const range_lock& h) { return h.id == id && h.off == r.off && h.len == r.len; });
        if (l == held.end())
        {
            out = fs_err::not_locked;
            break;
        }
        held.erase(l);
    }
    if (it != m_ranges.end() && it->second.empty())
        m_ranges.erase(it);
    return out;
}

fs_err handle_table::relock(uint64_t id, const std::vector<range_req>& give_up, const std::vector<range_req>& take,
                            std::string& key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    auto& held = m_ranges[key];
    const std::vector<range_lock> before = held;
    const auto restore = [&]()
    {
        held = before;
        if (held.empty())
            m_ranges.erase(key);
    };
    for (const range_req& g : give_up)
    {
        const auto l = std::find_if(held.begin(), held.end(),
                                    [&](const range_lock& h) { return h.id == id && h.off == g.off && h.len == g.len; });
        if (l == held.end())
        {
            restore();
            return fs_err::not_locked;
        }
        held.erase(l);
    }
    for (const range_req& t : take)
    {
        for (const range_lock& l : held)
            if (refuses(l, id, t))
            {
                restore();
                return fs_err::lock_conflict;
            }
        if (held.size() >= handle_table::max_locks_per_key)
        {
            restore();
            return fs_err::busy;
        }
        held.push_back({id, t.off, t.len, t.exclusive});
    }
    if (held.empty())
        m_ranges.erase(key);
    return fs_err::ok;
}

const std::vector<range_lock>& handle_table::ranges_of(std::string_view key) const
{
    const auto it = m_ranges.find(key);
    return it == m_ranges.end() ? no_ranges : it->second;
}

std::vector<std::string> handle_table::locked_keys() const
{
    std::vector<std::string> out;
    out.reserve(m_ranges.size() + m_leases.size());
    for (const auto& [k, v] : m_ranges)
        out.push_back(k);
    for (const auto& [k, v] : m_leases)
        if (!m_ranges.contains(k))
            out.push_back(k);
    return out;
}

std::vector<lease_entry> handle_table::leases_of(std::string_view key) const
{
    std::vector<lease_entry> out;
    out.resize(leases_into(key, out));
    return out;
}

size_t handle_table::leases_into(std::string_view key, std::vector<lease_entry>& out) const
{
    const auto it = m_leases.find(key);
    const size_t n = it == m_leases.end() ? 0 : it->second.size();
    if (out.size() < n)
        out.resize(n);
    for (size_t i = 0; i < n; ++i)
    {
        const lease& l = it->second[i];
        out[i].key.assign(l.key);
        out[i].state = l.state;
        out[i].level_only = l.level_only;
    }
    return n;
}

bool handle_table::leases_are(std::string_view key, const std::vector<lease_entry>& v, size_t n) const
{
    const auto it = m_leases.find(key);
    if (it == m_leases.end())
        return n == 0;
    if (it->second.size() != n)
        return false;
    for (size_t i = 0; i < n; ++i)
    {
        const lease& l = it->second[i];
        if (l.key != v[i].key || l.state != v[i].state || l.level_only != v[i].level_only)
            return false;
    }
    return true;
}

bool handle_table::let_go_lease(const std::string& key, std::string_view name, uint64_t id)
{
    const auto ls = m_leases.find(key);
    if (ls == m_leases.end())
        return false;
    const auto l = std::find_if(ls->second.begin(), ls->second.end(), [name](const lease& x) { return x.key == name; });
    if (l == ls->second.end())
        return false;
    // Another open of the key that holds it keeps it, and is the one a break is told through.
    if (const auto op = m_opens.find(key); op != m_opens.end())
        for (const open_entry& e : op->second)
            if (e.id != id && e.lease == name)
            {
                l->holder = e.id;
                return false;
            }
    m_lease_files.erase(l->key);
    ls->second.erase(l);
    if (ls->second.empty())
        m_leases.erase(ls);
    return true;
}

void handle_table::break_to(lease& l, uint32_t to, int64_t now_ms, std::vector<lease_break>& breaks, bool next)
{
    // A lease's break is acknowledged unless it cached reads alone (MS-SMB2 3.3.4.7); an oplock's unless it was
    // level II (MS-FSA 2.1.4.12). NewEpoch is the lease's epoch + 1, which it then is (MS-SMB2 3.3.4.7).
    const bool ack = l.level_only ? (l.state & cache_write) != 0 : l.state != cache_read && l.state != 0;
    // A break that goes on from the last one keeps its epoch (smbtorture smb2.lease.v2_breaking3).
    if (!next)
        ++l.epoch;
    breaks.push_back({l.holder, l.key, l.state, to, l.epoch, ack});
    if (ack)
    {
        l.breaking    = true;
        l.breaking_to = to;
        l.deadline_ms = now_ms + break_wait_ms;
    }
    else
    {
        l.state = to;
        if (l.has_required && (to & ~l.required) == 0)
            l.has_required = false;
    }
}

fs_err handle_table::admit(std::string_view key, uint64_t id, const open_ask& ask, int64_t now_ms, open_got& got,
                           std::vector<lease_break>& breaks)
{
    if (moving(key))
        return fs_err::sharing;
    // A file to be removed takes no open of itself or of its streams (smbtorture smb2.streams.delete).
    const std::string_view file = file_part(key);
    if (m_delete_pending.contains(std::string(key)) || (file.size() != key.size() && m_delete_pending.contains(std::string(file))))
        return fs_err::delete_pending;
    const uint32_t uses = ask.uses & use_all, shares = ask.shares & use_all;
    const std::string k(key);
    // A name two opens both found free is the first one's: the second CREATE is refused, an OPEN_IF finds it made.
    bool existed = false;
    if (ask.new_name)
        if (const auto made = m_opens.find(k); made != m_opens.end() && !made->second.empty())
        {
            if (ask.only_new)
                return fs_err::exists;
            existed = true;
        }
    // An open that deletes the file meets every open of its named streams: one that does not share deleting refuses
    // it (MS-FSA 2.1.5.1.2: a stream's open keeps its file).
    if ((uses & use_delete) && file.size() == key.size())
        if (const auto st = m_streams_of.find(k); st != m_streams_of.end())
            for (const std::string& sk : st->second)
                if (const auto so = m_opens.find(sk); so != m_opens.end())
                    for (const open_entry& e : so->second)
                        if (e.uses != 0 && !(e.shares & use_delete))
                            return fs_err::sharing;
    if (!ask.lease.key.empty())
        if (const auto f = m_lease_files.find(ask.lease.key); f != m_lease_files.end() && f->second != k)
            return fs_err::lease_elsewhere;
    // An application instance (MS-SMB2 3.3.5.9.13, .15): another client's opens of this key under it are closed for
    // this one, wherever they are held, told to their shards as breaks are; one whose version is not older stays.
    std::vector<uint64_t> forced_writers;
    if (!ask.app.empty())
        if (const auto mine = m_opens.find(k); mine != m_opens.end())
        {
            const auto same = [&ask](const open_entry& e) { return e.app == ask.app && e.client != ask.client; };
            for (const open_entry& e : mine->second)
                if (same(e) && ask.app_versioned && e.app_versioned &&
                    (e.app_high > ask.app_high || (e.app_high == ask.app_high && e.app_low >= ask.app_low)))
                    return fs_err::forced_closed;
            std::vector<uint64_t> gone;
            for (const open_entry& e : mine->second)
                if (same(e))
                {
                    gone.push_back(e.id);
                    // What it wrote on another shard is committed before the new open is answered (got.flush).
                    if ((e.uses & use_write) && (e.id >> 48) != (id >> 48))
                        forced_writers.push_back(e.id);
                }
            for (const uint64_t g : gone)
            {
                release(g);
                lease_break b;
                b.open = g;
                b.key = k;
                b.forced = true;
                breaks.push_back(std::move(b));
            }
        }
    const auto op = m_opens.find(k);
    // `others`: an open of another lease, or of none, that reads, writes or deletes; an open of attributes alone
    // stands in nobody's way.
    bool conflict = false, others = false;
    if (op != m_opens.end())
        for (const open_entry& e : op->second)
        {
            conflict = conflict || (uses != 0 && e.uses != 0 && ((uses & ~e.shares) != 0 || (e.uses & ~shares) != 0));
            others = others || (e.uses != 0 && (ask.lease.key.empty() || e.lease != ask.lease.key));
        }
    // What other clients cache is broken before the open, in the order of MS-FSA 2.1.5.1.2: a batch oplock on any
    // open; with the share modes in the way, the handles a client caches (OPEN_BREAK_H), the open a sharing violation
    // if that does not clear it; otherwise, by MS-FSA 2.1.4.12's OPEN, the writes, and for a supersede or an
    // overwrite the reads too. An open of attributes alone breaks nothing (MS-FSA 2.1.4.12), and one waits while a
    // break it would wait for is under way.
    bool wait = false;
    const auto ls = m_leases.find(k);
    const auto other = [&](const lease& l) { return ask.lease.key.empty() || l.key != ask.lease.key; };
    if ((uses != 0 || ask.not_stat || ask.not_stat_oplock) && ls != m_leases.end())
    {
        // A stat open of this kind of lease breaks nothing of it.
        const auto stat_for = [&](const lease& l) { return uses == 0 && !(l.level_only ? ask.not_stat_oplock : ask.not_stat); };
        // What a lease's break from `from` to `to` takes that this open needs gone, so the open waits for its
        // acknowledgment: another's writes, or the handles a share-mode conflict or a delete at close needs gone;
        // an oplock's break always. An overwrite of an RH lease is answered while its break to none goes on, and
        // while one already does (smbtorture smb2.lease.breaking4).
        const auto in_way = [&](const lease& l, uint32_t from, uint32_t to)
        {
            return l.level_only || (from & ~to & cache_write) ||
                   ((from & ~to & cache_handle) && (conflict || ask.delete_on_close));
        };
        // What this open needs a lease to cache no more than.
        const auto need = [&](const lease& l)
        {
            uint32_t to = l.state;
            if (conflict)
                to = l.state & ~cache_handle;
            else if (ask.delete_on_close)
                to = l.state & ~(cache_handle | cache_write | (ask.overwrite ? cache_read : 0));
            // An overwrite by an open of attributes alone leaves an oplock its reads, level II (smbtorture
            // smb2.oplock.batch13, batch14, batch16); a lease's reads go with any overwrite.
            else if (ask.overwrite && (ask.not_stat_oplock || !l.level_only))
                to = l.state & ~(cache_read | cache_write);
            else
                to = l.state & ~cache_write;
            // A file's lease is none, R, RW, RH or RWH (MS-SMB2 3.3.1.4), so handles without reads are none; an
            // oplock is none or level II once broken.
            if (l.level_only)
                return to & cache_read ? (to == l.state ? to : cache_read) : 0u;
            return grantable(to);
        };
        // A lease being broken is not broken again before its acknowledgment, which is of the state it was told; what
        // this open needs of it beyond that is kept and broken to once the acknowledgment comes -- handles and writes,
        // the reads by the open itself after -- and the open waits (smbtorture smb2.lease.breaking3).
        for (lease& l : ls->second)
        {
            if (!other(l) || !l.breaking || stat_for(l))
                continue;
            const uint32_t to = need(l);
            const uint32_t lower = l.level_only ? std::min(l.breaking_to, to) : grantable(l.breaking_to & to);
            if (lower == l.breaking_to)
                continue;
            const uint32_t req = l.level_only ? lower : grantable(lower | (l.breaking_to & cache_read));
            l.required = !l.has_required ? req : l.level_only ? std::min(l.required, req) : grantable(l.required & req);
            l.has_required = true;
            wait = true;
        }
        // An open that waited already waits while any other lease of the file is being broken.
        const auto waits_on = [&](const lease& l)
        {
            return other(l) && l.breaking && (ask.waited || in_way(l, l.state, l.breaking_to));
        };
        for (const lease& l : ls->second)
            wait = wait || waits_on(l);
        constexpr uint32_t batch = cache_read | cache_handle | cache_write;
        if (!wait)
            for (lease& l : ls->second)
                if (other(l) && !l.breaking && l.level_only && l.state == batch && !stat_for(l))
                    break_to(l, cache_read, now_ms, breaks);
        for (const lease& l : ls->second)
            wait = wait || waits_on(l);
        if (!wait)
            for (lease& l : ls->second)
            {
                if (!other(l) || stat_for(l) || l.breaking)
                    continue;
                uint32_t to = need(l);
                // What an open that came during its last break needs, now that it was acknowledged; a break that
                // goes on from that one, or that an open which waited for it asks, keeps its epoch (smbtorture
                // smb2.lease.v2_breaking3).
                if (l.has_required)
                    to = l.level_only ? std::min(to, l.required) : grantable(to & l.required);
                const bool next = l.has_required || ask.waited;
                if (to == l.state)
                    continue;
                const uint32_t from = l.state;
                break_to(l, to, now_ms, breaks, next);
                wait = wait || (l.breaking && (in_way(l, from, to) || ask.waited));
            }
    }
    if (wait && ask.may_wait)
        return fs_err::breaking;
    if (conflict)
        return fs_err::sharing;
    got = {};
    got.existed = existed;
    std::string held;
    // A lease of another file of no state is still a lease. A directory's is a lease alone (no oplock), of reads and
    // handles: what is written in it is its files'.
    if (!ask.lease.key.empty() && (!ask.directory || !ask.lease.level_only))
    {
        const uint32_t no_h = (m_grant_handles ? 0 : cache_handle) | (ask.directory ? cache_write : 0);
        uint32_t g = grantable(ask.lease.want & ~no_h);
        if (others)
            g = grantable(g & ~cache_write);
        // An oplock and another client's lease that caches handles do not meet on a file: the oplock is granted
        // none beside such a lease, and a lease beside an oplock no handles (smbtorture smb2.lease.oplock). Writes
        // are cached by one lease alone, though the other's opens be stat opens (smb2.lease.statopen).
        if (ls != m_leases.end())
            for (const lease& l : ls->second)
            {
                if (!other(l))
                    continue;
                const uint32_t held = l.breaking ? l.breaking_to : l.state;
                if (held != 0)
                    g = grantable(g & ~cache_write);
                if (ask.lease.level_only && !l.level_only && (held & cache_handle))
                    g = 0;
                else if (!ask.lease.level_only && l.level_only && held != 0)
                    g = grantable(g & ~cache_handle);
            }
        // Reads alone are not cached of a file an open holds byte-range locks of (MS-FSA 2.1.5.17: a level II or R
        // request beside byte-range locks is not granted; smbtorture smb2.lease.lease-epoch); a lease that caches
        // handles too is granted beside them, without writes where another open is (smb2.lease.lock2, lock3).
        if (!ranges_of(k).empty() && !(g & cache_handle))
            g = 0;
        // An open of attributes alone is granted no oplock, as Windows answers it (smbtorture smb2.oplock.exclusive4),
        // unless it made or replaced the file (smb2.oplock.batch9, batch13).
        if (ask.lease.level_only && uses == 0 && !ask.overwrite)
            g = 0;
        auto& list = m_leases[k];
        const auto same = std::find_if(list.begin(), list.end(), [&](const lease& l) { return l.key == ask.lease.key; });
        if (same != list.end())
        {
            // An upgrade is had whole or not at all: only to a strict superset that the others leave room for.
            const uint32_t want = grantable(ask.lease.want & ~no_h);
            const bool fits = !others || !(want & cache_write);
            if (!same->breaking && fits && (want & same->state) == same->state && want != same->state)
            {
                same->state = want;
                ++same->epoch;
            }
            got.lease_state = same->state;
            got.epoch = same->epoch;
            got.breaking = same->breaking;
            held = ask.lease.key;
        }
        // An oplock granted none is no oplock; a lease granted none is still the client's lease.
        else if (!ask.lease.level_only || g != 0)
        {
            // A lease granted nothing keeps the client's epoch (smbtorture smb2.lease.lease-epoch).
            const auto epoch = static_cast<uint16_t>(ask.lease.epoch + (g != 0 ? 1 : 0));
            list.push_back({ask.lease.key, g, epoch, ask.lease.level_only, false, 0, 0, id});
            m_lease_files[ask.lease.key] = k;
            got.lease_state = g;
            got.epoch = epoch;
            held = ask.lease.key;
        }
        if (list.empty())
            m_leases.erase(k);
    }
    if (op != m_opens.end())
        for (const open_entry& e : op->second)
            if ((e.uses & use_write) && (e.id >> 48) != (id >> 48))
                got.flush.push_back(e.id);
    got.flush.insert(got.flush.end(), forced_writers.begin(), forced_writers.end());
    m_opens[k].push_back({id, uses, shares, held, ask.app, ask.app_versioned, ask.app_high, ask.app_low, ask.client});
    m_keys[id] = k;
    if (file.size() != k.size())
        m_streams_of[std::string(file)].insert(k);
    return fs_err::ok;
}

fs_err handle_table::ack(uint64_t id, std::string_view name, uint32_t state, std::string& key, int64_t now_ms,
                         std::vector<lease_break>& breaks)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    const auto ls = m_leases.find(key);
    if (ls == m_leases.end())
        return fs_err::stale;
    for (lease& l : ls->second)
    {
        if (l.key != name)
            continue;
        if (!l.breaking)
            return fs_err::stale;
        if (state & ~l.breaking_to)
            return fs_err::not_supported;
        l.state = state;
        l.breaking = false;
        if (l.has_required && (state & ~l.required) == 0)
            l.has_required = false;
        // A WRITE or a name made in its folder while it was being broken: on, to what that asks.
        if (l.then_to != ~0u)
        {
            const uint32_t to = l.level_only ? std::min(l.state, l.then_to) : grantable(l.state & l.then_to);
            l.then_to = ~0u;
            // A break of its own, with a new epoch: a change, not an open that waited on the last break (which keeps
            // it, v2_breaking3). Linux's cifs takes a break of the epoch it holds for the one it already acknowledged,
            // and keeps caching (test_storage_drive_smb_nfs).
            if (to != l.state)
                break_to(l, to, now_ms, breaks);
        }
        return fs_err::ok;
    }
    return fs_err::stale;
}

std::vector<lease_break> handle_table::written(std::string_view key, std::string_view mine, int64_t now_ms)
{
    std::vector<lease_break> out;
    const auto ls = m_leases.find(key);
    if (ls == m_leases.end())
        return out;
    // MS-FSA 2.1.4.12's WRITE, end-of-file, allocation and LOCK_CONTROL: READ and WRITE caching of every other lease
    // is broken, which leaves handles alone, no state a file's lease has (MS-SMB2 3.3.1.4), so none; nothing waits
    // (MS-SMB2 3.3.1.4). A level II oplock breaks to none, its own writer's too, as Windows does (smbtorture
    // smb2.oplock.batch1).
    for (lease& l : ls->second)
    {
        // The writer's own lease or oplock stays, save a level II oplock (smbtorture smb2.oplock.batch1 and batch21).
        // A level II is any oplock without writes (RH as one beside other opens is granted).
        if (!mine.empty() && l.key == mine && (!l.level_only || (l.state & cache_write)))
            continue;
        // One being broken is acknowledged as it was told, and broken on to none then (ack).
        if (l.breaking)
        {
            l.then_to = 0;
            continue;
        }
        if (l.state != 0)
            break_to(l, 0, now_ms, out);
    }
    return out;
}

std::vector<lease_break> handle_table::child_changed(std::string_view folder, int64_t now_ms, std::string_view spared)
{
    std::vector<lease_break> out;
    const auto ls = m_leases.find(folder);
    if (ls == m_leases.end())
        return out;
    for (lease& l : ls->second)
    {
        // The changer's own directory lease (its ParentLeaseKey) sees what it did itself.
        if (l.level_only || !(l.state & cache_read) || parent_lease_spares(l.key, spared))
            continue;
        // A directory's lease is broken to none by a change under it, as Windows breaks it (smbtorture smb2.dirlease).
        if (l.breaking)
        {
            l.then_to = 0;
            continue;
        }
        break_to(l, 0, now_ms, out);
    }
    return out;
}

fs_err handle_table::rename_under(std::string_view prefix) const
{
    for (const auto& [k, list] : m_opens)
        if (k.size() > prefix.size() && k.starts_with(prefix) && !list.empty())
            return fs_err::access;
    return fs_err::ok;
}

fs_err handle_table::begin_tree_move(std::string_view from, std::string_view to, int64_t now_ms,
                                    std::vector<lease_break>& breaks, std::vector<std::string>& broken_keys)
{
    bool open = false, wait = false;
    for (const auto& [k, list] : m_opens)
        if (k.size() > from.size() && k.starts_with(from) && !list.empty())
        {
            open = true;
            if (const auto ls = m_leases.find(k); ls != m_leases.end())
                for (lease& l : ls->second)
                {
                    if (l.breaking)
                        wait = true;
                    else if (!l.level_only && (l.state & cache_handle))
                    {
                        break_to(l, grantable(l.state & ~cache_handle), now_ms, breaks);
                        wait = wait || l.breaking;
                        broken_keys.push_back(k);
                    }
                }
        }
    if (open)
        return wait ? fs_err::breaking : fs_err::access;
    return begin_tree_move(from, to);
}

fs_err handle_table::begin_tree_move(std::string_view from, std::string_view to)
{
    if (const fs_err e = rename_under(from); e != fs_err::ok)
        return e;
    const auto overlaps = [](std::string_view a, std::string_view b) { return a.starts_with(b) || b.starts_with(a); };
    for (const auto& [f, t] : m_tree_moves)
        if (overlaps(f, from) || overlaps(f, to) || overlaps(t, from) || overlaps(t, to))
            return fs_err::busy;
    m_tree_moves.emplace_back(std::string(from), std::string(to));
    return fs_err::ok;
}

void handle_table::end_tree_move(std::string_view from, std::string_view to)
{
    std::erase_if(m_tree_moves, [&](const auto& m) { return m.first == from && m.second == to; });
}

bool handle_table::moving(std::string_view key) const
{
    for (const auto& [f, t] : m_tree_moves)
        if (key.starts_with(f) || key.starts_with(t) || (key.size() + 1 == f.size() && f.starts_with(key)) ||
            (key.size() + 1 == t.size() && t.starts_with(key)))
            return true;
    return false;
}

fs_err handle_table::renaming(std::string_view key, std::string_view mine, int64_t now_ms,
                              std::vector<lease_break>& breaks, std::string_view onto)
{
    // A rename that would replace a file open elsewhere waits while the handles that file's leases cache are broken
    // (fs_err::breaking), and is refused while the file is still open after (smbtorture
    // smb2.lease.v2_rename_target_overwrite: its client closing it on the break lets the rename go on).
    if (!onto.empty() && onto != key)
        if (const auto op = m_opens.find(std::string(onto)); op != m_opens.end() && !op->second.empty())
        {
            bool wait = false;
            if (const auto ls = m_leases.find(onto); ls != m_leases.end())
                for (lease& l : ls->second)
                {
                    if (l.key == mine || l.level_only)
                        continue;
                    if (l.breaking)
                        wait = true;
                    else if (l.state & cache_handle)
                    {
                        break_to(l, grantable(l.state & ~cache_handle), now_ms, breaks);
                        wait = wait || l.breaking;
                    }
                }
            return wait ? fs_err::breaking : fs_err::access;
        }
    // A rename opens the folder for writing, sharing reading and writing (Windows' open of the target directory):
    // refused while another open of the folder may delete it or does not share writing (smbtorture
    // smb2.rename.share_delete_and_delete_access, no_share_delete_but_delete_access, no_share_delete_no_delete_access
    // refused; share_delete_no_delete_access, and notify.mask-change's watch sharing reading and writing, renamed).
    // An open of attributes alone has no share modes to keep.
    if (const size_t nul = key.find('\0'); nul != std::string_view::npos)
    {
        std::string_view path = key.substr(nul + 1);
        if (!path.empty() && path.back() == '/')
            path.remove_suffix(1);
        const size_t slash = path.rfind('/');
        const std::string parent = std::string(key.substr(0, nul + 1)) +
                                   std::string(slash == std::string_view::npos ? std::string_view{} : path.substr(0, slash + 1));
        if (const auto op = m_opens.find(parent); op != m_opens.end())
            for (const open_entry& e : op->second)
                if (e.uses != 0 && ((e.uses & use_delete) || !(e.shares & use_write)))
                    return fs_err::sharing;
    }
    const auto ls = m_leases.find(key);
    if (ls == m_leases.end())
        return fs_err::ok;
    bool wait = false;
    for (lease& l : ls->second)
    {
        if (!mine.empty() && l.key == mine)
            continue;
        if (l.breaking)
        {
            wait = true;
            continue;
        }
        if (!(l.state & cache_handle))
            continue;
        break_to(l, l.level_only ? 0 : grantable(l.state & ~cache_handle), now_ms, breaks);
        wait = wait || l.breaking;
    }
    return wait ? fs_err::breaking : fs_err::ok;
}

std::vector<std::string> handle_table::expire(int64_t now_ms)
{
    std::vector<std::string> out;
    for (auto& [k, ls] : m_leases)
    {
        bool any = false;
        // MS-SMB2 3.3.6.5 and 3.3.6.1: a break not acknowledged in time is acknowledged for the client with none.
        for (lease& l : ls)
            if (l.breaking && now_ms >= l.deadline_ms)
            {
                l.state = 0;
                l.breaking = false;
                l.then_to = ~0u;
                any = true;
            }
        if (any)
            out.push_back(k);
    }
    return out;
}

std::vector<open_entry> handle_table::opens_of(std::string_view key) const
{
    const auto it = m_opens.find(std::string(key));
    return it == m_opens.end() ? std::vector<open_entry>{} : it->second;
}

}   // namespace socketley::fs
