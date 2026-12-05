#include "db_bulk.h"

#include <algorithm>
#include <cstring>
#include <utility>

#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

namespace
{

constexpr size_t capacity = page_size - page_head;

// A sorter entry past its key, as a run's leaf holds it: whether a row stands, its unique prefix, the row.
struct rest_view
{
    bool has_row{false};
    uint32_t unique{0};
    std::string_view row;
};

bool parse_rest(std::string_view r, rest_view& out)
{
    if (r.empty())
        return false;
    out.has_row = r[0] != 0;
    size_t at = 1;
    uint64_t u = 0, n = 0;
    if (!socketley::bytes::load_uvarint(r.data(), r.size(), at, u) || u > UINT32_MAX)
        return false;
    out.unique = static_cast<uint32_t>(u);
    if (!out.has_row)
        return true;
    if (!socketley::bytes::load_uvarint(r.data(), r.size(), at, n) || n > r.size() - at)
        return false;
    out.row = r.substr(at, n);
    return true;
}

}   // namespace

// A merge of the runs and the sorter's sorted rest into the load's tree, a source at a time as its pages come.
struct bulk_load::merge
{
    struct source
    {
        std::unique_ptr<btree::cursor> cur;   // null: the sorter's entries in memory
        bool have{false}, done{false};
        std::string key, rest;
        size_t at{0};   // the next of `mem`
    };
    std::vector<source> sources;   // the oldest first: on an equal key the last one wins
    std::vector<uint32_t> mem;
    std::string prev_key, prev_row;
    uint32_t prev_unique{0};
    bool have_prev{false};
    std::function<void(std::string, std::optional<duplicate>)> done;
};

bulk_load::bulk_load(load_pages& pages, std::shared_ptr<const bool> alive, uint64_t id, order o, uint64_t commit_ts,
                     size_t budget)
    : m_p(pages), m_alive(std::move(alive)), m_id(id), m_order(o), m_ts(commit_ts), m_budget(budget)
{
    m_tree.pages = &m_pages;
}

bulk_load::~bulk_load()
{
    *m_self_alive = false;
    if (m_kept || !m_alive || !*m_alive)
        return;
    std::vector<page_no> all = std::move(m_pages);
    for (run& r : m_runs)
        all.insert(all.end(), r.pages.begin(), r.pages.end());
    if (!all.empty())
        m_p.give_back(m_id, all);
}

char* bulk_load::take(builder& b, page_no& p)
{
    char* f = m_p.take(m_id, p);
    b.pages->push_back(p);
    return f;
}

void bulk_load::written(page_no p)
{
    ++m_writes;
    std::weak_ptr<bool> self = m_self_alive;
    m_p.write(p, [this, self](bool ok) {
        if (!self.lock())
            return;
        m_write_failed = m_write_failed || !ok;
        --m_writes;
        if (m_writes <= max_writes / 2 && !m_idle.empty())
            for (auto& f : std::exchange(m_idle, {}))
                f();
        if (m_writes == 0 && !m_written.empty())
            for (auto& f : std::exchange(m_written, {}))
                f(!m_write_failed);
    });
}

void bulk_load::when_idle(std::function<void()> then)
{
    if (!busy())
        return then();
    m_idle.push_back(std::move(then));
}

void bulk_load::when_written(std::function<void(bool)> then)
{
    if (m_writes == 0)
        return then(!m_write_failed);
    m_written.push_back(std::move(then));
}

void bulk_load::put(builder& b, std::string_view key, std::string_view row)
{
    leaf_row r;
    // A long row packed when that saves, as an applied change packs it.
    std::string packed;
    if (row.size() > inline_max && pack_row(row, packed))
    {
        row = packed;
        r.packed = true;
    }
    r.commit_ts = m_ts;
    r.total = static_cast<uint32_t>(row.size());
    r.inline_bytes = row.substr(0, inline_max);
    // A long row's overflow chain, written back to front so each page knows its next.
    if (row.size() > inline_max)
    {
        page_no next = 0;
        const size_t parts = (row.size() - inline_max + overflow_capacity - 1) / overflow_capacity;
        for (size_t i = parts; i-- > 0;)
        {
            page_no no = 0;
            page_builder ob(take(b, no));
            ob.init(page_kind::overflow, no);
            ob.set_link(next);
            ob.set_overflow(row.substr(inline_max + i * overflow_capacity, overflow_capacity));
            ob.seal(0);
            written(no);
            next = no;
        }
        r.overflow = next;
    }
    const size_t cost = page_builder::leaf_cell_size(key.size(), r.inline_bytes.size(), r.overflow != 0) + 2;
    if (b.levels.empty())
        b.levels.emplace_back();
    if (b.levels[0].open && b.levels[0].used + cost > capacity)
        close(b, 0);
    open_page& leaf = b.levels[0];
    if (!leaf.open)
    {
        page_builder(start(leaf)).init(page_kind::leaf, 0);
        leaf.first.assign(key);
    }
    page_builder(leaf.bytes.get()).insert_leaf(leaf.cells++, key, r);
    leaf.used += cost;
}

char* bulk_load::start(open_page& p)
{
    if (!p.bytes)
        p.bytes = std::make_unique<char[]>(page_size);
    p.open = true;
    p.cells = 0;
    p.used = 0;
    return p.bytes.get();
}

page_no bulk_load::out(builder& b, open_page& p)
{
    page_no no = 0;
    char* f = take(b, no);
    std::memcpy(f, p.bytes.get(), page_size);
    page_builder pb(f);
    pb.set_number(no);
    pb.seal(0);
    written(no);
    p.open = false;
    return no;
}

void bulk_load::close(builder& b, size_t level)
{
    const page_no no = out(b, b.levels[level]);
    ++b.levels[level].closed;
    const std::string first = std::move(b.levels[level].first);
    child(b, level + 1, first, no);
}

void bulk_load::child(builder& b, size_t level, std::string_view key, page_no c)
{
    if (b.levels.size() <= level)
        b.levels.resize(level + 1);
    const size_t cost = page_builder::inner_cell_size(key.size()) + 2;
    if (b.levels[level].open && b.levels[level].used + cost > capacity)
        close(b, level);
    open_page& p = b.levels[level];
    if (!p.open)
    {
        page_builder pb(start(p));
        pb.init(page_kind::inner, 0, static_cast<uint8_t>(level));
        pb.set_link(c);
        p.first.assign(key);
        return;
    }
    page_builder(p.bytes.get()).insert_inner(p.cells++, key, c);
    p.used += cost;
}

page_no bulk_load::finish(builder& b)
{
    if (b.levels.empty() || (!b.levels[0].open && b.levels[0].closed == 0))
    {
        page_no no = 0;
        page_builder pb(take(b, no));
        pb.init(page_kind::leaf, no);
        pb.seal(0);
        written(no);
        return no;
    }
    for (size_t level = 0; level < b.levels.size(); ++level)
    {
        if (!b.levels[level].open)
            continue;
        // The one page of the top level is the root.
        if (level + 1 == b.levels.size() && b.levels[level].closed == 0)
            return out(b, b.levels[level]);
        close(b, level);
    }
    return 0;   // not reached: closing a level always leaves a level above it open
}

void bulk_load::add(std::string_view key, const std::string* row, uint32_t unique)
{
    // A key no page takes fails the load, as it fails a commit's apply.
    if (key.size() > max_key)
    {
        if (m_failed.empty())
            m_failed = "a key of " + std::to_string(key.size()) + " bytes, over " + std::to_string(max_key);
        return;
    }
    ++m_rows;
    if (m_order == order::ascending)
    {
        m_last.assign(key);
        put(m_tree, key, row ? std::string_view(*row) : std::string_view());
        return;
    }
    m_offs.push_back(static_cast<uint32_t>(m_arena.size()));
    socketley::bytes::append_uvarint(m_arena, key.size());
    m_arena += key;
    m_arena.push_back(row ? 1 : 0);
    socketley::bytes::append_uvarint(m_arena, unique);
    if (row)
    {
        socketley::bytes::append_uvarint(m_arena, row->size());
        m_arena += *row;
    }
    if (m_arena.size() >= m_budget)
        spill();
}

std::string_view bulk_load::entry_key(uint32_t off) const
{
    size_t at = off;
    uint64_t n = 0;
    socketley::bytes::load_uvarint(m_arena.data(), m_arena.size(), at, n);
    return std::string_view(m_arena).substr(at, n);
}

std::string_view bulk_load::entry_rest(uint32_t off) const
{
    const std::string_view k = entry_key(off);
    const size_t from = static_cast<size_t>(k.data() + k.size() - m_arena.data());
    size_t at = from + 1;
    uint64_t u = 0, n = 0;
    socketley::bytes::load_uvarint(m_arena.data(), m_arena.size(), at, u);
    if (m_arena[from] != 0)
    {
        socketley::bytes::load_uvarint(m_arena.data(), m_arena.size(), at, n);
        at += n;
    }
    return std::string_view(m_arena).substr(from, at - from);
}

bool bulk_load::repeats(std::string_view key, std::string_view rest, std::string_view older)
{
    rest_view a, b;
    return parse_rest(rest, a) && parse_rest(older, b) && a.has_row && b.has_row && a.unique && a.unique >= key.size();
}

void bulk_load::sort_entries(std::vector<uint32_t>& out)
{
    out = m_offs;
    std::stable_sort(out.begin(), out.end(), [this](uint32_t a, uint32_t b) { return entry_key(a) < entry_key(b); });
    // The last add of a key wins, a deletion included.
    size_t w = 0;
    for (size_t i = 0; i < out.size(); ++i)
    {
        if (i + 1 < out.size() && entry_key(out[i]) == entry_key(out[i + 1]))
        {
            const std::string_view k = entry_key(out[i]);
            if (!m_dup && repeats(k, entry_rest(out[i + 1]), entry_rest(out[i])))
            {
                rest_view a, b;
                parse_rest(entry_rest(out[i + 1]), a);
                parse_rest(entry_rest(out[i]), b);
                m_dup = duplicate{std::string(k), std::string(a.row), std::string(k), std::string(b.row)};
            }
            continue;
        }
        out[w++] = out[i];
    }
    out.resize(w);
}

void bulk_load::spill()
{
    if (m_offs.empty())
        return;
    std::vector<uint32_t> order;
    sort_entries(order);
    run r;
    builder b;
    b.pages = &r.pages;
    for (const uint32_t off : order)
        put(b, entry_key(off), entry_rest(off));
    r.root = finish(b);
    m_runs.push_back(std::move(r));
    m_arena.clear();
    m_offs.clear();
}

void bulk_load::release(std::vector<page_no>& pages)
{
    if (!pages.empty() && m_alive && *m_alive)
        m_p.give_back(m_id, pages);
    pages.clear();
}

void bulk_load::seal(std::function<void(std::string, std::optional<duplicate>)> done)
{
    if (m_sealed)
        return done({}, std::nullopt);
    if (!m_failed.empty())
        return done(m_failed, std::nullopt);
    if (m_order == order::ascending)
    {
        m_root = finish(m_tree);
        m_sealed = true;
        return done({}, std::nullopt);
    }
    m_sealing = true;
    auto m = std::make_shared<merge>();
    m->done = std::move(done);
    for (const run& r : m_runs)
    {
        merge::source s;
        s.cur = std::make_unique<btree::cursor>(m_p.source(), r.root, std::string(), false);
        m->sources.push_back(std::move(s));
    }
    sort_entries(m->mem);
    if (m_dup)
    {
        m_sealing = false;
        return m->done({}, std::move(m_dup));
    }
    m->sources.emplace_back();
    step_merge(std::move(m));
}

void bulk_load::step_merge(std::shared_ptr<merge> m)
{
    std::weak_ptr<bool> self = m_self_alive;
    for (;;)
    {
        // The page writes catch up before more pages are made.
        if (busy())
            return when_idle([this, self, m] {
                if (self.lock())
                    step_merge(m);
            });
        // Each source's next entry.
        for (merge::source& s : m->sources)
        {
            if (s.have || s.done)
                continue;
            if (!s.cur)
            {
                if (s.at >= m->mem.size())
                {
                    s.done = true;
                    continue;
                }
                const uint32_t off = m->mem[s.at++];
                s.key.assign(entry_key(off));
                s.rest.assign(entry_rest(off));
                s.have = true;
                continue;
            }
            uint64_t ts = 0;
            page_no missing = 0;
            const step st = s.cur->next(s.key, s.rest, ts, missing);
            if (st == step::wait)
                return m_p.fetch(missing, [this, self, m] {
                    if (self.lock())
                        step_merge(m);
                });
            if (st == step::error)
            {
                m_sealing = false;
                return m->done("a sorted run of a load does not read", std::nullopt);
            }
            if (st == step::end)
                s.done = true;
            else
                s.have = true;
        }
        // The smallest key; of equal ones the newest source's.
        merge::source* best = nullptr;
        for (merge::source& s : m->sources)
            if (s.have && (!best || s.key <= best->key))
                best = &s;
        if (!best)
            break;
        for (merge::source& s : m->sources)
            if (s.have && &s != best && s.key == best->key)
            {
                if (!m_dup && repeats(best->key, best->rest, s.rest))
                {
                    rest_view a, b;
                    parse_rest(best->rest, a);
                    parse_rest(s.rest, b);
                    m_dup = duplicate{best->key, std::string(a.row), s.key, std::string(b.row)};
                }
                s.have = false;
            }
        best->have = false;
        if (m_dup)
        {
            m_sealing = false;
            return m->done({}, std::move(m_dup));
        }
        rest_view rv;
        if (!parse_rest(best->rest, rv))
        {
            m_sealing = false;
            return m->done("a sorted run of a load does not read", std::nullopt);
        }
        if (!rv.has_row)
            continue;
        if (rv.unique && m->have_prev && m->prev_unique == rv.unique && best->key.size() >= rv.unique &&
            m->prev_key.size() >= rv.unique &&
            std::string_view(best->key).substr(0, rv.unique) == std::string_view(m->prev_key).substr(0, rv.unique))
        {
            m_sealing = false;
            return m->done({}, duplicate{best->key, std::string(rv.row), m->prev_key, m->prev_row});
        }
        put(m_tree, best->key, rv.row);
        m->have_prev = true;
        m->prev_unique = rv.unique;
        m->prev_key = best->key;
        if (rv.unique)
            m->prev_row.assign(rv.row);
    }
    m_root = finish(m_tree);
    for (run& r : m_runs)
        release(r.pages);
    m_runs.clear();
    m_arena.clear();
    m_arena.shrink_to_fit();
    m_offs.clear();
    m_offs.shrink_to_fit();
    m_sealing = false;
    m_sealed = true;
    m->done({}, std::nullopt);
}

}   // namespace socketley::sql::db
