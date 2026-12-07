#include "db_btree.h"

#include <algorithm>
#include <deque>

namespace socketley::sql::db::btree
{

namespace
{

constexpr size_t capacity = page_size - page_head;

// A child of an inner page by its index: -1 the leftmost (the head's link), else the cell's.
page_no child_at(const page_view& v, int i)
{
    return i < 0 ? v.link() : v.child(static_cast<uint16_t>(i));
}

// The index of the child of an inner page for `k`: -1 below the first key, else the last cell at or below `k`.
int child_index(const page_view& v, std::string_view k)
{
    bool exact = false;
    const uint16_t at = v.lower_bound(k, exact);
    return exact ? at : static_cast<int>(at) - 1;
}

// A row whole, its overflow chain followed; wait with `missing` for a page of the chain not in memory, and error for
// a chain that ends before the row's length or reaches a page that is not an overflow page.
step read_row(page_source& s, const leaf_row& r, std::string& out, page_no& missing)
{
    out.assign(r.inline_bytes);
    page_no next = r.overflow;
    while (next && out.size() < r.total)
    {
        const char* p = s.page(next);
        if (!p)
            return missing = next, step::wait;
        const page_view o(p);
        if (o.kind() != page_kind::overflow)
            return step::error;
        out.append(o.overflow_data().substr(0, r.total - out.size()));
        next = o.link();
    }
    if (out.size() != r.total)
        return step::error;
    if (r.packed)
    {
        std::string open;
        if (!unpack_row(out, open))
            return step::error;
        out.swap(open);
    }
    return step::row;
}

// One cell of a node being rebuilt: its key and its row, both viewing bytes that outlive the rebuild (the old page,
// published and unchanged, or the change's own row).
struct cell
{
    std::string_view key;
    leaf_row row;
};

// One page a rebuilt node became, as its parent lists it.
struct entry
{
    std::string key;   // the page's lower bound; ignored for the parent's leftmost child
    page_no child{0};
    uint8_t level{0};
    bool rebuilt{false};   // a page of this bundle, which may be merged with a neighbour
};

struct ctx
{
    page_source& s;
    uint64_t lsn;
    std::string& why;
    std::deque<std::string> packed{};   // the packed rows the rebuilt cells point into
};

// The overflow pages of a row past inline_max, written now; the row's leaf cell then points to the first.
leaf_row write_row(ctx& c, const std::string& given, uint64_t commit_ts)
{
    leaf_row r;
    r.commit_ts = commit_ts;
    // A long row packed when that saves, which may bring it back inline.
    const std::string* stored = &given;
    if (std::string p; given.size() > inline_max && pack_row(given, p))
    {
        stored = &c.packed.emplace_back(std::move(p));
        r.packed = true;
    }
    const std::string& row = *stored;
    r.total = static_cast<uint32_t>(row.size());
    if (row.size() <= inline_max)
    {
        r.inline_bytes = row;
        return r;
    }
    r.inline_bytes = std::string_view(row).substr(0, inline_max);
    // The chain is written back to front, so each page knows its next.
    std::vector<std::string_view> parts;
    for (size_t at = inline_max; at < row.size(); at += overflow_capacity)
        parts.push_back(std::string_view(row).substr(at, overflow_capacity));
    page_no next = 0;
    for (size_t i = parts.size(); i-- > 0;)
    {
        page_no no = 0;
        page_builder b(c.s.fresh(no));
        b.init(page_kind::overflow, no);
        b.set_link(next);
        b.set_overflow(parts[i]);
        b.seal(c.lsn);
        next = no;
    }
    r.overflow = next;
    return r;
}

void free_overflow(ctx& c, page_no next)
{
    while (next)
    {
        const char* p = c.s.page(next);
        if (!p)
            return;   // missing() put the chain in memory; a page that is not is not ours to free
        const page_no after = page_view(p).link();
        c.s.replaced(next);
        next = after;
    }
}

size_t leaf_cost(const cell& x)
{
    return page_builder::leaf_cell_size(x.key.size(), x.row.inline_bytes.size(), x.row.overflow != 0) + 2;
}

// The cells as leaves.  Split evenly, so random inserts leave leaves half full or more rather than one full and one
// nearly empty; an append past the last key fills each page whole, as rows that arrive in key order are not
// inserted between later (InnoDB's and Postgres' rightmost split).
void pack_leaves(ctx& c, const std::vector<cell>& cells, bool append, std::vector<entry>& out)
{
    size_t total = 0;
    for (const cell& x : cells)
        total += leaf_cost(x);
    const size_t pages = (total + capacity - 1) / capacity;
    const size_t target = append || pages <= 1 ? capacity : (total + pages - 1) / pages;
    size_t i = 0;
    while (i < cells.size())
    {
        page_no no = 0;
        page_builder b(c.s.fresh(no));
        b.init(page_kind::leaf, no);
        size_t used = 0;
        const size_t first = i;
        while (i < cells.size() && used + leaf_cost(cells[i]) <= capacity &&
               (i == first || used + leaf_cost(cells[i]) <= target))
        {
            b.insert_leaf(static_cast<uint16_t>(i - first), cells[i].key, cells[i].row);
            used += leaf_cost(cells[i]);
            ++i;
        }
        b.seal(c.lsn);
        out.push_back({std::string(cells[first].key), no, 0, true});
    }
}

// Entries as inner pages at `level`: each page's first entry is its leftmost child, the rest its cells.
void pack_inners(ctx& c, const std::vector<entry>& es, uint8_t level, std::vector<entry>& out)
{
    size_t i = 0;
    while (i < es.size())
    {
        page_no no = 0;
        page_builder b(c.s.fresh(no));
        b.init(page_kind::inner, no, level);
        b.set_link(es[i].child);
        const size_t first = i++;
        size_t used = 0;
        uint16_t n = 0;
        while (i < es.size() && used + page_builder::inner_cell_size(es[i].key.size()) + 2 <= capacity)
        {
            b.insert_inner(n++, es[i].key, es[i].child);
            used += page_builder::inner_cell_size(es[i].key.size()) + 2;
            ++i;
        }
        b.seal(c.lsn);
        out.push_back({es[first].key, no, level, true});
    }
}

bool apply_node(ctx& c, page_no p, std::span<const tree_change> ch, std::vector<entry>& out);

// Changes whose rows still fit the one page edit a copy of it in place, as LMDB does: no cell read out and written
// again; false (nothing done) when they do not fit.
bool edit_leaf(ctx& c, page_no p, const page_view& v, std::span<const tree_change> ch, std::vector<entry>& out)
{
    size_t total = capacity - v.free_bytes();
    size_t count = v.cells();
    for (const tree_change& x : ch)
    {
        bool exact = false;
        const uint16_t at = v.lower_bound(x.key, exact);
        if (exact)
        {
            const leaf_row r = v.row(at);
            total -= leaf_cost(cell{v.key(at), r});
            --count;
        }
        if (x.row)
        {
            const bool spill = x.row->size() > inline_max;
            total += page_builder::leaf_cell_size(x.key.size(), spill ? inline_max : x.row->size(), spill) + 2;
            ++count;
        }
    }
    if (total > capacity || count == 0)
        return false;
    page_no no = 0;
    page_builder b(c.s.fresh(no));
    b.clone(v, no);
    // Every old row out before any new one goes in: in key order an insert can come before a delete it needs room from.
    for (const tree_change& x : ch)
    {
        bool exact = false;
        const uint16_t at = b.view().lower_bound(x.key, exact);
        if (exact)
        {
            free_overflow(c, b.view().row(at).overflow);
            b.remove(at);
        }
    }
    for (const tree_change& x : ch)
    {
        bool exact = false;
        if (x.row && !b.insert_leaf(b.view().lower_bound(x.key, exact), x.key, write_row(c, *x.row, x.commit_ts)))
            return c.why = "a leaf edited in place had no room for its row", false;
    }
    b.seal(c.lsn);
    c.s.replaced(p);
    out.push_back({std::string(b.view().key(0)), no, 0, true});
    return true;
}

bool apply_leaf(ctx& c, page_no p, const page_view& v, std::span<const tree_change> ch, std::vector<entry>& out)
{
    if (const size_t before = out.size(); edit_leaf(c, p, v, ch, out))
        return true;
    else if (out.size() != before || !c.why.empty())
        return false;
    std::vector<cell> cells;
    cells.reserve(v.cells() + ch.size());
    uint16_t i = 0;
    size_t j = 0;
    while (i < v.cells() || j < ch.size())
    {
        const int cmp = i >= v.cells() ? 1 : j >= ch.size() ? -1 : v.key(i).compare(ch[j].key);
        if (cmp < 0)
        {
            cells.push_back({v.key(i), v.row(i)});
            ++i;
            continue;
        }
        if (cmp == 0)
        {
            free_overflow(c, v.row(i).overflow);
            ++i;
        }
        const tree_change& x = ch[j++];
        if (x.row)
            cells.push_back({x.key, write_row(c, *x.row, x.commit_ts)});
    }
    c.s.replaced(p);
    const bool append = ch.size() > 0 && v.cells() > 0 && ch.front().key > v.key(static_cast<uint16_t>(v.cells() - 1));
    pack_leaves(c, cells, append, out);
    return true;
}

// A leaf of this bundle under a quarter full is merged with the neighbour after it (or before it, for the last) when
// that one is in memory and both fit in a page at three quarters, so deletes do not leave a tree of near-empty leaves.
void merge_small_leaves(ctx& c, std::vector<entry>& es)
{
    const auto used = [&](page_no p) { return capacity - page_view(c.s.page(p)).free_bytes(); };
    for (size_t i = 0; i < es.size(); ++i)
    {
        if (!es[i].rebuilt || es.size() < 2 || used(es[i].child) >= capacity / 4)
            continue;
        const size_t a = i + 1 < es.size() ? i : i - 1, b = a + 1;
        const char* pb = c.s.page(es[b].child);
        const char* pa = c.s.page(es[a].child);
        if (!pa || !pb || used(es[a].child) + used(es[b].child) > capacity * 3 / 4)
            continue;
        std::vector<cell> cells;
        for (const char* bytes : {pa, pb})
        {
            const page_view v(bytes);
            for (uint16_t k = 0; k < v.cells(); ++k)
                cells.push_back({v.key(k), v.row(k)});
        }
        std::vector<entry> merged;
        pack_leaves(c, cells, false, merged);
        c.s.replaced(es[a].child);
        c.s.replaced(es[b].child);
        // The pair keeps the first one's lower bound.
        merged.front().key = es[a].key;
        es.erase(es.begin() + static_cast<ptrdiff_t>(a), es.begin() + static_cast<ptrdiff_t>(b) + 1);
        es.insert(es.begin() + static_cast<ptrdiff_t>(a), merged.begin(), merged.end());
        i = a;
    }
}

bool apply_inner(ctx& c, page_no p, const page_view& v, std::span<const tree_change> ch, std::vector<entry>& out)
{
    // Each child the changes reach, and the pages it became.
    struct changed
    {
        int k;
        std::vector<entry> got;
    };
    std::vector<changed> done;
    for (size_t j = 0; j < ch.size();)
    {
        // The changes of this child: below the next cell's key.
        const int k = child_index(v, ch[j].key);
        size_t end = ch.size();
        if (k + 1 < static_cast<int>(v.cells()))
        {
            const std::string_view upper = v.key(static_cast<uint16_t>(k + 1));
            end = static_cast<size_t>(
                std::lower_bound(ch.begin() + static_cast<ptrdiff_t>(j), ch.end(), upper,
                                 [](const tree_change& x, std::string_view u) { return x.key < u; }) -
                ch.begin());
        }
        done.push_back({k, {}});
        if (!apply_node(c, child_at(v, k), ch.subspan(j, end - j), done.back().got))
            return false;
        j = end;
    }
    // Every child one page again, none a small leaf to merge: a copy of this page with their numbers changed.
    bool in_place = true;
    for (const changed& d : done)
        in_place = in_place && d.got.size() == 1 &&
                   (v.level() != 1 || capacity - page_view(c.s.page(d.got[0].child)).free_bytes() >= capacity / 4);
    if (in_place)
    {
        page_no no = 0;
        page_builder b(c.s.fresh(no));
        b.clone(v, no);
        for (const changed& d : done)
            b.set_child(d.k, d.got[0].child);
        b.seal(c.lsn);
        c.s.replaced(p);
        out.push_back({std::string(), no, v.level(), true});
        return true;
    }
    std::vector<entry> es;
    es.reserve(v.cells() + 2);
    size_t d = 0;
    for (int k = -1; k < static_cast<int>(v.cells()); ++k)
    {
        std::string own = k < 0 ? std::string() : std::string(v.key(static_cast<uint16_t>(k)));
        if (d == done.size() || done[d].k != k)
        {
            es.push_back({std::move(own), child_at(v, k), static_cast<uint8_t>(v.level() - 1)});
            continue;
        }
        // The first page keeps this child's own lower bound; the ones a split added bring their first keys.
        const std::vector<entry>& got = done[d++].got;
        for (size_t g = 0; g < got.size(); ++g)
            es.push_back({g == 0 ? own : got[g].key, got[g].child, got[g].level, true});
    }
    if (v.level() == 1)
        merge_small_leaves(c, es);
    c.s.replaced(p);
    if (!es.empty())
        pack_inners(c, es, v.level(), out);
    return true;
}

bool apply_node(ctx& c, page_no p, std::span<const tree_change> ch, std::vector<entry>& out)
{
    const char* bytes = c.s.page(p);
    if (!bytes)
        return c.why = "page " + std::to_string(p) + " is not in memory", false;
    const page_view v(bytes);
    return v.kind() == page_kind::leaf ? apply_leaf(c, p, v, ch, out) : apply_inner(c, p, v, ch, out);
}

}   // namespace

page_no create(page_source& s, uint64_t lsn)
{
    page_no no = 0;
    page_builder b(s.fresh(no));
    b.init(page_kind::leaf, no);
    b.seal(lsn);
    return no;
}

step get(page_source& s, page_no root, std::string_view key, std::string& row, uint64_t& commit_ts, page_no& missing)
{
    page_no p = root;
    for (;;)
    {
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, step::wait;
        const page_view v(bytes);
        if (v.kind() == page_kind::inner)
        {
            p = v.child_for(key);
            continue;
        }
        bool exact = false;
        const uint16_t at = v.lower_bound(key, exact);
        if (!exact)
            return step::end;
        const leaf_row r = v.row(at);
        if (const step st = read_row(s, r, row, missing); st != step::row)
            return st;
        commit_ts = r.commit_ts;
        return step::row;
    }
}

void missing(page_source& s, page_no root, std::span<const tree_change> changes, std::vector<page_no>& out)
{
    const auto add = [&](page_no p) {
        if (std::find(out.begin(), out.end(), p) == out.end())
            out.push_back(p);
    };
    for (const tree_change& x : changes)
    {
        page_no p = root;
        for (;;)
        {
            const char* bytes = s.page(p);
            if (!bytes)
            {
                add(p);
                break;
            }
            const page_view v(bytes);
            if (v.kind() == page_kind::inner)
            {
                p = v.child_for(x.key);
                continue;
            }
            bool exact = false;
            const uint16_t at = v.lower_bound(x.key, exact);
            for (page_no o = exact ? v.row(at).overflow : 0; o;)
            {
                const char* ob = s.page(o);
                if (!ob)
                {
                    add(o);
                    break;
                }
                o = page_view(ob).link();
            }
            break;
        }
    }
}

bool apply(page_source& s, page_no root, std::span<const tree_change> changes, uint64_t lsn, page_no& new_root,
           std::string& why)
{
    for (const tree_change& x : changes)
        if (x.key.size() > max_key)
            return why = "a key of " + std::to_string(x.key.size()) + " bytes, over " + std::to_string(max_key), false;
    if (changes.empty())
        return new_root = root, true;
    ctx c{s, lsn, why, {}};
    std::vector<entry> top;
    if (!apply_node(c, root, changes, top))
        return false;
    // A root that split gets a new level above it, as often as it takes.
    while (top.size() > 1)
    {
        std::vector<entry> up;
        pack_inners(c, top, static_cast<uint8_t>(top.front().level + 1), up);
        top.swap(up);
    }
    if (top.empty())
        return new_root = create(s, lsn), true;
    new_root = top.front().child;
    // A root with one child is that child.
    for (;;)
    {
        const page_view v(s.page(new_root));
        if (v.kind() != page_kind::inner || v.cells() != 0)
            break;
        const page_no only = v.link();
        s.replaced(new_root);
        new_root = only;
    }
    return true;
}

bool gather(page_source& s, std::vector<page_no>& todo, std::vector<page_no>& all, std::vector<page_no>& missing)
{
    std::vector<page_no> later;
    while (!todo.empty())
    {
        const page_no p = todo.back();
        todo.pop_back();
        const char* bytes = s.page(p);
        if (!bytes)
        {
            later.push_back(p);
            missing.push_back(p);
            continue;
        }
        all.push_back(p);
        const page_view v(bytes);
        if (v.kind() == page_kind::inner)
        {
            for (int k = -1; k < static_cast<int>(v.cells()); ++k)
                todo.push_back(child_at(v, k));
        }
        else if (v.kind() == page_kind::leaf)
        {
            for (uint16_t i = 0; i < v.cells(); ++i)
                if (v.row(i).overflow)
                    todo.push_back(v.row(i).overflow);
        }
        else if (v.kind() == page_kind::overflow && v.link())
            todo.push_back(v.link());
    }
    todo = std::move(later);
    return todo.empty();
}

bool measure(page_source& s, page_no root, shape& out, page_no& missing)
{
    out = {};
    std::vector<std::pair<page_no, size_t>> todo{{root, 1}};
    while (!todo.empty())
    {
        const auto [p, depth] = todo.back();
        todo.pop_back();
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, false;
        const page_view v(bytes);
        out.height = std::max(out.height, depth);
        if (v.kind() == page_kind::inner)
        {
            ++out.inners;
            for (int k = -1; k < static_cast<int>(v.cells()); ++k)
                todo.push_back({child_at(v, k), depth + 1});
        }
        else if (v.kind() == page_kind::leaf)
        {
            ++out.leaves;
            out.rows += v.cells();
            out.leaf_bytes_used += capacity - v.free_bytes();
            for (uint16_t i = 0; i < v.cells(); ++i)
                for (page_no o = v.row(i).overflow; o;)
                {
                    const char* ob = s.page(o);
                    if (!ob)
                        return missing = o, false;
                    ++out.overflow;
                    o = page_view(ob).link();
                }
        }
    }
    return true;
}

bool count_pages(page_source& s, page_no root, uint64_t& pages, page_no& missing)
{
    pages = 0;
    // Every leaf is at the same depth: the leftmost path says how deep.
    size_t height = 1;
    for (page_no p = root;; ++height)
    {
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, false;
        const page_view v(bytes);
        if (v.kind() != page_kind::inner)
            break;
        p = child_at(v, -1);
    }
    std::vector<std::pair<page_no, size_t>> todo{{root, 1}};
    while (!todo.empty())
    {
        const auto [p, depth] = todo.back();
        todo.pop_back();
        ++pages;
        if (depth == height)
            continue;
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, false;
        const page_view v(bytes);
        if (depth + 1 == height)
        {
            pages += v.cells() + 1u;   // its children are leaves, counted unread
            continue;
        }
        for (int k = -1; k < static_cast<int>(v.cells()); ++k)
            todo.push_back({child_at(v, k), depth + 1});
    }
    return true;
}

bool split_keys(page_source& s, page_no root, size_t want, std::string_view lo, std::string_view hi, size_t min_leaves,
                std::vector<std::string>& out, page_no& missing)
{
    out.clear();
    size_t height = 1;
    for (page_no p = root;; ++height)
    {
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, false;
        const page_view v(bytes);
        if (v.kind() != page_kind::inner)
            break;
        p = child_at(v, -1);
    }
    if (height == 1 || want < 2)
        return true;
    // The leaves' parents that reach into [lo, hi), left to right, with the run of their keys inside it: each key there
    // starts a leaf of the part.  Only the keys chosen at the end are copied.
    struct run
    {
        page_no page;
        uint16_t first, count;
    };
    std::vector<run> runs;
    size_t keys = 0;
    std::vector<std::pair<page_no, size_t>> todo{{root, 1}};
    while (!todo.empty())
    {
        const auto [p, depth] = todo.back();
        todo.pop_back();
        const char* bytes = s.page(p);
        if (!bytes)
            return missing = p, false;
        const page_view v(bytes);
        const uint16_t n = v.cells();
        if (depth + 1 == height)
        {
            uint16_t a = 0;
            while (a < n && !lo.empty() && v.key(a) <= lo)
                ++a;
            uint16_t b = a;
            while (b < n && (hi.empty() || v.key(b) < hi))
                ++b;
            if (b > a)
            {
                runs.push_back({p, a, static_cast<uint16_t>(b - a)});
                keys += b - a;
            }
            continue;
        }
        // Child k holds the keys from separator k (-1: from the start) to separator k + 1 (past the last: to the end).
        for (int k = n; k-- > -1;)
        {
            if (k >= 0 && !hi.empty() && v.key(static_cast<uint16_t>(k)) >= hi)
                continue;
            if (k + 1 < n && !lo.empty() && v.key(static_cast<uint16_t>(k + 1)) <= lo)
                continue;
            todo.push_back({child_at(v, k), depth + 1});
        }
    }
    const size_t leaves = keys + 1, n = std::min(want, leaves / std::max<size_t>(min_leaves, 1));
    if (n < 2)
        return true;
    size_t at = 0, i = 1, pick = leaves / n - 1;   // the i-th cut is key i * leaves / n - 1 of the part
    for (const run& r : runs)
    {
        for (; i < n && pick < at + r.count; pick = ++i * leaves / n - 1)
        {
            const char* bytes = s.page(r.page);
            if (!bytes)
                return out.clear(), missing = r.page, false;
            out.emplace_back(page_view(bytes).key(static_cast<uint16_t>(r.first + (pick - at))));
        }
        at += r.count;
    }
    return true;
}

// ── the cursor ──────────────────────────────────────────────────────────────

step cursor::seek(const char*& leaf, page_no& missing)
{
    if (m_done)
        return step::end;
    if (!m_started)
    {
        m_started = true;
        m_path.push_back({m_root, INT32_MIN});
    }
    const int dir = m_reverse ? -1 : 1;
    // Positions are set when a level's page is first seen: from m_from on the way down to the first leaf, at the
    // first or the last child after it.
    for (;;)
    {
        if (m_path.empty())
        {
            m_done = true;
            return step::end;
        }
        level& top = m_path.back();
        const char* bytes = m_s.page(top.page);
        if (!bytes)
            return missing = top.page, step::wait;
        const page_view v(bytes);
        const bool is_leaf = v.kind() == page_kind::leaf;
        const int n = v.cells();
        if (top.index == INT32_MIN)
        {
            if (is_leaf)
            {
                if (!m_seen_leaf && !m_from.empty())
                {
                    bool exact = false;
                    const int at = v.lower_bound(m_from, exact);
                    top.index = m_reverse ? (exact ? at : at - 1) : at;
                }
                else
                    top.index = m_reverse ? n - 1 : 0;
                m_seen_leaf = true;
            }
            else if (!m_seen_leaf && !m_from.empty())
                top.index = child_index(v, m_from);
            else
                top.index = m_reverse ? n - 1 : -1;
        }
        const bool in_range = is_leaf ? (top.index >= 0 && top.index < n) : (top.index >= -1 && top.index < n);
        if (!in_range)
        {
            m_path.pop_back();
            if (!m_path.empty())
                m_path.back().index += dir;
            continue;
        }
        if (!is_leaf)
        {
            m_path.push_back({child_at(v, top.index), INT32_MIN});
            continue;
        }
        leaf = bytes;
        return step::row;
    }
}

step cursor::next(std::string& key, std::string& row, uint64_t& commit_ts, page_no& missing)
{
    const char* bytes = nullptr;
    if (const step st = seek(bytes, missing); st != step::row)
        return st;
    level& top = m_path.back();
    const page_view v(bytes);
    const leaf_row r = v.row(static_cast<uint16_t>(top.index));
    if (const step st = read_row(m_s, r, row, missing); st != step::row)
        return st;
    key.assign(v.key(static_cast<uint16_t>(top.index)));
    commit_ts = r.commit_ts;
    top.index += m_reverse ? -1 : 1;
    return step::row;
}

step cursor::next_cells(cell_run& out, size_t max, page_no& missing)
{
    out.n = 0;
    const char* bytes = nullptr;
    if (const step st = seek(bytes, missing); st != step::row)
        return st;
    const level& top = m_path.back();
    const int left = m_reverse ? top.index + 1 : page_view(bytes).cells() - top.index;
    out.page = bytes;
    out.at = static_cast<uint16_t>(top.index);
    out.dir = m_reverse ? -1 : 1;
    out.n = static_cast<uint16_t>(std::min<size_t>(max, static_cast<size_t>(left)));
    return step::row;
}

step cursor::next_run(row_run& out, size_t max, std::string& key, std::string& row, page_no& missing)
{
    out.n = 0;
    const char* bytes = nullptr;
    if (const step st = seek(bytes, missing); st != step::row)
        return st;
    level& top = m_path.back();
    const page_view v(bytes);
    const int dir = m_reverse ? -1 : 1;
    const int n = v.cells();
    {
        const leaf_row r = v.row(static_cast<uint16_t>(top.index));
        if (r.overflow || r.packed || r.inline_bytes.size() != r.total)
        {
            if (const step st = read_row(m_s, r, row, missing); st != step::row)
                return st;
            key.assign(v.key(static_cast<uint16_t>(top.index)));
            out.keys[0] = key;
            out.rows[0] = row;
            out.n = 1;
            top.index += dir;
            return step::row;
        }
    }
    for (; out.n < max && top.index >= 0 && top.index < n; top.index += dir)
    {
        if (!v.plain_cell(static_cast<uint16_t>(top.index), out.keys[out.n], out.rows[out.n]))
            break;
        ++out.n;
    }
    return step::row;
}

}   // namespace socketley::sql::db::btree
