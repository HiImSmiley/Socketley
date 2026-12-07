#pragma once
// The copy-on-write B+-trees of a database (plan sqldb_P61 8.3, 8.3a): a table clustered by its primary key, an
// index by its key and the primary key.  Reading descends from a published root and never latches, since no published
// page changes; applying a bundle rebuilds each node it touches once, into fresh pages, and answers the new root.
// The pages come from a page_source (the buffer pool, or a map in the tests); a page not in memory makes a read
// answer `wait` with its number, and apply() wants every page of its paths in memory first (missing() lists them).
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "db_pages.h"
#include "db_store.h"

namespace socketley::sql::db
{

class page_source
{
public:
    virtual ~page_source() = default;
    // A published page in memory, nullptr when it has to be read first.
    virtual const char* page(page_no p) = 0;
    // A frame for a new page and its number from the free list; the caller builds and seals it before publishing.
    virtual char* fresh(page_no& p) = 0;
    // A published page the new root no longer reaches: freed once no snapshot holds an older root (8.3a).
    virtual void replaced(page_no p) = 0;
};

// One change of a bundle to one tree: the row now under `key`, or none (deleted).
struct tree_change
{
    std::string_view key;
    const std::string* row{nullptr};
    uint64_t commit_ts{0};
};

namespace btree
{

// A new tree, one empty leaf, sealed at `lsn`; its root.
page_no create(page_source& s, uint64_t lsn);

// The row under `key`: `row`, its commit_ts; `end` for none; `wait` with `missing` the page to read first.
step get(page_source& s, page_no root, std::string_view key, std::string& row, uint64_t& commit_ts, page_no& missing);

// The pages applying changes of `keys` (sorted) reads that are not in memory: the paths, and the overflow chains of
// the rows they replace.  Empty means apply() can run.
void missing(page_source& s, page_no root, std::span<const tree_change> changes, std::vector<page_no>& out);

// Applies `changes` (sorted by key, one per key) at `lsn` and answers the new root; every page it reads must be in
// memory.  False with `why` for a key longer than max_key, which the caller refuses before it commits (54000).
bool apply(page_source& s, page_no root, std::span<const tree_change> changes, uint64_t lsn, page_no& new_root,
           std::string& why);

// A dropped tree's pages (DROP TABLE, TRUNCATE) a level per try: in-memory ones of `todo` go to `all`, their children to
// `todo`, the rest to `missing`; true once `todo` is empty.
bool gather(page_source& s, std::vector<page_no>& todo, std::vector<page_no>& all, std::vector<page_no>& missing);

// The depth and the pages of a tree, for tests and VACUUM's figures; false with `missing`.
struct shape
{
    size_t height{0}, leaves{0}, inners{0}, overflow{0}, rows{0};
    uint64_t leaf_bytes_used{0};
};
bool measure(page_source& s, page_no root, shape& out, page_no& missing);

// The pages of the tree's inner levels and leaves, read from its inner pages alone (rows' overflow pages are not
// counted); false with `missing`.
bool count_pages(page_source& s, page_no root, uint64_t& pages, page_no& missing);

// Up to `want` - 1 keys that cut the part of the tree in [lo, hi) (empty: open) into ranges of about as many leaves and
// at least `min_leaves` each, ascending, read from the inner pages above the leaves; none when that part holds fewer
// than two such ranges.  False with `missing`.
bool split_keys(page_source& s, page_no root, size_t want, std::string_view lo, std::string_view hi, size_t min_leaves,
                std::vector<std::string>& out, page_no& missing);

// A scan of one tree from a key, ascending, or descending from the last key at or before it (empty: from the end).
class cursor
{
public:
    cursor(page_source& s, page_no root, std::string from, bool reverse)
        : m_s(s), m_root(root), m_from(std::move(from)), m_reverse(reverse) {}
    // The next key and row; `wait` with `missing` to read first, then next() again.
    step next(std::string& key, std::string& row, uint64_t& commit_ts, page_no& missing);
    // The next rows of the current leaf, viewed in its page, at most `max`; a row with overflow pages or packed by LZ4
    // comes alone, assembled in `key` and `row`.
    step next_run(row_run& out, size_t max, std::string& key, std::string& row, page_no& missing);
    // The next cells of the current leaf on its page, at most `max`, not moved past until took().
    step next_cells(cell_run& out, size_t max, page_no& missing);
    void took(size_t k) { m_path.back().index += static_cast<int>(k) * (m_reverse ? -1 : 1); }

private:
    // Moved to the next cell of a leaf; `step::row` with that leaf's bytes.
    step seek(const char*& leaf, page_no& missing);
    struct level
    {
        page_no page;
        int index;   // the next cell (a leaf) or child (an inner page, -1 the leftmost) to visit
    };
    page_source& m_s;
    page_no m_root;
    std::string m_from;
    bool m_reverse;
    bool m_started{false}, m_done{false};
    bool m_seen_leaf{false};   // the first leaf was positioned at m_from; later ones start at their first or last
    std::vector<level> m_path;
};

}   // namespace btree
}   // namespace socketley::sql::db
