#pragma once
// A tree loaded from the bottom (plan sqldb_P61 8.10, W9): rows that come in key order fill leaves straight into new
// pages, each inner level made as the pages below it close; rows in any order are sorted in memory and spilled as
// sorted runs, trees of their own that seal() merges.  No published root reaches a load's pages until the commit
// that carries its root, so a load that ends without one leaves free pages behind and nothing else.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "db_btree.h"
#include "db_pages.h"

namespace socketley::sql::db
{

// Where a load's pages come from and go: the store's free pages, written as each is sealed.
class load_pages
{
public:
    virtual ~load_pages() = default;
    // A frame for a new page that no root reaches; dirty until written.
    virtual char* take(uint64_t load, page_no& p) = 0;
    virtual void write(page_no p, std::function<void(bool ok)> done) = 0;
    virtual page_source& source() = 0;
    // `p` brought into memory, then `then`.
    virtual void fetch(page_no p, std::function<void()> then) = 0;
    // Pages of the load free again (a run merged, a load that ended without its commit).
    virtual void give_back(uint64_t load, const std::vector<page_no>& pages) = 0;
};

class bulk_load : public std::enable_shared_from_this<bulk_load>
{
public:
    // ascending: each key is greater than the one before; any: keys in any order, sorted at seal().
    enum class order : uint8_t { ascending, any };

    // `budget`: the sorter's bytes in memory before they go out as a run.
    bulk_load(load_pages& pages, std::shared_ptr<const bool> alive, uint64_t id, order o, uint64_t commit_ts,
              size_t budget = size_t{32} << 20);
    ~bulk_load();
    bulk_load(const bulk_load&) = delete;
    bulk_load& operator=(const bulk_load&) = delete;

    uint64_t id() const { return m_id; }
    order kind() const { return m_order; }
    size_t rows() const { return m_rows; }
    // The last key an ascending load took.
    const std::string& last() const { return m_last; }

    // A row, or (any order only) the deletion of a key added before when `row` is null; a later add of a key
    // replaces an earlier one.  `unique`: the key's first bytes that no other row that stays may share (0: none).
    void add(std::string_view key, const std::string* row, uint32_t unique = 0);
    // The sorter's bytes in memory, and its rows written out as a sorted run.
    size_t memory() const { return m_arena.size() + m_offs.size() * sizeof(uint32_t); }
    void spill();
    // Page writes not yet answered past this many hold the loader back until they drain.
    static constexpr size_t max_writes = 1024;
    bool busy() const { return m_writes > max_writes; }
    void when_idle(std::function<void()> then);

    // Two rows whose `unique` prefixes are equal.
    struct duplicate
    {
        std::string key, row, other_key, other_row;
    };
    // The tree finished: runs merged, the last pages closed; `done(why, dup)`, `why` empty on success.  Nothing is
    // added after.
    void seal(std::function<void(std::string why, std::optional<duplicate> dup)> done);
    bool sealed() const { return m_sealed; }
    page_no root() const { return m_root; }
    // `then(ok)` once every page written so far is on the disk (not yet synced).
    void when_written(std::function<void(bool ok)> then);
    // The sealed tree's pages.
    const std::vector<page_no>& pages() const { return m_pages; }
    // A commit carries the tree: its pages are no longer given back when the load goes.
    void keep() { m_kept = true; }

private:
    // One page of a level being filled, in memory of its own: a pool frame is written and evicted under it.
    struct open_page
    {
        std::unique_ptr<char[]> bytes;
        bool open{false};
        uint16_t cells{0};
        size_t used{0};
        std::string first;
        size_t closed{0};   // pages of this level closed so far
    };
    // A tree filled in key order into `pages`.
    struct builder
    {
        std::vector<open_page> levels;
        std::vector<page_no>* pages{nullptr};
    };
    struct run
    {
        page_no root{0};
        std::vector<page_no> pages;
    };
    struct merge;

    void put(builder& b, std::string_view key, std::string_view row);
    void child(builder& b, size_t level, std::string_view key, page_no child);
    void close(builder& b, size_t level);
    page_no finish(builder& b);
    // `p` copied into a page of the pool, sealed and written; its number.
    page_no out(builder& b, open_page& p);
    char* start(open_page& p);
    char* take(builder& b, page_no& p);
    void written(page_no p);
    // The sorter's entries in key order, the last of each key kept; two rows of one key whose `unique` covers it are
    // a duplicate, kept in m_dup.
    void sort_entries(std::vector<uint32_t>& order);
    // Whether `rest`, a newer entry's, and `older` of the same key are two rows a unique key may not both hold.
    static bool repeats(std::string_view key, std::string_view rest, std::string_view older);
    std::string_view entry_key(uint32_t off) const;
    std::string_view entry_rest(uint32_t off) const;
    void step_merge(std::shared_ptr<merge> m);
    void release(std::vector<page_no>& pages);

    load_pages& m_p;
    std::shared_ptr<const bool> m_alive;
    uint64_t m_id;
    order m_order;
    uint64_t m_ts;
    size_t m_budget;
    size_t m_rows{0};
    std::string m_last;
    builder m_tree;
    std::vector<page_no> m_pages;
    // The sorter: [varint key length][key][flags][varint unique][varint row length][row] per entry.
    std::string m_arena;
    std::vector<uint32_t> m_offs;
    std::vector<run> m_runs;
    size_t m_writes{0};
    bool m_write_failed{false};
    std::string m_failed;
    std::optional<duplicate> m_dup;
    std::vector<std::function<void()>> m_idle;
    std::vector<std::function<void(bool)>> m_written;
    bool m_sealed{false}, m_sealing{false}, m_kept{false};
    page_no m_root{0};
    std::shared_ptr<bool> m_self_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql::db
