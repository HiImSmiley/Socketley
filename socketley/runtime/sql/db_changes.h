#pragma once
// A database's change feed (plan sqldb_P61 6.8): each committed transaction's row changes in commit order, kept for
// readers that resume in a ring of bounded bytes, and read a page at a time by /_changes and the in-daemon cdc call.
// The position is the commit's ts.  A reader whose place the ring no longer holds is told `reset` and copied the
// tables page by page (op r, each row at the copy's position), then `synced`, then the changes after the copy.
// Replica identity is Postgres' DEFAULT (a delete's before is its key, an update's only when the key changed) unless a
// reader asks for the whole old row, as FULL gives it.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "db_catalog.h"
#include "db_txn.h"
#include "db_types.h"
#include "../../shared/sql/change_event.h"

namespace socketley::sql::db
{

class db_engine;
struct copy_run;

// One row change as the ring keeps it: its commit, its table's shape and both sides' values as text.
struct feed_change
{
    uint64_t ts{0};
    uint64_t xid{0};
    int64_t ts_us{0};
    char op{'c'};
    bool last{false};           // the transaction's last change, which carries its position to a reader
    bool key_changed{false};
    std::shared_ptr<const change_relation> rel;
    // Per column of rel, the value's offset and length in `blob`; a length of `null_len` is NULL; empty: no side.
    static constexpr uint32_t null_len = 0xffffffffu;
    std::vector<std::pair<uint32_t, uint32_t>> before, after;
    std::string blob;
    size_t bytes() const { return blob.size() + 8 * (before.size() + after.size()) + sizeof(feed_change); }
};

// What a reader asks for: its tables, the old row it wants, and where it stands.
struct feed_query
{
    std::vector<std::pair<std::string, std::string>> tables;   // (schema, table); empty for every table
    bool full_before{false};
    // In the changes: after the commit at `since`, its first `skip` changes already read.  `fresh`: never read, so a
    // copy first.  In a copy: the cursor `after` of the copy taken at `at`.
    bool fresh{false};
    bool now{false};   // from the newest commit on, nothing before it
    uint64_t since{0};
    uint32_t skip{0};
    std::string after;
    uint64_t at{0};
    size_t limit{500};
    size_t max_bytes{1u << 20};
    // The relations whose columns this reader was told already; null: each page tells them once.
    std::set<const change_relation*>* told{nullptr};
};

struct feed_event
{
    uint64_t id{0};
    std::string name;   // c, u, d, t, r, reset, synced
    std::string data;   // change_event's line, or {} for reset and synced
    bool ends_txn{false};
};

struct feed_page
{
    std::vector<feed_event> events;
    // Where the reader stands after it: in the changes (since, skip) or in a copy (after, at).
    bool copying{false};
    uint64_t since{0};
    uint32_t skip{0};
    std::string after;
    uint64_t at{0};
    bool more{false};   // more is there to read at once
    std::string error;
};

class change_feed
{
public:
    explicit change_feed(db_engine& e) : m_e(e) {}

    // Capture on, from the next transaction to begin; `db` names the database in each change.
    void enable(std::string_view db);
    bool on() const { return m_on; }
    uint64_t head() const { return m_head; }
    uint64_t from() const { return m_from; }
    size_t kept() const { return m_ring.size(); }
    size_t kept_bytes() const { return m_bytes; }
    uint64_t resets() const { return m_resets; }

    // A transaction committed at `ts` in commit order: its changes rendered against `view` (its own catalog then),
    // those before one of its DDLs against the catalog they were made at (txn::capture_views), or, when it did not
    // keep them whole, a gap no reader's place crosses.
    void committed(uint64_t ts, uint64_t xid, bool whole, std::vector<txn::captured> cs,
                   std::shared_ptr<const catalog_view> view,
                   const std::vector<std::pair<uint64_t, std::shared_ptr<const catalog_view>>>* views = nullptr);

    // One page for a reader; `done` may run inside the call or later, when the copy's pages come from the disk.
    void page(feed_query q, std::function<void(feed_page)> done);

    // Readers come back for more when a commit lands: each listener is told once per commit.
    uint64_t listen(std::function<void()> f);
    void unlisten(uint64_t id);
    // The runtime's tick: the ring kept to its bound, which is larger while readers are about.
    void tick(int64_t now_s);
    void seen(int64_t now_s) { m_seen_s = now_s; }

    // The ring's bound while a reader is open or was seen within resume_secs, and otherwise.
    static constexpr size_t ring_bytes = 32u << 20;
    static constexpr size_t idle_ring_bytes = 1u << 20;
    static constexpr int64_t resume_secs = 120;

    // A change written as a reader gets it: change_event's line with the old row this reader asked for.
    static void write_line(const feed_change& c, bool full_before, bool with_columns, std::string& out);

private:
    struct shape
    {
        std::shared_ptr<const change_relation> rel;
        std::shared_ptr<const catalog_view> held;   // keeps `seen` valid
        const relation_desc* seen{nullptr};
        std::vector<type_ref> types;
        std::vector<uint16_t> all;
        std::vector<int> column_of;                 // per stored column, its place in rel->columns or -1 (dropped)
        std::shared_ptr<const missing_values> missing;
    };
    // The shape of `r` as of `view`, made again only when its columns changed.
    shape* shape_of(const relation_desc& r, const std::shared_ptr<const catalog_view>& view);
    // A stored row's values as text into one side of `c`; false for bytes that do not decode.
    bool values_of(const shape& s, std::string_view row, std::vector<std::pair<uint32_t, uint32_t>>& side,
                   std::string& blob);
    bool wanted(const feed_query& q, const change_relation& rel) const;
    void trim(size_t cap);
    void gap(uint64_t ts);
    void copy_page(std::shared_ptr<copy_run> run);

    db_engine& m_e;
    bool m_on{false};
    std::string m_db;
    std::deque<feed_change> m_ring;
    size_t m_bytes{0};
    uint64_t m_from{0};   // every commit after it is in the ring
    uint64_t m_head{0};   // the newest commit the feed heard of
    uint64_t m_resets{0};
    int64_t m_seen_s{0};
    std::unordered_map<oid, shape> m_shapes;
    std::map<uint64_t, std::function<void()>> m_listeners;
    uint64_t m_next_listener{1};
    zone m_utc;
    arena m_arena;
};


}   // namespace socketley::sql::db
