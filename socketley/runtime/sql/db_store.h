#pragma once
// The seam between a sql database's storage and its transactions (plan sqldb_P61 8.3, 8.3a, 8.4, 8.5).  The store
// keeps the committed state as copy-on-write B+-trees under a published root; a transaction reads a snapshot (one
// published root), keeps its own changes in a write set above it, and at commit hands the store one change list that
// goes into the WAL bundle and, once synced, into a new root.  Nothing here blocks: a read that needs a page from the
// disk says `wait` and calls back when the page is in.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql::db
{

class bulk_load;

// The sqlstate of a statement that must run on the database's owning shard (plan sqldb_P61 13.x): another shard reads
// published pages alone, so a write, a lock or a sequence moves the connection there and never reaches a client.
inline constexpr std::string_view needs_owner_state = "SKLMV";

// A tree of the database: a table (clustered by its primary key) or an index (key, then the primary key).
using tree_id = uint32_t;
inline constexpr tree_id catalog_tree = 1;   // the catalog's own tables start here; db_catalog names the rest

// Keys are byte strings whose memcmp order is the order of the typed key (db_keys.h encodes them), so the trees and the
// write sets compare bytes only.  A row is the stored row's bytes (db_rowfmt.h): its columns, a null bitmap and the
// commit_ts of the commit that wrote it (6 bytes, for the writers' conflict check).
struct row_view
{
    std::string_view bytes;
    uint64_t commit_ts{0};
};

// A published state: the catalog's root page, the commit_ts of the last commit in it and the WAL position after it.
struct root
{
    uint32_t catalog_page{0};
    uint64_t commit_ts{0};
    uint64_t lsn{0};
};

class store;

// A snapshot holds its root and the epoch that keeps that root's pages from being freed (8.3a); moved, never copied.
class snapshot
{
public:
    snapshot() = default;
    snapshot(snapshot&& o) noexcept;
    snapshot& operator=(snapshot&& o) noexcept;
    snapshot(const snapshot&) = delete;
    snapshot& operator=(const snapshot&) = delete;
    ~snapshot();   // releases the epoch

    const root& at() const { return m_root; }
    bool valid() const { return m_store != nullptr; }
    // The version it reads: the owner's pinned version, or the published one another shard took.
    uint64_t version() const { return m_epoch; }

private:
    friend class store;
    store* m_store{nullptr};
    root m_root{};
    uint64_t m_epoch{0};
};

// What a read step brought: a row, the end, or "a page is on its way" (the caller parks and is called back).
enum class step : uint8_t { row, end, wait, error };

// Rows of a scan handed out together, each good until the cursor's next call.
struct row_run
{
    static constexpr size_t cap = 256;
    size_t n{0};
    std::string_view keys[cap];
    std::string_view rows[cap];
};

// Cells of one leaf on its page, for a scan that reads them there: cell at, at + dir, ... (n of them), each checked
// plain (page_view::plain_cell's flags) by the reader, who hands back how many it took.
struct cell_run
{
    const char* page{nullptr};
    uint16_t at{0}, n{0};
    int8_t dir{1};
    uint16_t last() const { return static_cast<uint16_t>(at + (n - 1) * dir); }
};

// A forward scan of one tree at one snapshot from a key, ascending; a descending scan is `reverse`.
class cursor
{
public:
    virtual ~cursor() = default;
    // The next key and row, good until the next call; on `wait` the caller returns to the loop and calls next() again
    // after `ready` ran.
    virtual step next(std::string_view& key, row_view& row) = 0;
    virtual void when_ready(std::function<void()> ready) = 0;
    // The next rows, at most `max` (1..row_run::cap) of them; a store that reads row by row hands out one.
    virtual step next_run(row_run& out, size_t /*max*/)
    {
        out.n = 0;
        row_view r;
        const step st = next(out.keys[0], r);
        if (st == step::row)
        {
            out.rows[0] = r.bytes;
            out.n = 1;
        }
        return st;
    }
    // The next cells of the current leaf, at most `max`, left in place until took(); false when this store reads row by
    // row (the caller takes next_run).
    virtual bool next_cells(cell_run& out, size_t /*max*/, step& /*st*/)
    {
        out.n = 0;
        return false;
    }
    // The first `k` cells of the last next_cells taken.
    virtual void took(size_t /*k*/) {}
};

// One change of a commit: the row now under `key` in `tree`, or none (deleted).
struct change
{
    tree_id tree{0};
    std::string key;
    std::optional<std::string> row;   // without the commit_ts, which the store writes
};

// A tree a commit's load built from the bottom (db_bulk.h): its root and every page of it, on the disk and synced
// before the commit goes into the log, which names them so recovery keeps them out of the free pages.
struct loaded_tree
{
    tree_id tree{0};
    uint32_t root{0};
    std::vector<uint32_t> pages;
    uint64_t load{0};   // the store's number of the load, not in the log
};

// The first byte of a cell of a commit's delta tree: the key's row follows, or it is deleted.
inline constexpr char spill_deleted = 0;
inline constexpr char spill_row = 1;

// A commit as the transaction layer hands it over: its changes in any order, and what it allocated.
struct commit
{
    uint64_t txid{0};
    std::vector<change> changes;
    // Trees loaded whole, the changes of the same tree applied over them.
    std::vector<loaded_tree> loaded;
    // Parts of the write set a large transaction moved to pages (db_txn.h): trees of their own whose cells are a
    // change each (spill_row or spill_deleted, then the row), applied in order before `changes`, which win over them.
    std::vector<loaded_tree> deltas;
    // Trees made or dropped by DDL in this commit (their pages come and go with the commit).
    std::vector<tree_id> created, dropped;
    // Its catalog rows are ANALYZE's figures alone, which bind no statement otherwise (not in the log).
    bool statistics_only{false};
    // While the database has a replication slot: its row changes in statement order (txn::encode_captured), which a
    // slot's reader decodes after a restart as Postgres' wal_level=logical records do.
    std::string feed;
    // `changes` are in (tree, key) order with each key once, as txn::commit_now builds them: nothing sorts them again.
    bool in_order{false};
};

class store
{
public:
    virtual ~store() = default;

    // ── reading ──────────────────────────────────────────────────────────────
    // The newest published state, held until the snapshot goes.
    virtual snapshot latest() = 0;
    // The row under `key` at `s`; `wait` with `ready` called once the page is in.
    virtual step get(const snapshot& s, tree_id t, std::string_view key, row_view& out,
                     std::function<void()> ready) = 0;
    virtual std::unique_ptr<cursor> scan(const snapshot& s, tree_id t, std::string_view from, bool reverse) = 0;
    // The commit_ts of the newest committed row under `key` (0 for none), for a writer's first-updater check: newer
    // than its snapshot means a concurrent commit changed it (40001 under REPEATABLE READ, re-read under READ COMMITTED).
    virtual step newest_ts(tree_id t, std::string_view key, uint64_t& commit_ts, std::function<void()> ready) = 0;
    // Keys that cut the part [lo, hi) of tree `t` at `s` into up to `want` ranges of about as many leaves, at least
    // `min_leaves` each (btree::split_keys); none where the store keeps no pages.
    virtual step split_keys(const snapshot& s, tree_id t, size_t want, std::string_view lo, std::string_view hi,
                            size_t min_leaves, std::vector<std::string>& out, std::function<void()> ready)
    {
        (void)s, (void)t, (void)want, (void)lo, (void)hi, (void)min_leaves, (void)ready;
        out.clear();
        return step::row;
    }

    // A row of a commit in the log but not yet durable and published, which a writer holding the lock its committer
    // gave up at the log (early lock release) reads instead of the published state; `lsn` is the bundle's.
    struct pending_row
    {
        std::string_view key;
        const std::optional<std::string>* row{nullptr};
        uint64_t commit_ts{0}, lsn{0};
    };
    // The pending rows of `t` under `prefix` (exactly `prefix` when `exact`), in key order, until `each` answers false.
    virtual void pending(tree_id, std::string_view /*prefix*/, bool /*exact*/,
                         const std::function<bool(const pending_row&)>& /*each*/)
    {
    }
    // Whether a commit's rows are pending() once commit() returned without answering, so its locks may go then.
    virtual bool pending_at_log() const { return false; }
    // `f` in a later turn of the loop, for work over many rows that gives the loop back; at once without a loop.
    virtual void next_turn(std::function<void()> f) { f(); }
    // `then(ok)` once the log is durable through `lsn` (at once where it is).
    virtual void when_durable(uint64_t /*lsn*/, std::function<void(bool)> then) { then(true); }

    // ── writing ──────────────────────────────────────────────────────────────
    // A new tree's number, made durable with the commit that creates it.
    virtual tree_id new_tree() = 0;
    // The commits go into the WAL as one bundle (8.5); `done(ok, commit_ts of each)` runs once the bundle is synced
    // (per --fsync) and applied copy-on-write under a newly published root.  Commits handed over in one turn of the
    // loop share a bundle (group commit).  ok false: the disk refused (53100), nothing of them is committed.
    virtual void commit(std::vector<commit> commits,
                        std::function<void(bool ok, std::vector<uint64_t> commit_ts)> done) = 0;
    // Inside a commit's done(true): the log position its bundle ends at, 0 where the log has none (a Raft group's).
    virtual uint64_t answer_lsn() const { return 0; }
    // Inside a commit's done(false): its sqlstate and message where the refusal was not the disk's; false for 53100.
    virtual bool commit_refusal(std::string& /*sqlstate*/, std::string& /*message*/) const { return false; }

    // ── loading (db_bulk.h) ──────────────────────────────────────────────────
    // A new load whose pages no root reaches until a commit carries it; null where the store builds no trees so.
    // `ascending`: its keys come in order, else any order.
    virtual std::shared_ptr<bulk_load> load(bool /*ascending*/) { return nullptr; }
    // Whether load() can give a load at all, asked before any work that only a load would use.
    virtual bool takes_loads() const { return false; }
    // A load for a transaction's spilled rows, which no commit carries as pages where the log holds every row.
    virtual std::shared_ptr<bulk_load> spill_run() { return load(true); }
    virtual bool takes_runs() const { return takes_loads(); }
    // A writer whose runs' pages the disk has not caught up with waits: `then` once it has (buffer_pool::held_back).
    virtual bool held_back() const { return false; }
    virtual void when_caught_up(std::function<void()> then) { then(); }
    // Whether the log holds every row (--archive, a node of --nodes): a commit names rows there, never pages.
    virtual bool logs_rows() const { return false; }
    // Whether such a log takes a commit's spilled runs from their pages as it writes them, so they need no reading first.
    virtual bool streams_runs() const { return false; }
    // A load's tree read before its commit, by its root: as get() and scan() read a snapshot's tree.
    virtual step get_at(uint32_t /*root*/, std::string_view /*key*/, row_view& /*out*/, std::function<void()> /*ready*/)
    {
        return step::error;
    }
    virtual std::unique_ptr<cursor> scan_at(uint32_t /*root*/, std::string_view /*from*/, bool /*reverse*/)
    {
        return nullptr;
    }
    // The pages written so far synced, for a commit carrying loads: `then(ok)`.
    virtual void sync_loads(std::function<void(bool)> then) { then(false); }

    // ── state ────────────────────────────────────────────────────────────────
    // Bytes the pages of older roots hold for open snapshots (the version store of 8.4); the transaction layer ends the
    // oldest snapshot with 72000 past the bound this returns as well.
    virtual uint64_t retained_bytes() const = 0;
    // The readers pinning a version of this store, and those holding the oldest state (0 where versions are not kept).
    virtual uint64_t snapshot_pins() const { return 0; }
    virtual size_t oldest_snapshot_pins() const { return 0; }
    virtual uint64_t retained_bound() const = 0;
    virtual uint64_t oldest_snapshot_ts() const = 0;
    // Whether every reader, this shard's and the other shards', reads `version` or a later one.
    virtual bool all_read_from(uint64_t /*version*/) const { return true; }
    // Why the last read answered error, where the store says more than "a read failed".
    virtual bool failure(std::string& /*sqlstate*/, std::string& /*message*/) { return false; }
    // Another shard's store: the catalog generation of the state latest() took last (0 on the owner).
    virtual uint64_t taken_gen() const { return 0; }
    // Of that state, the generation of what binds a statement (the catalog but ANALYZE's statistics).
    virtual uint64_t taken_schema_gen() const { return 0; }
    // The owner: the schema generation of the state latest() gives now.
    virtual uint64_t schema_gen() const { return 0; }
    // The owner: whether `version` is the state its readers take now, and its schema generation then.
    virtual bool shown_at(uint64_t /*version*/, uint64_t& /*schema_gen*/) const { return false; }
    // Another shard: the state `r` of `version`, which the shard that took it keeps pinned until this one has it.
    virtual snapshot taken_at(const root& /*r*/, uint64_t /*version*/) { return {}; }

protected:
    friend class snapshot;
    // A snapshot of `r` that holds `epoch` until it goes, for latest().
    snapshot make_snapshot(root r, uint64_t epoch)
    {
        snapshot s;
        s.m_store = this;
        s.m_root = r;
        s.m_epoch = epoch;
        return s;
    }
    static uint64_t epoch_of(const snapshot& s) { return s.m_epoch; }
    // A snapshot's epoch given back.
    virtual void release(uint64_t epoch) = 0;
};

}   // namespace socketley::sql::db
