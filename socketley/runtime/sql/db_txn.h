#pragma once
// Transactions of a sql database (plan sqldb_P61 8.4): a transaction reads a snapshot (one published root) and keeps
// its changes in a write set of savepoint layers above it; a writer locks the row first, then checks it against the
// newest committed state (READ COMMITTED reads the newer row again, REPEATABLE READ ends with 40001); commit hands the
// store one change list and releases the locks once it is applied.  The version store is bounded: past
// store::retained_bound() the transaction holding the oldest snapshot is ended (72000).
#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "db_bulk.h"
#include "db_locks.h"
#include "db_store.h"

namespace socketley::sql::db
{

enum class isolation : uint8_t { read_committed, repeatable_read, serializable };

class ssi;
struct ssi_txn;
class catalog_view;

// An error as the client sees it: a SQLSTATE and its message; empty for none.
// The hint of a write refused on a node that follows: where the leader is, for target_session_attrs=read-write.
std::string standby_hint(const std::string& leader);

struct db_error
{
    db_error() = default;
    db_error(std::string state, std::string msg, std::string det = {})
        : sqlstate(std::move(state)), message(std::move(msg)), detail(std::move(det))
    {
    }
    std::string sqlstate;
    std::string message;
    std::string detail;   // the protocol's D field ("Key (id)=(1) already exists.")
    std::string hint;     // the H field
    uint32_t position{0}; // the P field, 1-based in the statement's text, 0 for none
    std::string context;  // the W field
    std::string internal_query;   // the q field: the statement of a function the position counts in
    bool warning{false};  // a notice sent as WARNING
    std::string column;   // the column a domain's check failed in, for MySQL's message; never on Postgres' wire
    uint64_t row{0};      // and the statement's row it failed at, 1-based
    explicit operator bool() const { return !sqlstate.empty(); }
};

// The isolation level a name gives ("read committed", "repeatable read", ...), as BEGIN, SET TRANSACTION,
// default_transaction_isolation and a startup parameter name it.
bool isolation_of(std::string_view name, isolation& out, db_error& err);

struct txn_options
{
    isolation level{isolation::read_committed};
    bool read_only{false};
    uint64_t lock_timeout_ms{0};   // 0 waits as long as it takes
    std::string level_name;        // as the client named it (read uncommitted runs as read committed); empty: `level`'s
    // A node of a cluster that follows: read-only as a hot standby, its refusals hinting at the leader.
    bool standby{false};
    std::string leader;
    bool deferrable{false};   // SERIALIZABLE READ ONLY DEFERRABLE waits for a snapshot no anomaly can reach
    // A participant of another shard's statements (plan P3): READ COMMITTED keeps its snapshot from one statement to
    // the next until fresh_snapshot(), so the statements of one statement there read one snapshot.
    bool held_snapshot{false};
};

class txn;

// What a layer's write set of one tree moved to pages once the open write sets outgrew spill_at(): runs, each
// a tree of its own whose cells are spill_row or spill_deleted and the row, oldest first; and their keys in memory, in
// directories merged as a binary counter merges (at most log2 of them), each key with the run of its newest cell, what
// it is, and the row lock taken out of the lock table with it.
struct spilled_tree
{
    enum kind : uint8_t { lock_only = 0, row = 1, deleted = 2 };
    // In blocks of a fixed count of entries, so a merge gives each block of its inputs back once it passed it.
    struct dir
    {
        static constexpr size_t block_bits = 12, block_entries = size_t{1} << block_bits;
        struct block
        {
            std::string keys;             // packed, in key order
            std::vector<uint32_t> ends;   // where each key ends in `keys`
            std::vector<uint32_t> run;    // the run holding its cell
            std::vector<uint8_t> flags;   // its kind, and the lock's row_mode + 1 shifted by 2 (0: the lock is in the table)
            std::string_view key(size_t i) const
            {
                const size_t b = i ? ends[i - 1] : 0;
                return std::string_view(keys).substr(b, ends[i] - b);
            }
        };
        std::vector<block> blocks;
        size_t count{0};
        size_t size() const { return count; }
        std::string_view key(size_t i) const { return blocks[i >> block_bits].key(i & (block_entries - 1)); }
        uint32_t& run_at(size_t i) { return blocks[i >> block_bits].run[i & (block_entries - 1)]; }
        uint32_t run_at(size_t i) const { return blocks[i >> block_bits].run[i & (block_entries - 1)]; }
        uint8_t& flag(size_t i) { return blocks[i >> block_bits].flags[i & (block_entries - 1)]; }
        uint8_t flag(size_t i) const { return blocks[i >> block_bits].flags[i & (block_entries - 1)]; }
        void push(std::string_view k, uint32_t r, uint8_t f);
        void shift_runs(uint32_t by);
        uint64_t bytes() const;
        size_t lower_bound(std::string_view k) const;
        // The key's index, or size() for none.
        size_t find(std::string_view k) const;
    };
    tree_id tree{0};
    std::vector<std::shared_ptr<bulk_load>> runs;
    std::vector<dir> dirs;   // oldest first; a newer one's entry of a key wins
    // The newest entry of `k` that is a cell (not a lock alone): its directory and index.
    bool find(std::string_view k, size_t& d, size_t& i) const;
    // A directory for runs added last, merged with the older ones while they are no more than twice its size and
    // the merge stays within max_merge entries, about 10 ms of one turn whatever the transaction's size.
    void add(dir d);
    static constexpr size_t max_merge = size_t{1} << 20;
    // Which runs hold a cell of a key in [lo, hi) ([lo, hi] when hi_inclusive); empty for all of them.
    std::vector<bool> runs_between(std::string_view lo, std::string_view hi, bool hi_inclusive) const;
    uint64_t bytes() const;
    static uint8_t kind_of(uint8_t f) { return f & 3; }
};

class txn_manager
{
public:
    struct options
    {
        uint64_t max_tx_bytes{uint64_t{1} << 30};   // --max-tx-bytes: open write sets past it end with 54000
        std::function<uint64_t()> now_ms;           // the clock lock deadlines are set and checked against
        bool mirror{false};                         // another shard's: it reads, and what writes needs the owner
        uint32_t max_prepared{0};                   // --max-prepared-transactions
    };
    // Whether new transactions keep their row changes for the database's change feed (db_changes.h).
    // An open transaction that has written nothing yet keeps its changes from now on as well, its feed whole.
    void set_capture(bool on);
    bool capture() const { return m_capture; }
    // With a directory a transaction's changes past txn::capture_bound go to a file there instead of being lost (a
    // replication slot's); without, they are lost (the change feed's alone).
    void set_spill_dir(std::string dir) { m_spill_dir = std::move(dir); }
    // Whether an update's old row is kept when its key stays (the change feed's); a slot needs it only for its filters
    // and REPLICA IDENTITY FULL.
    void set_keep_before(bool on) { m_keep_before = on; }
    bool keep_before() const { return m_keep_before; }
    // Whether every open transaction begun before `before` keeps its changes, or none is open.
    bool captures_since(uint64_t before) const;

    txn_manager(store& s, lock_manager& l, options o);
    ~txn_manager();
    txn_manager(const txn_manager&) = delete;
    txn_manager& operator=(const txn_manager&) = delete;

    // A transaction of `session`; it ends with commit() or rollback(), or as it goes.
    std::shared_ptr<txn> begin(uint64_t session, const txn_options& o);

    // Lock waits past their deadline end, and the version store's bound is kept; the owner calls it from its timer.
    void tick();
    // The oldest snapshot past the bound ends with 72000, then the next, until the store is within it; one younger
    // than min_snapshot_ms stays, as one a reader outside the transactions holds as well.
    static constexpr uint64_t min_snapshot_ms = 100;
    void enforce_bound();

    store& storage() { return m_store; }
    lock_manager& locks() { return m_locks; }
    bool mirror() const { return m_opt.mirror; }
    // A mirror: the schema generation the engine's view was read at, which a statement's snapshot must match.
    void set_view_gen(uint64_t g) { m_view_gen = g; }
    uint64_t now() const { return m_opt.now_ms ? m_opt.now_ms() : 0; }
    size_t live() const { return m_live.size(); }
    // The id the next transaction takes, and the oldest open one's (next_id() when none is open).
    uint64_t next_id() const { return m_next; }
    uint64_t oldest_live() const { return m_live.empty() ? m_next : m_live.begin()->first; }
    uint64_t snapshots_ended() const { return m_ended; }
    // The runs write sets have moved to pages since the start, as Postgres counts temp_files.
    uint64_t spill_runs() const { return m_spill_runs; }
    // The rows those runs hold, each counted once.
    uint64_t spill_rows() const { return m_spill_rows; }
    // The open transactions holding a snapshot.
    size_t snapshots_open() const;

    // ── two-phase commit ─────────────────────────────────────────────────────
    // A transaction PREPARE TRANSACTION ended: its commit kept, its locks held under a holder of their own, until
    // COMMIT or ROLLBACK PREPARED, across a restart too (its record in the catalog tree, db_twophase.h).
    struct prepared_xact
    {
        std::string gid;
        uint64_t txid{0};
        int64_t at_us{0};            // when it was prepared, microseconds after 2000-01-01
        std::string owner;           // the role that prepared it
        uint64_t holder{0};          // its locks' owner in the lock table
        bool schema{false};          // its commit changes the catalog
        commit c;
        std::shared_ptr<txn> t;      // the transaction itself, in the run that prepared it
        std::shared_ptr<void> extra; // what its session keeps for the commit's answer (the change feed's part)
        bool finishing{false};       // its COMMIT or ROLLBACK PREPARED is on its way to the disk
    };
    uint32_t max_prepared() const { return m_opt.max_prepared; }
    // A participant's gid: NUL first, which no SQL string holds, so a user's gid never names one.
    static std::string participant_gid(std::string_view gid) { return std::string(1, '\0') + std::string(gid); }
    static bool is_participant(std::string_view gid) { return !gid.empty() && gid[0] == '\0'; }
    // The participants' own bound, as postgres_fdw's transactions do not count against max_prepared_transactions.
    static constexpr uint32_t participants_max = 65536;
    const std::map<std::string, prepared_xact, std::less<>>& prepared() const { return m_prepared; }
    // PREPARE TRANSACTION `gid` of `t`: 42710 for a gid in use, 53200 past --max-prepared-transactions, else the
    // deferred checks and SERIALIZABLE's, then the record written; `t` is rolled back on any error.
    void prepare(std::shared_ptr<txn> t, std::string gid, std::string owner, int64_t at_us, std::shared_ptr<void> extra,
                 std::function<void(db_error)> done);
    // COMMIT (`commit`) or ROLLBACK PREPARED of a gid prepared_xact() holds; `done` gets the commit's timestamp and
    // the transaction as it was.
    void finish_prepared(std::string_view gid, bool commit, std::function<void(db_error, uint64_t, prepared_xact)> done);
    // A restart: the records of the transactions prepared before it, their locks taken again before any session.
    void recover_prepared(std::string_view record);
    // Another node's COMMIT or ROLLBACK PREPARED of `gid`, which this one holds as recover_prepared() took it.
    void forget_prepared(std::string_view gid);

private:
    friend class txn;
    store& m_store;
    lock_manager& m_locks;
    options m_opt;
    uint64_t m_view_gen{0};
    uint64_t m_next{1};
    uint64_t m_ended{0};
    uint64_t m_spill_runs{0}, m_spill_rows{0};
    std::map<uint64_t, txn*> m_live;
    std::unordered_set<tree_id> m_gone;   // trees a commit handed to the store has dropped; tree numbers are never reused
    // The transactions holding spilled runs, and the runs of commits on their way, whose row locks the lock table asks
    // for (lock_manager::set_spilled) until those commits are published.
    std::set<txn*> m_spilling;
    std::map<uint64_t, std::vector<std::shared_ptr<spilled_tree>>> m_spill_held;
    bool spilled_lock(tree_id t, std::string_view key, uint64_t& owner, uint8_t& mode, uint32_t& level);
    uint64_t m_open_bytes{0};             // the memory of every open transaction's write set together
    bool m_capture{false};
    bool m_keep_before{false};
    std::string m_spill_dir;
    uint64_t m_spill_seq{0};
    std::unique_ptr<ssi> m_ssi;   // SERIALIZABLE's reads and conflicts
    std::map<std::string, prepared_xact, std::less<>> m_prepared;
    uint64_t m_holders{0};
    uint64_t next_holder() { return (uint64_t{1} << 62) + ++m_holders; }
    // Frees the SERIALIZABLE records no open snapshot overlaps.
    void release_serializable();
};

// A merged scan: the transaction's own changes over its snapshot, in key order.
class txn_cursor
{
public:
    ~txn_cursor();
    // The next key and row (valid until the next call); `wait` like the store's cursor.
    step next(std::string_view& key, std::string_view& row);
    // The next rows, at most `max`, each good until the next call: the store's run while no own change is left to
    // merge, else one row.
    step next_run(row_run& out, size_t max);
    // The store's cells on their page while no own change is left to merge; false otherwise (then next_run).
    bool next_cells(cell_run& out, size_t max, step& st);
    void took(size_t k) { m_store->took(k); }
    void when_ready(std::function<void()> ready);

private:
    friend class txn;
    // A tree this transaction loads (db_bulk.h): its store cursor is made once the load is sealed.
    std::weak_ptr<txn> m_txn;
    tree_id m_load{0};
    std::string m_from;
    std::map<std::string, std::optional<std::string>> m_own;
    std::map<std::string, std::optional<std::string>>::const_iterator m_fwd;
    std::map<std::string, std::optional<std::string>>::const_reverse_iterator m_rev;
    // The transaction's spilled runs of the tree, oldest first: the newest run's cell of a key wins, and m_own over all.
    struct run_source
    {
        std::shared_ptr<bulk_load> run;
        std::unique_ptr<cursor> cur;
        std::string key, cell;
    };
    std::vector<run_source> m_runs;
    // The runs with a head, as a heap whose top is the scan's next key (the newest run's among equal ones), and the
    // runs whose next head is still to be read.
    std::vector<uint32_t> m_heap, m_refill;
    bool after(uint32_t a, uint32_t b) const;
    cursor* m_waiting{nullptr};
    std::string m_run_key, m_run_row;
    void pass_run_key(std::string_view k);
    std::shared_ptr<snapshot> m_newest;   // scan_newest's snapshot, which the store's cursor reads
    std::unique_ptr<cursor> m_store;
    // Set once the transaction lets the snapshot go: its pages may be freed and used again, so none is read after.
    std::shared_ptr<const bool> m_gone;
    bool m_reverse{false};
    bool m_have{false}, m_store_end{false};
    std::string_view m_key, m_row;   // the store's row not given yet, in its cursor until the next call
    step next_merged(std::string_view& key, std::string_view& row);
    step next_run_merged(row_run& out, size_t max);
    // SERIALIZABLE: the range the scan has read, noted as it waits, ends or is dropped.
    bool m_serial{false};
    tree_id m_tree{0};
    std::string m_stop, m_last;
    bool m_read_any{false}, m_noted_end{false};
    db_error note_read(bool end);
};

class txn : public std::enable_shared_from_this<txn>
{
public:
    struct lock_outcome
    {
        enum class kind : uint8_t
        {
            ok,        // locked; `row` as the snapshot sees it
            changed,   // READ COMMITTED: a newer commit changed it; `row` is the newest, to test the WHERE against again
            gone,      // there is no such row (deleted by a newer commit under READ COMMITTED)
            skipped,   // SKIP LOCKED found it locked
            error,
        } k{kind::ok};
        std::string row;
        db_error err;
    };

    txn(txn_manager& m, uint64_t id, uint64_t session, const txn_options& o);
    ~txn();
    txn(const txn&) = delete;
    txn& operator=(const txn&) = delete;

    uint64_t id() const { return m_id; }
    uint64_t session() const { return m_session; }
    isolation level() const { return m_opt.level; }
    bool read_only() const { return m_opt.read_only; }
    // A hot standby's: the hint of its refusals.
    const txn_options& options() const { return m_opt; }
    // An error ended what the transaction may do until ROLLBACK (or ROLLBACK TO a savepoint before it).
    bool aborted() const { return m_state == state::aborted; }
    // A statement's error ends the transaction as one of its own would (the executor's 22012, 23502 ...).
    void abort_with(const db_error& e) { (void)fail(e.sqlstate, e.message); }
    // As abort_with, and every statement until ROLLBACK answers `e` itself: a session's silent replay may run first.
    void end_with(db_error e)
    {
        abort_with(e);
        m_ended_by = std::move(e);
    }
    const std::optional<db_error>& ended_by() const { return m_ended_by; }
    bool finished() const { return m_state == state::committed || m_state == state::rolled_back; }
    bool rolled_back() const { return m_state == state::rolled_back; }
    uint64_t bytes() const { return m_bytes; }
    // The most its write set held, also of statements undone since.
    uint64_t peak_bytes() const { return m_peak; }
    uint64_t snapshot_ts() const { return m_snap.valid() ? m_snap.at().commit_ts : 0; }
    const snapshot& snap() const { return m_snap; }
    // The owner's REPEATABLE READ or SERIALIZABLE snapshot, kept from an older schema generation than `gen`.
    bool snapshot_before(uint64_t gen) const
    {
        return m_opt.level != isolation::read_committed && m_snap.valid() && !m_mgr.mirror() && m_snap_schema < gen;
    }
    // Trees a rewrite after its snapshot replaced, which it reads (db_session::catalog_for_reading) and never writes.
    void freeze(std::vector<tree_id> trees) { m_frozen = std::move(trees); }
    // A DDL's own reads of a REPEATABLE READ or SERIALIZABLE transaction (rewrites, index fills, checks) see the newest
    // state, as Postgres' do under their locks; off gives the transaction its snapshot back.
    void ddl_snapshot(bool on);
    void set_lock_timeout(uint64_t ms) { m_opt.lock_timeout_ms = ms; }
    // Whether a statement has run in it: SET TRANSACTION may change its level until then, as before Postgres' first
    // snapshot.
    bool began() const { return m_began; }
    // CREATE_REPLICATION_SLOT ... (SNAPSHOT 'use'): the snapshot taken now, the slot's, before any statement.
    void pin_snapshot()
    {
        if (!m_snap.valid())
            take_snapshot();
        m_began = true;
    }
    // A fragment of another shard's query: its snapshot, the state `r` of `version` with schema generation `gen`,
    // before any statement; false when this store cannot read it.
    bool snapshot_at(const root& r, uint64_t version, uint64_t gen);
    // The state its snapshot reads, as another shard takes it with snapshot_at; false when none can.
    bool shared_state(root& r, uint64_t& version, uint64_t& gen) const;
    void set_access(isolation level, bool read_only, bool deferrable)
    {
        m_opt.level = level;
        m_opt.read_only = read_only;
        m_opt.deferrable = deferrable;
    }
    bool deferrable() const { return m_opt.deferrable; }
    // Whether its first statement must wait for a safe snapshot (DEFERRABLE) before it runs.
    bool awaits_safe_snapshot() const
    {
        return m_opt.deferrable && m_opt.read_only && m_opt.level == isolation::serializable && !m_snap.valid() &&
               m_state == state::active;
    }
    // Takes the snapshot and calls `ready` once it is safe: at once where no transaction that may write runs beside
    // it, else when they have ended, taking it again while one of them made it unsafe. It then keeps no read ranges.
    void safe_snapshot(std::function<void(db_error)> ready);
    // A cancel or the session's end: the wait ends with `e` (none: without an answer).
    void stop_waiting(db_error e);

    // A statement begins: READ COMMITTED takes a new snapshot, the first statement of REPEATABLE READ its only one.
    db_error statement_begin();
    // held_snapshot: the next statement takes a new snapshot.
    void fresh_snapshot() { m_fresh = true; }
    // READ COMMITTED lets its snapshot go between statements, so it holds no versions while idle.
    void statement_end();

    // ── reading ──────────────────────────────────────────────────────────────
    // The row under `key` as this transaction sees it: step::row with `row`, end, wait (then `ready`), or error, which
    // read_error() then names.
    // `as_of_statement`: a query's own read, which leaves out what this statement changed while statement_view() is
    // on.
    step get(tree_id t, std::string_view key, std::string& row, std::function<void()> ready,
             bool as_of_statement = false);
    // The store's own word on a failed read (a page another shard holds, a damaged one) where it has one.
    const db_error& read_error() const
    {
        if (m_read_error.sqlstate.empty() && m_unreported)
            m_read_error = std::exchange(m_unreported, {});
        if (m_read_error.sqlstate.empty())
            m_mgr.m_store.failure(m_read_error.sqlstate, m_read_error.message);
        return m_read_error;
    }
    // `stop` bounds the far end (exclusive forward, inclusive in reverse); empty for none.
    std::unique_ptr<txn_cursor> scan(tree_id t, std::string_view from, bool reverse, std::string_view stop = {},
                                     bool as_of_statement = false);
    // Keys cutting the part [lo, hi) of tree `t` as this transaction's snapshot holds it into up to `want` ranges
    // (store::split_keys); a transaction with changes of its own gets none, as its rows are not all in the tree.
    step split_keys(tree_id t, size_t want, std::string_view lo, std::string_view hi, size_t min_leaves,
                    std::vector<std::string>& out, std::function<void()> ready)
    {
        out.clear();
        for (const layer& l : m_layers)
            if (!l.rows.empty() || !l.spilled.empty())
                return step::row;
        return m_mgr.m_store.split_keys(m_snap, t, want, lo, hi, min_leaves, out, std::move(ready));
    }
    // A statement with a change in WITH: its parts read the rows as they were when it began, as under Postgres' one
    // command id for them all; on until the statement ends or fails.
    void statement_view(bool on)
    {
        m_stmt_view = on;
        m_before.clear();
    }
    bool statement_viewing() const { return m_stmt_view; }
    // A plan that changes only temporary tables was let through a read-only transaction, as Postgres lets it.
    void writes_checked() { m_writes_checked = true; }
    // A row the statement under statement_view() changed already, which a later part of it leaves alone.
    bool changed_in_statement(tree_id t, std::string_view key) const
    {
        const auto tr = m_before.find(t);
        return tr != m_before.end() && tr->second.find(key) != tr->second.end();
    }

    // ── locking and writing ──────────────────────────────────────────────────
    // Locks a row the statement found, for FOR UPDATE/SHARE or before it changes or deletes it.
    void lock_row(tree_id t, std::string_view key, row_mode mode, lock_wait wait, std::function<void(lock_outcome)> done);
    // The trees made so far at this level, and those past `mark` given up: a DDL decided again once it holds its locks.
    size_t created_mark() const { return m_layers.back().created.size(); }
    void forget_created(size_t mark) { m_layers.back().created.resize(mark); }
    // A table lock in one of Postgres' modes, held to the transaction's end.
    void lock_table(tree_id t, table_mode mode, lock_wait wait, std::function<void(db_error)> done);
    // An advisory lock under key `form`/`key`, for the session or to the transaction's end; `got` false when a
    // lock_wait::nowait request found it taken.
    void lock_advisory(uint32_t form, std::string_view key, advisory_mode mode, bool session, lock_wait wait,
                       std::function<void(db_error, bool got)> done, uint64_t wait_ms = 0);
    // What an insert says of its statement for a load: whether it is a COPY, and the table's index trees a load may
    // take with it (not the unique ones, whose check reads them row by row).
    struct load_hint
    {
        bool copy{false};
        std::vector<tree_id> indexes;
    };
    // Inserts a row under a key that must be free: locks the key, 23505 when a committed or own row holds it.  A
    // `probe` (ON CONFLICT's arbiter) answers 23505 without ending the transaction and writes nothing then.  Past
    // load_after own rows of a tree made here, or of an empty table a COPY fills, the tree and the hint's indexes are
    // loaded from the bottom instead of kept in the write set (db_bulk.h).
    void insert(tree_id t, std::string key, std::string row, std::function<void(db_error)> done, bool probe = false,
                bool fresh = false, const load_hint* hint = nullptr);
    // insert()'s answer where it needs no lock, no read and no load (a new row id, an own key, a tree made here), `row`
    // taken then; nullopt where insert() must run.
    std::optional<db_error> insert_now(tree_id t, std::string_view key, std::string& row, bool probe = false,
                                       bool fresh = false, const load_hint* hint = nullptr);
    static constexpr size_t load_after = 4096;
    // A tree this transaction made, filled whole (CREATE INDEX, a table's rewrite): true once a load takes its rows.
    bool load_tree(tree_id t, bool ascending);
    // A row into the tree's load, or put() where it has none; `unique`: the key's first bytes no other row may share.
    db_error load_put(tree_id t, std::string_view key, std::string row, uint32_t unique = 0);
    // The tree's load sealed: `done(err, dup)`, 23505 with the two rows whose unique prefixes are equal; the caller
    // fails the transaction once it has read them.
    void finish_load(tree_id t, std::function<void(db_error, std::optional<bulk_load::duplicate>)> done);
    // True with `then` called later while a load's page writes are behind; a loader waits for them.
    bool load_behind(std::function<void()> then);
    // Whether load_behind() would wait now.
    bool load_waits() const;
    // Once it moved rows to runs, a writer waits while the disk has not caught up with the runs' pages: their sum,
    // not one run's, is what piles up in the pool on a slow disk.
    bool held_back() const { return m_spilled && store_held_back(); }
    void when_caught_up(std::function<void()> then);
    // A unique index's check before its entry goes in: no entry with `prefix` (its key columns) is committed or own.
    void check_unique(tree_id index, std::string prefix, std::function<void(db_error)> done, bool probe = false);
    // EXCLUDE's read (Postgres' dirty snapshot, under the constraint's locks): `t` from `from` to `stop` as the newest
    // state holds it, published, then the commits still pending at the log, then this transaction's own changes.
    std::unique_ptr<txn_cursor> scan_newest(tree_id t, std::string_view from, std::string_view stop);
    // A lock on a key of tree `t` that guards no row (EXCLUDE's cells), held to the transaction's end.
    void lock_key(tree_id t, std::string_view key, row_mode mode, std::function<void(db_error)> done);
    // The same lock taken only where no other transaction holds or waits in a mode that conflicts: never waits.
    bool try_lock_key(tree_id t, std::string_view key, row_mode mode);
    // A check that runs at commit (a deferred foreign key): its error ends the commit, which rolls back then.  One
    // made after a savepoint goes with a rollback to it.
    using deferred_check = std::function<void(std::function<void(db_error)>)>;
    void defer(deferred_check check, std::string constraint = {}, tree_id table = 0);
    // Whether a check waits for the commit that a change of `table` queued, as Postgres' AfterTriggerPendingOnRel.
    bool pending_on(tree_id table) const;
    // Whether a deferrable constraint waits for the commit now: SET CONSTRAINTS by its name, then ALL, then its own.
    bool deferred(std::string_view constraint, bool deferrable, bool initially_deferred) const;
    // SET CONSTRAINTS (`names` empty for ALL): IMMEDIATE runs the checks waiting for those constraints at once, the
    // first error ending the transaction as a statement's would.
    void set_constraints(std::vector<std::string> names, bool deferred, std::function<void(db_error)> done);
    // A deferrable unique constraint's recheck: at most one entry with `prefix` is committed or own.
    void recheck_unique(tree_id index, std::string prefix, std::function<void(db_error)> done);
    // The new row of a locked key, or its deletion; an index entry follows its row's lock.
    db_error put(tree_id t, std::string_view key, std::string row);
    db_error erase(tree_id t, std::string_view key);
    // A catalog row of ANALYZE's (a table's statistics and counts), which leaves another shard's snapshots standing.
    db_error put_statistics(std::string_view key, std::optional<std::string> row);

    // ── the change feed (db_changes.h) ───────────────────────────────────────
    // A row change of a table as its statement made it: the op (c, u, d, or t for a truncate with no rows), the rows as
    // stored before and after (empty where there is none).
    struct captured
    {
        tree_id tree{0};
        char op{'c'};
        std::string key;   // the row's key in its tree (the new row's; the old one's for a delete)
        std::string before, after;
        // Per publication with a row filter on the table: 1 the old row passes it, 2 the new one.
        std::vector<std::pair<uint32_t, uint8_t>> passes;
        bool ref{false};   // the slots' feed names its new row by its place among the commit's changes
    };
    // A captured change as a spill file holds it, and read back from `at` (false: torn or not one).
    static void put_captured(const captured& c, std::string& out);
    static bool get_captured(std::string_view in, size_t& at, captured& c);
    // The changes moved to a file past capture_bound: its path and how many it holds.
    struct capture_spill
    {
        std::string path;
        int fd{-1};
        uint64_t count{0}, bytes{0};
        std::vector<std::pair<uint64_t, uint64_t>> marks;   // (change number, file offset) where each write began
        std::vector<tree_id> trees;                         // the tables its changes name
        bool kept{false};   // a commit's: the file stays when this goes
        ~capture_spill();
    };
    // Whether this transaction keeps its row changes: the feed was on when it began, and no DDL step runs now.
    bool captures() const { return m_capture && !m_capture_held && !m_capture_lost; }
    bool keeps_before() const { return m_mgr.keep_before(); }
    // A row change the feed would keep was made: capture turned on later cannot make its feed whole.
    void changed() { m_wrote = true; }
    void capture(tree_id t, char op, std::string_view key, std::string_view before, std::string_view after,
                 std::vector<std::pair<uint32_t, uint8_t>> passes = {});
    // A DDL step's own statements (a rewrite, a fill) change rows no client asked to change: none is kept meanwhile.
    void hold_capture(bool on) { m_capture_held = on; }
    // Every change it committed is in captured(): it began with the feed on and kept less than capture_bound.
    bool captured_whole() const { return m_capture && !m_capture_lost && !m_spill; }
    // Every change it committed is in the spill file, then in captured(): a slot's whole transaction.
    bool captured_kept() const { return m_capture && !m_capture_lost; }
    std::vector<captured> take_captured() { return std::exchange(m_captured, {}); }
    // A DDL of this transaction changes the catalog next: the changes captured until now keep `before`'s shapes.
    void capture_view(std::shared_ptr<const catalog_view> before)
    {
        const uint64_t n = captured_count();
        if (m_capture && n > (m_capture_views.empty() ? 0 : m_capture_views.back().first))
            m_capture_views.emplace_back(n, std::move(before));
    }
    // (the changes before a DDL, the catalog they were made at), oldest first; later ones are the commit's catalog's.
    const std::vector<std::pair<uint64_t, std::shared_ptr<const catalog_view>>>& capture_views() const
    {
        return m_capture_views;
    }
    // The rows it inserted, updated and deleted per table, savepoints rolled back included, as Postgres counts them.
    struct tup_counts
    {
        uint64_t ins{0}, upd{0}, del{0};
    };
    tup_counts& tups_of(tree_id t)
    {
        if (t != m_tups_last || !m_tups_at)
        {
            m_tups_last = t;
            m_tups_at = &m_tups[t];
        }
        return *m_tups_at;
    }
    const std::unordered_map<tree_id, tup_counts>& tups() const { return m_tups; }
    const std::vector<captured>& captured_changes() const { return m_captured; }
    std::vector<captured>& captured_changes() { return m_captured; }
    // The spill file of its oldest changes, written out and handed over (its commit keeps it), or null.
    const capture_spill* capture_file() const { return m_spill.get(); }
    std::unique_ptr<capture_spill> take_capture_file() { return std::move(m_spill); }
    // Whether its rows reach the store as pages (a spilled run, a load) rather than in its commit's bundle.
    bool writes_pages() const { return m_spilled || !m_loads.empty(); }
    // Whether the transaction holds a change its commit writes.
    bool wrote() const;
    // Inside its commit's answer: the log position its bundle ends at (0 under a Raft group).
    uint64_t commit_lsn() const { return m_commit_lsn; }
    // What its commit writes into the log for the replication slots (db::commit::feed, logical_log::encode).
    void set_feed(std::string f) { m_feed = std::move(f); }
    // Past this many bytes a transaction keeps none, and the feed's readers copy the tables again after its commit.
    static constexpr uint64_t capture_bound = 32u << 20;

    // ── DDL ──────────────────────────────────────────────────────────────────
    // A tree the transaction makes (a table, an index); it exists for others once the commit is applied.
    tree_id create_tree();
    db_error drop_tree(tree_id t);

    // ── savepoints and the end ───────────────────────────────────────────────
    db_error savepoint(std::string name);
    db_error release(std::string_view name);
    db_error rollback_to(std::string_view name);
    // Commits; an aborted transaction rolls back instead (rolled_back() says so).  `commit_ts` is 0 when nothing was
    // written.
    void commit(std::function<void(db_error, uint64_t commit_ts)> done);
    // PREPARE TRANSACTION's half of a commit: the deferred and SERIALIZABLE checks, then the commit built and kept
    // (its rows on pages read back into it) instead of handed to the store; txn_manager::prepare drives it.
    void prepare(std::function<void(db_error)> done);
    bool is_prepared() const { return m_state == state::prepared; }
    void rollback();
    // This transaction's own write under the key: null for none, an empty optional for a delete.
    const std::optional<std::string>* own(tree_id t, std::string_view key) const;
    // A tree this transaction made: nobody else sees it until the commit.
    bool created_here(tree_id t) const;
    // A tree this transaction made or wrote a row of, whose rows its own reads see otherwise than the store's.
    bool changed(tree_id t) const;
    // This transaction's own keys of `t` in memory, each once with whether its newest write deletes it, in no order;
    // false where some are on pages (a load, a spilled run) and only a read of the tree finds them.
    bool own_keys(tree_id t, const std::function<void(std::string_view key, bool deleted)>& each) const;
    // One made since the last savepoint still open (Postgres' current subtransaction), for COPY FREEZE.
    bool created_in_subtransaction(tree_id t) const
    {
        const auto& c = m_layers.back().created;
        return std::find(c.begin(), c.end(), t) != c.end();
    }

private:
    friend class txn_manager;
    friend class txn_cursor;
    enum class state : uint8_t { active, aborted, committing, committed, rolled_back, prepared };
    struct layer
    {
        std::string name;
        std::map<tree_id, std::map<std::string, std::optional<std::string>, std::less<>>> rows;
        std::vector<tree_id> created, dropped;
        uint64_t bytes{0};
        struct pending
        {
            std::string constraint;
            tree_id table{0};
            deferred_check check;
        };
        std::vector<pending> deferred;
        size_t captured_from{0};   // the captured changes made before this layer began
        // Each tree's part of this layer moved to pages; `rows` is newer than all of it.
        std::map<tree_id, std::shared_ptr<spilled_tree>> spilled;
    };
    // What the write set holds in memory for a key besides its bytes: its entry, and the row lock taken with it
    // (measured: a COPY of 6M rows of 42 bytes held 500 bytes a row until its commit).
    static constexpr uint64_t entry_cost = 448;
    // The newest own version of a key: in memory (`mem`), or in a spilled run (`run`), or a deletion.
    struct own_ref
    {
        const std::optional<std::string>* mem{nullptr};
        const std::shared_ptr<bulk_load>* run{nullptr};
        bool deleted{false};
    };
    bool own_at(tree_id t, std::string_view key, own_ref& out) const;
    // The row of `key` a spilled run holds: step::row with it, or end for a deletion.
    void read_run(std::shared_ptr<bulk_load> run, std::string key, std::function<void(step, std::string)> done);
    // The write set's large trees moved to pages; false when nothing could move (a mirror, an archived database).
    bool spill();
    bool store_held_back() const;
    bool m_spilled{false};
    // Where the log holds every row: the spilled runs' cells read back before the commit, the newest of each key.
    decltype(layer::rows) m_run_rows;
    bool m_runs_read{false};
    using run_list = std::vector<std::pair<tree_id, std::shared_ptr<bulk_load>>>;
    void read_runs(std::shared_ptr<run_list> runs, size_t i, std::shared_ptr<cursor> cur,
                   std::function<void(db_error, uint64_t)> done);
    // An eighth of --max-tx-bytes, at most 64 MB, so a large commit holds its keys in memory and not its rows.
    uint64_t spill_at() const { return std::clamp<uint64_t>(m_mgr.m_opt.max_tx_bytes / 8, uint64_t{1} << 20, uint64_t{64} << 20); }
    std::optional<bool> m_all_deferred;              // SET CONSTRAINTS ALL
    std::map<std::string, bool, std::less<>> m_named_deferred;
    // The checks one after the other; done gets the first error, or none after the last (not called once the txn is gone).
    void run_checks(std::vector<deferred_check> checks, std::function<void(db_error)> done);
    void recheck_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                      size_t count, std::shared_ptr<std::set<std::string, std::less<>>> skip,
                      std::function<void(db_error)> done);

    // The trees this transaction loads: each in the layer that began it, taking rows while `open`; its rows are the
    // base its own writes go over, as the snapshot's are for any other tree.
    struct loaded
    {
        std::shared_ptr<bulk_load> load;
        uint32_t level{0};
        bool open{true}, sealing{false};
        std::string failed;
        std::optional<bulk_load::duplicate> dup;
        std::vector<std::function<void()>> waiting;
    };
    std::map<tree_id, loaded> m_loads;
    std::map<tree_id, size_t> m_load_refused;   // own rows when a load was refused, tried again at twice as many
    bool m_loads_ready{false};
    bool takes_load(const loaded& l) const { return l.open && !l.failed.size() && l.level == depth() && !m_stmt_view; }
    // Whether the load of `t` is sealed (or failed); else it is being sealed and `then` runs once it is.
    bool load_ready(tree_id t, std::function<void()> then);
    step load_cursor(txn_cursor& c);
    void drop_loads(uint32_t from_level);
    bool wants_load(tree_id t, const load_hint& hint) const;
    void try_load(tree_id t, load_hint hint, std::function<void()> then);
    void empty_trees(std::shared_ptr<std::vector<tree_id>> trees, size_t i, std::function<void(bool)> done);
    void start_loads(const std::vector<tree_id>& trees);
    void insert_over_load(tree_id t, std::string key, std::string row, std::function<void(db_error)> done, bool probe);
    // The row under `key` as this transaction sees it, waiting for pages and a load's seal as it must.
    void read_own(tree_id t, std::string key, std::function<void(step, std::string)> done);
    void after_load(std::function<void(db_error)> done);
    void seal_loads(std::function<void(db_error, uint64_t)> done);

    // An error that ends what the transaction may do; returned to the step that met it.
    db_error fail(std::string sqlstate, std::string message);
    // `e` as fail() gives it, its detail and hint kept.
    db_error fail_with(db_error e);
    // SERIALIZABLE: the transaction's record of reads and conflicts, from its first snapshot to its end.
    ssi_txn* m_sx{nullptr};
    uint64_t m_safe_wait{0};
    std::function<void(db_error)> m_safe_ready;
    db_error serial_read(tree_id t, std::string_view lo, std::string_view hi, bool hi_end);
    db_error serial_write(tree_id t, std::string_view key, bool record = true);
    // 23505 for a committed or pending row under `key`; SERIALIZABLE first checks the conflict the write would have
    // made, so an edge the violation would mask still ends with 40001.
    db_error unique_violation(tree_id t, std::string_view key, bool soft);
    void serial_end(bool committed, uint64_t commit_ts);
    // The end of a commit that changed nothing: the locks given up, and done once what it depends on is durable.
    void commit_empty(std::function<void(db_error, uint64_t)> done);
    void abort_level();
    // 25P02 (or what ended it from outside, once) when the transaction cannot go on.
    db_error usable();
    db_error writable();
    // `ranges`: a SERIALIZABLE one starts its record of reads with it (not while DEFERRABLE waits for a safe one).
    void take_snapshot(bool ranges = true);
    void drop_snapshot();
    uint32_t depth() const { return static_cast<uint32_t>(m_layers.size() - 1); }
    bool dropped(tree_id t) const;
    db_error write(tree_id t, std::string_view key, std::optional<std::string> row);
    uint64_t deadline() const;
    lock_request request(lock_kind kind, tree_id t, std::string_view key, uint8_t mode, lock_wait wait) const;
    void after_row_lock(tree_id t, std::string key, lock_wait wait, lock_status st, std::function<void(lock_outcome)> done);
    void check_row(tree_id t, std::string key, std::function<void(lock_outcome)> done);
    void read_at(snapshot& s, tree_id t, std::string key, std::function<void(step, std::string)> done);
    void unique_scan(std::shared_ptr<cursor> c, std::shared_ptr<snapshot> s, tree_id index, std::string prefix,
                     std::shared_ptr<std::set<std::string, std::less<>>> skip, std::function<void(db_error)> done,
                     bool probe);
    // The row a commit still on its way to the disk left under `key`, if one is: read under the lock it gave up at
    // the log, and remembered, so this transaction's end is answered only once that commit is durable.
    bool pending_row(tree_id t, std::string_view key, std::optional<std::string>& row);
    // The pending keys under `prefix`, each with whether a row stands there.
    std::shared_ptr<std::set<std::string, std::less<>>> pending_under(tree_id t, std::string_view prefix, size_t& live);
    void commit_now(std::function<void(db_error, uint64_t)> done);
    // A commit built from the write set a turn's slice at a time, so a load of millions of rows holds no turn.
    struct commit_build
    {
        db::commit c;
        decltype(layer::rows) flat;
        std::vector<tree_id> dropped_all;   // every layer's, before a tree made and dropped again cancels out
        std::vector<tree_id> trees;         // the trees `c.changes` holds, in order
        std::vector<std::shared_ptr<spilled_tree>> runs;
        bool runs_read{false};
    };
    std::unique_ptr<commit_build> m_build;
    // The rows of `flat` and m_run_rows moved into the commit's changes, the newer on a tie; false when the slice ended.
    bool build_changes();
    db_error lock_error(lock_status st, bool row);
    // Ends the transaction from outside (72000): its snapshot goes at once, it cannot come back.
    void end_snapshot();

    txn_manager& m_mgr;
    uint64_t m_id;
    uint64_t m_session;
    txn_options m_opt;
    state m_state{state::active};
    bool m_fatal{false};
    bool m_schema_written{false};   // a catalog row but ANALYZE's
    // The statement that hears it through a read error takes it, so the next one hears 25P02.
    mutable db_error m_unreported;
    std::optional<db_error> m_ended_by;   // end_with's error, answered while the transaction stays aborted
    mutable db_error m_read_error;
    uint64_t m_snap_gen{0};   // a mirror: the schema generation of m_snap
    uint64_t m_snap_schema{0};   // the owner: the schema generation of m_snap
    std::vector<tree_id> m_frozen;
    // ddl_snapshot(true): the transaction's own snapshot, its flag, time and generation, while the DDL reads the newest.
    snapshot m_kept;
    std::shared_ptr<bool> m_kept_gone;
    uint64_t m_kept_ms{0}, m_kept_schema{0};
    uint64_t m_depends_lsn{0};   // the newest bundle not yet durable whose rows this transaction read under a lock
    snapshot m_snap;
    uint64_t m_snap_ms{0};   // when m_snap was taken, by the manager's clock
    bool m_began{false};
    bool m_fresh{false};   // held_snapshot: the next statement's snapshot is a new one
    std::shared_ptr<bool> m_snap_gone;   // the cursors' flag over m_snap, set when it goes
    std::vector<layer> m_layers;
    uint64_t m_bytes{0}, m_peak{0};
    // What stayed in memory after the last spill, the spilled keys among it: the next spill waits for spill_at() more.
    uint64_t m_kept_bytes{0};
    // The write set's memory now `b`, the manager's sum of them with it.
    void set_bytes(uint64_t b)
    {
        m_mgr.m_open_bytes = m_mgr.m_open_bytes - m_bytes + b;
        m_bytes = b;
        m_peak = std::max(m_peak, b);
        m_kept_bytes = std::min(m_kept_bytes, b);
    }
    // Under statement_view(): each key's own version before the statement first wrote it.
    struct before_image
    {
        bool own{false};                 // false: none of its own, the snapshot's row
        std::optional<std::string> row;  // null with no run: deleted
        std::shared_ptr<bulk_load> run;  // the spilled run holding it, read from its page
    };
    bool m_stmt_view{false};
    bool m_writes_checked{false};
    std::map<tree_id, std::map<std::string, before_image, std::less<>>> m_before;
    bool m_capture{false}, m_capture_held{false}, m_capture_lost{false};
    bool m_wrote{false};
    std::vector<captured> m_captured;
    std::unordered_map<tree_id, tup_counts> m_tups;
    tree_id m_tups_last{0};
    tup_counts* m_tups_at{nullptr};
    uint64_t m_captured_bytes{0};
    std::unique_ptr<capture_spill> m_spill;
    std::vector<std::pair<uint64_t, std::shared_ptr<const catalog_view>>> m_capture_views;
    uint64_t m_commit_lsn{0};
    // The captured changes cut back to the first `n` (a savepoint's or a failed statement's undo).
    void cut_captured(size_t n);
    size_t captured_count() const { return m_captured.size() + (m_spill ? m_spill->count : 0); }
    std::string m_feed;
    // PREPARE TRANSACTION: its commit is built and kept, every row in it, the loads read back.
    bool m_preparing{false}, m_loads_read{false};
    std::optional<db::commit> m_prepared;
    void read_loads(std::function<void(db_error, uint64_t)> done);
};

}   // namespace socketley::sql::db
