#pragma once
// The lock table of a sql database (plan sqldb_P61 8.4): row locks (FOR KEY SHARE .. FOR UPDATE, and every write),
// table locks in Postgres' eight modes (DDL, LOCK TABLE, every statement's own), and advisory locks.  A request that
// conflicts waits in the target's queue as a parked statement, until it is granted, its deadline passes (55P03) or
// it would close a cycle of waits, which is refused at once (40P01).  All of it runs in the owner shard's loop; a
// lock is held by a session, for its transaction or (advisory) for the session.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::sql::db
{

enum class lock_kind : uint8_t { row, table, advisory };

// Row modes, weakest first, as SELECT ... FOR <mode> names them; UPDATE and DELETE take no_key_update or update.
enum class row_mode : uint8_t { key_share, share, no_key_update, update };

// Table modes, weakest first, as LOCK TABLE names them.
enum class table_mode : uint8_t
{
    access_share, row_share, row_exclusive, share_update_exclusive, share, share_row_exclusive, exclusive,
    access_exclusive,
};

enum class advisory_mode : uint8_t { share, exclusive };

// What a request does when the lock is taken: wait, refuse at once (NOWAIT), or give up on it (SKIP LOCKED).
enum class lock_wait : uint8_t { block, nowait, skip };

enum class lock_status : uint8_t
{
    granted,
    waiting,    // parked; the callback says how it ends
    busy,       // NOWAIT or SKIP LOCKED found it taken
    deadlock,   // waiting would close a cycle
    timeout,    // the deadline passed while waiting
    canceled,   // the wait was ended from outside (cancel, a session gone, its transaction ended)
};

struct lock_request
{
    uint64_t owner{0};          // the session
    lock_kind kind{lock_kind::row};
    uint32_t tree{0};           // a row's or a table's tree; for advisory locks, which of the two key forms
    std::string_view key;       // a row's key; empty for a table; an advisory lock's key bytes
    uint8_t mode{0};            // row_mode, table_mode or advisory_mode
    bool session{false};        // held past the transaction (advisory locks only)
    uint32_t level{0};          // the savepoint depth it was taken at; ROLLBACK TO releases what is above
    lock_wait wait{lock_wait::block};
    uint64_t deadline_ms{0};    // 0 for none
};

// Whether two modes of a kind conflict, as Postgres' tables of lock conflicts say.
bool lock_conflicts(lock_kind kind, uint8_t a, uint8_t b);

class lock_manager
{
public:
    using done_fn = std::function<void(lock_status)>;

    // Granted, busy or deadlock at once, or waiting: then `done` runs once, later, with granted, timeout, deadlock or
    // canceled.  A session waits for one lock at a time.
    lock_status acquire(const lock_request& r, done_fn done);
    // A weak table lock (access share, row share, row exclusive) of a table no session holds or waits for in a mode
    // that conflicts with one, taken as Postgres' fast path does: in the owner's own list, with no target. False when
    // it must go through acquire.
    bool acquire_fast(uint64_t owner, uint32_t tree, uint8_t mode, uint32_t level);

    // Whether `owner` holds the lock in a mode at least as strong as `mode` (row and table modes are ordered).
    bool holds(uint64_t owner, lock_kind kind, uint32_t tree, std::string_view key, uint8_t mode) const;

    // The end of a transaction: every lock it took goes, the session's advisory locks stay.
    void release_transaction(uint64_t owner);
    // ROLLBACK TO: what the transaction took at a savepoint depth of `level` or deeper goes.
    void release_from_level(uint64_t owner, uint32_t level);
    // RELEASE SAVEPOINT: what was taken at `level` or deeper now belongs to `to`.
    void relevel(uint64_t owner, uint32_t level, uint32_t to);
    // pg_advisory_unlock and its shared form: one count of a session lock; false when none was held.
    bool unlock_advisory(uint64_t owner, uint32_t form, std::string_view key, advisory_mode mode);
    // The session holding an advisory lock (its first holder), 0 for none: IS_USED_LOCK's answer.
    uint64_t advisory_holder(uint32_t form, std::string_view key) const;
    // pg_advisory_unlock_all: the session's advisory locks; the transaction's stay.
    void release_session_locks(uint64_t owner);
    // The session's end: everything it holds or waits for.
    void release_session(uint64_t owner);
    // PREPARE TRANSACTION: every transaction lock of `from` goes to `to`, a holder of its own until COMMIT or ROLLBACK
    // PREPARED; the session's advisory locks stay with `from`.
    void hand_over(uint64_t from, uint64_t to);

    // Row locks a transaction took out of the table with its write set (db_txn's spilled runs): asked for a row target
    // the table lacks, `owner`, `mode` and `level` of one held there, which then goes into the table as it was.
    using spilled_fn = std::function<bool(uint32_t tree, std::string_view key, uint64_t& owner, uint8_t& mode,
                                          uint32_t& level)>;
    void set_spilled(spilled_fn f) { m_spilled = std::move(f); }
    // The row locks of `tree` that `owner` holds alone at `level`, none waiting, taken out of the table: each key with
    // its mode.
    void take_rows(uint64_t owner, uint32_t tree, uint32_t level, std::vector<std::pair<std::string, uint8_t>>& out);

    // Waits whose deadline is at or before `now_ms` end with timeout.
    void expire(uint64_t now_ms);
    // Ends `owner`'s wait, if it waits, with `status`.
    void cancel(uint64_t owner, lock_status status = lock_status::canceled);

    bool waiting(uint64_t owner) const { return m_waiting.contains(owner); }
    size_t waiters() const { return m_waiting.size(); }
    size_t targets() const { return m_targets.size(); }
    // Waits begun, and the microseconds the granted ones waited together.
    uint64_t waits() const { return m_waits; }
    uint64_t wait_us() const { return m_wait_us; }
    // Requests refused because waiting would close a cycle (pg_stat_database's deadlocks).
    uint64_t deadlocks() const { return m_deadlocks; }
    // pg_stat_lock: per kind, the waits granted after more than a second (Postgres' default deadlock_timeout) and
    // their microseconds, counted since `since` (microseconds after 2000-01-01, as now() counts).
    struct long_waits
    {
        uint64_t waits{0}, wait_us{0};
    };
    const long_waits& long_waits_of(lock_kind k) const { return m_long[static_cast<size_t>(k)]; }
    int64_t since() const { return m_since; }
    // The earliest deadline of any wait, 0 for none (for the owner's timer).
    uint64_t next_deadline() const;

    struct held_lock
    {
        lock_kind kind;
        uint32_t tree;
        std::string key;
        uint8_t mode;
        uint64_t owner;
        bool granted;
        bool session;
    };
    // Every lock held and waited for, for pg_locks.
    std::vector<held_lock> list() const;

private:
    struct holder
    {
        uint64_t owner;
        uint8_t mode;
        bool session;
        uint32_t level;
        uint32_t count;
    };
    struct waiter
    {
        uint64_t owner;
        uint8_t mode;
        bool session;
        uint32_t level;
        uint64_t deadline;
        done_fn done;
        uint64_t since_us{0};
    };
    struct target
    {
        lock_kind kind;
        uint32_t tree;
        std::string key;
        std::vector<holder> holders;
        std::vector<waiter> waiters;      // not a deque, whose empty one holds 576 bytes: a target per inserted row
    };

    struct fast_lock
    {
        uint32_t tree;
        uint8_t mode;
        uint32_t level;
    };

    static std::string name_of(lock_kind kind, uint32_t tree, std::string_view key);
    lock_status acquire_target(const lock_request& r, done_fn done);
    // A strong table request moves every owner's fast locks of its table into the target, where it can see them.
    void to_target(uint32_t tree);
    // The table's strong holders and waiters counted again after its target changed.
    void recount(uint32_t tree);
    void recount_named(const std::string& name);
    bool grantable(const target& t, uint64_t owner, uint8_t mode, size_t ahead) const;
    void grant(target& t, uint64_t owner, uint8_t mode, bool session, uint32_t level);
    // Whether `from` waits, directly or through others, for `to`.
    bool reaches(uint64_t from, uint64_t to, std::vector<uint64_t>& seen) const;
    void blockers(const target& t, size_t index, uint64_t owner, uint8_t mode, std::vector<uint64_t>& out) const;
    // Grants what the queue of `name` can now have; their callbacks go into `wake`.
    void advance(const std::string& name, std::vector<std::pair<done_fn, lock_status>>& wake);
    void drop_if_empty(const std::string& name);
    template <class Keep>
    void release_where(uint64_t owner, Keep keep);

    std::unordered_map<std::string, target> m_targets;
    std::unordered_map<uint64_t, std::vector<std::string>> m_owned;   // the targets an owner holds a lock on
    uint64_t m_waits{0}, m_wait_us{0}, m_deadlocks{0};
    static int64_t wall_us();
    long_waits m_long[3];
    int64_t m_since{wall_us()};
    std::unordered_map<uint64_t, std::string> m_waiting;              // the target an owner waits for
    // Each owner's fast table locks; an owner left with none gives its node to the spares, which the next one reuses.
    using fast_map = std::unordered_map<uint64_t, std::vector<fast_lock>>;
    fast_map m_fast;
    std::vector<fast_map::node_type> m_fast_spare;
    void fast_done(fast_map::iterator f);
    // Per table, how many holders and waiters of its target conflict with a weak mode: none lets the fast path in.
    std::unordered_map<uint32_t, uint32_t> m_strong;
    spilled_fn m_spilled;
};

}   // namespace socketley::sql::db
