#pragma once
// SERIALIZABLE as PostgreSQL runs it (predicate.c; Cahill's and Ports' serializable snapshot isolation): a transaction
// reads its snapshot as under REPEATABLE READ, notes what it read (SIREAD), and each read of a row a concurrent
// transaction wrote, or write of a row a concurrent one read, is a rw-conflict from the reader to the writer.  A
// transaction is cancelled with 40001 where two of them meet in a pivot (T1 -> T2 -> T3) whose T3 committed first.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "db_store.h"
#include "db_txn.h"

namespace socketley::sql::db
{

// One SERIALIZABLE transaction, kept past its end while a transaction that overlapped it still runs.
struct ssi_xact
{
    uint64_t id{0};
    uint64_t snapshot_ts{0};                 // the commit its snapshot sees last
    uint64_t last_commit_before_snapshot{0}; // the commit sequence when it took the snapshot
    uint64_t prepare_seq{0}, commit_seq{0};  // 0 until it is about to commit, and until it has
    uint64_t commit_ts{0};
    uint64_t earliest_out_conflict_commit{0};
    bool read_only{false}, wrote{false};
    bool doomed{false}, prepared{false}, committed{false};
    bool conflict_out{false};                // committed with a conflict out to one that committed before it
    bool summary_in{false}, summary_out{false};   // a conflict with one freed already
    std::set<ssi_xact*> in, out;                // rw-conflicts: in from readers of what it wrote, out to writers
    // What it read, per tree: key ranges [lo, hi], hi empty with hi_end for the tree's end.
    struct range
    {
        std::string hi;
        bool hi_end{false};
    };
    std::map<tree_id, std::map<std::string, range, std::less<>>> reads;
    std::map<tree_id, std::set<std::string, std::less<>>> writes;
};

class ssi
{
public:
    using sxact = ssi_xact;

    // A transaction's SIREAD and conflicts from its first snapshot on.
    sxact* begin(uint64_t snapshot_ts, bool read_only);
    // A read of [lo, hi] (hi_end: to the tree's end) of tree `t`; a conflict out to each concurrent writer there.
    db_error read(sxact& r, tree_id t, std::string_view lo, std::string_view hi, bool hi_end);
    // A write of `key`: a conflict in from each concurrent transaction that read it.
    // `record` false: the write a unique violation stopped, checked as Postgres' _bt_check_unique does, not kept.
    db_error write(sxact& w, tree_id t, std::string_view key, bool record = true);
    // Before the commit: a doomed transaction or a pivot whose others have not committed yet fails here.
    db_error precommit(sxact& x);
    void committed(sxact& x, uint64_t commit_ts);
    // A rollback, or a commit that failed: its conflicts go with it.
    void aborted(sxact& x);
    // Frees what no running transaction overlaps any more; `oldest` is the oldest snapshot still open.
    void release(uint64_t oldest_snapshot_ts);
    // READ ONLY DEFERRABLE's safe snapshot (GetSafeSnapshot): 0 where no transaction that may write runs beside a
    // snapshot taken now, else a wait whose `done` says, once each of those has ended, whether none committed with a
    // conflict out to one committed before the snapshot (safe), or the snapshot must be taken again.
    uint64_t await_safe(std::function<void(bool safe)> done);
    void cancel_wait(uint64_t id);
    bool any() const { return !m_all.empty(); }
    size_t size() const { return m_all.size(); }

private:
    // FlagRWConflict and OnConflict_CheckForSerializationFailure: the conflict, and the cancel it may call for.
    db_error flag(sxact& reader, sxact& writer, sxact& me, const char* during);
    bool overlaps_read(const sxact& r, tree_id t, std::string_view key) const;
    void free(sxact& x);
    // A writer beside waiting snapshots has ended: the answers of the waits it closes, to call once the graph is settled.
    std::vector<std::function<void()>> settle(const sxact& x, bool commit);

    struct waiter
    {
        uint64_t id{0};
        uint64_t last_commit_before_snapshot{0};
        std::set<const sxact*> pending;
        bool unsafe{false};
        std::function<void(bool)> done;
    };
    std::vector<waiter> m_waiters;
    uint64_t m_next_wait{1};

    std::map<uint64_t, std::unique_ptr<sxact>> m_all;
    uint64_t m_next_id{1};
    uint64_t m_seq{0};   // PredXact->LastSxactCommitSeqNo
};

}   // namespace socketley::sql::db
