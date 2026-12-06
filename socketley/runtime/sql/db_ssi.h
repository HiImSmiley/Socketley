#pragma once
// SERIALIZABLE by serializable snapshot isolation (Cahill, Röhm and Fekete; Ports and Grittner), an implementation of
// our own over key ranges: a transaction reads its snapshot as under REPEATABLE READ and keeps the key ranges it read;
// reading a key a concurrent transaction wrote, or writing one a concurrent transaction read, is an edge from the
// reader to the writer.  Where two edges meet in a pivot (T1 -> T2 -> T3) and T3 committed first, one of them ends
// with 40001.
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
struct ssi_txn
{
    uint64_t id{0};
    uint64_t snapshot_ts{0};                 // the commit its snapshot sees last
    uint64_t seen_seq{0};                    // the commit clock when it took the snapshot
    uint64_t ready_seq{0}, done_seq{0};      // the clock when it was about to commit and when it had; 0 before
    uint64_t commit_ts{0};
    uint64_t first_out_seq{0};               // the earliest commit an edge out of it went to
    bool read_only{false}, wrote{false};
    bool cancel{false};                      // to fail at its next step: the pivot chosen to go
    bool ready{false}, committed{false};
    bool out_to_done{false};                 // committed with an edge out to one that committed before it
    bool lost_in{false}, lost_out{false};    // had an edge with one forgotten since
    std::set<ssi_txn*> in, out;              // edges: in from readers of what it wrote, out to writers of what it read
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
    using member = ssi_txn;

    // A transaction's read ranges and edges from its first snapshot on.
    member* begin(uint64_t snapshot_ts, bool read_only);
    // A read of [lo, hi] (hi_end: to the tree's end) of tree `t`; an edge out to each concurrent writer there.
    db_error read(member& r, tree_id t, std::string_view lo, std::string_view hi, bool hi_end);
    // A write of `key`: an edge in from each concurrent transaction that read it.
    // `record` false: a write a unique violation stopped, checked for its edges first but not kept.
    db_error write(member& w, tree_id t, std::string_view key, bool record = true);
    // Before the commit: one marked to cancel, or a pivot whose others have not committed yet, fails here.
    db_error precommit(member& x);
    void committed(member& x, uint64_t commit_ts);
    // A rollback, or a commit that failed: its edges go with it.
    void aborted(member& x);
    // Forgets what no running transaction overlaps any more; `oldest` is the oldest snapshot still open.
    void release(uint64_t oldest_snapshot_ts);
    // READ ONLY DEFERRABLE's safe snapshot: 0 where no transaction that may write runs beside a snapshot taken now,
    // else a wait whose `done` says, once each of those has ended, whether none committed with an edge out to one
    // committed before the snapshot (safe), or the snapshot must be taken again.
    uint64_t await_safe(std::function<void(bool safe)> done);
    void cancel_wait(uint64_t id);
    bool any() const { return !m_all.empty(); }
    size_t size() const { return m_all.size(); }

private:
    // The edge from `reader` to `writer`, and the cancel a pivot it closes calls for; `me` the one acting.
    db_error edge(member& reader, member& writer, member& me, const char* during);
    bool has_read(const member& r, tree_id t, std::string_view key) const;
    void forget(member& x);
    // A writer beside waiting snapshots has ended: the answers of the waits it closes, to call once the graph is settled.
    std::vector<std::function<void()>> settle(const member& x, bool commit);

    struct waiter
    {
        uint64_t id{0};
        uint64_t seen_seq{0};
        std::set<const member*> pending;
        bool unsafe{false};
        std::function<void(bool)> done;
    };
    std::vector<waiter> m_waiters;
    uint64_t m_next_wait{1};

    std::map<uint64_t, std::unique_ptr<member>> m_all;
    uint64_t m_next_id{1};
    uint64_t m_clock{0};   // counts each transaction's step to its commit and its commit
};

}   // namespace socketley::sql::db
