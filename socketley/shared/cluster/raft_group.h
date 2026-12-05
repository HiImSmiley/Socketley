#pragma once
// A Raft group hosted on a loop: the pure core (raft.h) and its WAL (raft_storage.h), written asynchronously as etcd
// does -- a leader's messages leave and entries committed and durable here are applied while the next write is on its
// way; a follower's answers wait for the write they acknowledge. Who the messages go to and what an entry means are
// the owner's.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "raft.h"
#include "raft_storage.h"

class event_loop;

namespace socketley::raft
{

class raft_group
{
public:
    struct hooks
    {
        // A message for another member, sent once what it stands on is durable.
        std::function<void(const message&)> send;
        // A snapshot to load (restore) and committed entries, in order.
        std::function<void(const std::shared_ptr<const snapshot>& restore, const std::vector<entry>& committed)> apply;
        // The state machine as of the last applied index, for compaction; empty skips it.
        std::function<std::string()> snapshot_of;
        // The role or leader changed.
        std::function<void(const soft_state&)> on_soft;
        // The disk refused: the group stops, and nothing more is sent.
        std::function<void(const std::string& why)> on_fatal;
        // Read rounds answered (read_index), each once the entries before it are applied.
        std::function<void(const std::vector<read_state>&)> reads;
    };

    raft_group() = default;
    raft_group(const raft_group&) = delete;
    raft_group& operator=(const raft_group&) = delete;

    // `dir`'s state recovered, or, when it holds none, made from `fresh` (the founding members and the state machine's
    // first snapshot); false with `why`. `data` is the recovered snapshot's, which the owner loads before anything.
    bool open(event_loop& loop, const std::string& dir, const options& o, const persisted* fresh, hooks h,
              std::string& data, std::string& why);

    void tick();
    void step(const message& m);
    proposal propose(std::string data);
    // One single-server change of the membership, and a leadership handed on, each pumped as a proposal is.
    proposal propose_add(node_id id);
    proposal propose_add_learner(node_id id);
    proposal propose_remove(node_id id);
    bool transfer_leadership(node_id to);
    // A read round for `request` (Raft's ReadIndex), its read_state to hooks.reads; false when no leader is known.
    bool read_index(uint64_t request);
    // The owner's snapshot through `index`, which it has applied, the log before it dropped; for an owner whose
    // snapshot is a checkpoint of its own rather than snapshot_of's. False when the core refuses it.
    bool compact(index_t index, std::string data);
    node& core() { return *m_node; }
    const node& core() const { return *m_node; }
    bool is_open() const { return static_cast<bool>(m_node); }
    index_t applied() const { return m_applied; }
    // The group founded again on this member's state as of what it applied, with `voters` and `learners` (a two-node
    // cluster whose voter is gone, made whole by an operator's deliberate command: Raft's safety is the operator's
    // here). The old state is kept beside `dir`; false with `why`, the group as it was, while a write is in flight.
    bool refound(event_loop& loop, const std::string& dir, const options& o, std::vector<node_id> voters,
                 std::vector<node_id> learners, std::string data, std::string& why);
    // The membership a recovered state ends with: its snapshot's, or the last config entry in its log.
    static membership last_config(const persisted& state);

    // Applied entries between snapshots.
    uint64_t compact_every{1000};
    // For tests: the WAL, to have its ring reported full (storage::wal::room_for_test).
    storage::wal& wal_for_test() { return *m_wal; }
    // Stopped for good: the WAL retired from the loop, so what of a chain is still on the ring finishes unheard (a
    // member started again on the same directory sweeps that chain's .tmp, and the old rename would fail).
    void stop();

private:
    void pump();
    void take_now();
    void start_write();
    void after_persist(bool ok);
    void finish_write();
    void release_reads();

    std::unique_ptr<node> m_node;
    std::unique_ptr<storage::wal> m_wal{std::make_unique<storage::wal>()};
    // WALs a refound left, retired from the loop, freed with the group.
    std::vector<std::unique_ptr<storage::wal>> m_old_wals;
    // The write on its way, handed back to the core once durable.
    ready m_pending;
    // Read rounds whose index is not applied yet.
    std::vector<read_state> m_reads;
    hooks m_hooks;
    soft_state m_soft;
    index_t m_applied{0}, m_snap_index{0};
    bool m_pumping{false}, m_again{false}, m_stopped{false};
    // m_pending is a write the WAL deferred, to be persisted before any other is taken.
    bool m_deferred{false};
};

}   // namespace socketley::raft
