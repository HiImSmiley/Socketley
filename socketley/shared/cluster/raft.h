#pragma once
// Raft as a pure state machine: messages, ticks and proposals go in, a ready
// comes out, and the host owns every socket, disk write, clock and thread.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::raft
{

using node_id = uint64_t;
using term_t  = uint64_t;
using index_t = uint64_t;

inline constexpr node_id no_node = 0;

enum class entry_type : uint8_t { normal, noop, config };

// An entry's bytes, shared by the log, the write and every message and apply that carries them, never copied; or
// released, once the log may read them back from the disk (options::release_bytes).
class payload
{
public:
    payload() = default;
    payload(std::string s) : m_p(s.empty() ? nullptr : std::make_shared<const std::string>(std::move(s))) {}
    payload(const char* s) : payload(std::string(s)) {}
    payload(std::string_view s) : payload(std::string(s)) {}

    const std::string& str() const { return m_p ? *m_p : none(); }
    operator const std::string&() const { return str(); }
    operator std::string_view() const { return str(); }
    size_t size() const { return str().size(); }
    bool empty() const { return str().empty(); }
    const char* data() const { return str().data(); }
    std::string::const_iterator begin() const { return str().begin(); }
    std::string::const_iterator end() const { return str().end(); }
    bool operator==(const payload& o) const { return str() == o.str(); }

    // The bytes let go of here; the WAL holds them.
    void release()
    {
        m_size = size();
        m_p.reset();
        m_away = true;
    }
    bool away() const { return m_away; }
    // What a released payload held.
    size_t held_size() const { return m_away ? m_size : size(); }

private:
    static const std::string& none()
    {
        static const std::string n;
        return n;
    }
    std::shared_ptr<const std::string> m_p;
    size_t m_size{0};
    bool m_away{false};
};

struct entry
{
    term_t      term  = 0;
    index_t     index = 0;
    entry_type  type  = entry_type::normal;
    // A config entry's data is the whole membership it installs, see encode_config().
    payload     data;

    bool operator==(const entry&) const = default;
};

// The state machine as of `index`, plus the membership in force at that index.
struct snapshot
{
    index_t              index = 0;
    term_t               term  = 0;
    std::vector<node_id> voters;
    // Members that receive the log but neither vote nor count toward a quorum.
    std::vector<node_id> learners;
    std::string          data;
};

struct hard_state
{
    term_t  term = 0;
    node_id vote = no_node;

    bool operator==(const hard_state&) const = default;
};

enum class msg_type : uint8_t
{
    pre_vote, pre_vote_resp,
    vote, vote_resp,
    append, append_resp,
    heartbeat, heartbeat_resp,
    snapshot,
    read_index, read_index_resp,
    timeout_now,
};

// A vote request's context when a leader handed over, which lifts the lease that would otherwise refuse it.
inline constexpr uint64_t transfer_context = 1;

struct message
{
    msg_type type = msg_type::append;
    node_id  from = no_node;
    node_id  to   = no_node;
    term_t   term = 0;

    // The log position before `entries` on append, the candidate's last on a vote, the probed one on append_resp.
    index_t  index    = 0;
    term_t   log_term = 0;
    index_t  commit   = 0;
    std::vector<entry> entries;

    bool     reject     = false;
    // On success the follower's last index known to match; on reject where its conflicting term begins.
    index_t  hint_index = 0;
    term_t   hint_term  = 0;

    // The leader's read round on append and heartbeat traffic, the request id on read_index traffic, transfer_context on a handed-over vote.
    uint64_t context = 0;

    std::shared_ptr<const raft::snapshot> snap;
};

enum class role : uint8_t { follower, pre_candidate, candidate, leader };

struct read_state
{
    uint64_t request = 0;
    // The host may answer the read once it has applied through this index.
    index_t  index   = 0;
};

struct soft_state
{
    raft::role role   = raft::role::follower;
    node_id    leader = no_node;
    term_t     term   = 0;

    bool operator==(const soft_state&) const = default;
};

// One batch of work, done in field order: everything above `messages` is durable before any message leaves.
struct ready
{
    std::optional<hard_state> hard;
    // Store it and drop every durable entry at or below its index.
    std::shared_ptr<const snapshot> snap;
    // Zero, or drop every durable entry at or above this index.
    index_t            truncate_from = 0;
    std::vector<entry> append;

    std::vector<message> messages;

    // Load into the state machine before applying `committed`.
    std::shared_ptr<const snapshot> restore;
    std::vector<entry>      committed;
    std::vector<read_state> reads;
    std::optional<soft_state> soft;
};

enum class propose_status : uint8_t { ok, not_leader, change_pending, no_change, busy, transferring };

struct proposal
{
    propose_status status = propose_status::ok;
    index_t        index  = 0;
    term_t         term   = 0;
    node_id        leader = no_node;
};

#ifdef SOCKETLEY_RAFT_FAULTS
// Defects the simulation harness must catch, compiled only into test builds.
enum fault : uint32_t
{
    fault_commit_prior_term   = 1u << 0,
    fault_vote_ignores_log    = 1u << 1,
    fault_forget_vote         = 1u << 2,
    fault_truncate_on_append  = 1u << 3,
    fault_read_without_quorum = 1u << 4,
    fault_concurrent_config   = 1u << 5,
    fault_skip_pre_vote       = 1u << 6,
    fault_no_check_quorum     = 1u << 7,
    fault_learner_in_quorum   = 1u << 8,
    fault_learner_votes       = 1u << 9,
    fault_transfer_revotes    = 1u << 10,
    fault_transfer_in_lease   = 1u << 11,
    fault_count_unstable_self = 1u << 12,
    fault_send_before_write   = 1u << 13,
    fault_apply_over_restore  = 1u << 14,
};
#endif

struct options
{
    node_id  id                 = no_node;
    uint32_t election_ticks     = 10;
    uint32_t heartbeat_ticks    = 1;
    size_t   max_append_entries = 64;
    // A leader refuses proposals while this many entries are uncommitted, so a slow quorum cannot grow the log without bound.
    size_t   max_uncommitted    = 4096;
    // Seeds the election-timeout jitter, the only randomness in the core.
    uint64_t seed               = 0;
    // The commit index written with the entries the host persists anyway, so a node started alone applies what it
    // knew committed rather than waiting for a leader to tell it again (etcd's HardState.Commit).
    bool     persist_commit     = false;
    // The host writes while the node goes on (etcd's async storage writes): take_now() and take_write() instead of
    // take_ready(), and write_done() at each write's end; a leader counts itself only through what it made durable.
    bool     async_writes       = false;
    // With async_writes and a loader (node::set_loader): a normal entry of this many bytes or more is let go of once
    // it is applied, durable, and held by every follower that replicates, or once a follower is further behind than
    // release_window bytes; it is read back from the disk for a follower that needs it. 0 keeps every entry.
    size_t   release_bytes      = 0;
    size_t   release_window     = 64u << 20;
    // An append holds entries up to this many bytes, at least one (etcd's MaxSizePerMsg); 0 is no bound.
    size_t   max_msg_bytes      = 0;
    // A replicating follower is sent no more entries while this many bytes of them are unanswered (etcd's
    // MaxInflightBytes), so a slow one's link never queues a whole large commit ahead of other groups' heartbeats.
    size_t   max_inflight_bytes = 0;
#ifdef SOCKETLEY_RAFT_FAULTS
    uint32_t faults             = 0;
#endif
};

// What the host read back from disk; a new cluster member starts from an index-0 snapshot naming the members.
struct persisted
{
    hard_state         hard;
    snapshot           snap;
    std::vector<entry> log;
    // The newest commit index written (options::persist_commit), 0 when none was.
    index_t            commit = 0;
};

struct membership
{
    std::vector<node_id> voters;
    std::vector<node_id> learners;

    bool operator==(const membership&) const = default;
};

// Voters, then a zero id and the learners when there are any, eight little-endian bytes each.
std::string encode_config(const std::vector<node_id>& voters, const std::vector<node_id>& learners = {});
membership  decode_config(const std::string& data);

class node
{
public:
    node(const options& opts, persisted state);

    void tick();
    void step(const message& m);

    proposal propose(std::string data);
    // Adds a voter, or promotes a learner, through one single-server change.
    proposal propose_add(node_id id);
    proposal propose_add_learner(node_id id);
    // Removes a voter or a learner.
    proposal propose_remove(node_id id);

    // The leader stops taking proposals, brings `to` up to date and tells it to campaign at once; false when it cannot start.
    bool transfer_leadership(node_id to);
    node_id transferee() const { return m_transferee; }

    // The leader's view of how far a member's log matches its own; zero anywhere else.
    index_t match_index(node_id id) const;
    // The leader's lowest match among itself and the voters it replicates to that answered within the last election
    // timeout's ticks, so a host can pace proposals by its slowest live follower; zero anywhere else.
    index_t slowest_active_match() const;
    // Whether a quorum of voters answered this leader within the current election timeout.
    bool quorum_active() const;

    // False when no leader is known; otherwise a read_state for `request` arrives in a later ready, or never.
    bool read_index(uint64_t request);

    // The host has a snapshot of its state machine through `index`, which must not exceed what it has applied.
    bool compact(index_t index, std::string data);

    // Reads a released entry's bytes back from where the host made it durable; false when it cannot.
    using loader = std::function<bool(index_t index, term_t term, std::string& out)>;
    void set_loader(loader l) { m_loader = std::move(l); }
    // Bytes of entries the log holds in memory.
    size_t held_bytes() const { return m_held_bytes; }

    bool  has_ready() const;
    ready take_ready();

    // With async_writes: what needs no disk -- a leader's messages, committed entries (durable on a quorum, so applied
    // while this node's own write runs, Raft thesis 10.2.1), reads, the soft state -- handled at once.
    bool  has_now() const;
    ready take_now();
    // With async_writes: the state to make durable and the messages that wait for it; taken when no write is in flight.
    bool  has_write() const;
    ready take_write();
    // With async_writes: the write taken by take_write() is durable.
    void  write_done(const ready& write);
    index_t stable_index() const { return m_stable; }

    node_id    id() const { return m_opts.id; }
    raft::role current_role() const { return m_role; }
    term_t     term() const { return m_term; }
    node_id    vote() const { return m_vote; }
    node_id    leader() const { return m_leader; }
    index_t    commit_index() const { return m_commit; }
    bool       persists_commit() const { return m_opts.persist_commit; }
    index_t    applied_index() const { return m_applied; }
    // A leader's no-op of its term: once the host has applied through it, it has applied every entry it took over.
    index_t    term_start() const { return m_term_start; }
    index_t    first_index() const { return m_snap->index + 1; }
    index_t    last_index() const { return m_snap->index + m_log.size(); }
    term_t     last_term() const;
    std::optional<term_t> term_at(index_t i) const;
    const entry* entry_at(index_t i) const;
    const std::vector<node_id>& voters() const { return m_voters; }
    const std::vector<node_id>& learners() const { return m_learners; }
    bool is_voter(node_id id) const;
    bool is_learner(node_id id) const;
    bool is_member(node_id id) const { return is_voter(id) || is_learner(id); }
    const snapshot& current_snapshot() const { return *m_snap; }

private:
    enum class progress_state : uint8_t { probe, replicate, snapshot };

    struct progress
    {
        index_t        next  = 1;
        index_t        match = 0;
        progress_state state = progress_state::probe;
        bool           paused        = false;
        bool           recent_active = false;
        // m_ticks when it last answered.
        uint64_t       heard_tick    = 0;
        index_t        match_at_heartbeat = 0;
        index_t        pending_snapshot   = 0;
        uint32_t       snapshot_ticks     = 0;
        // Each unanswered append in replicate state: its last index and its entries' bytes.
        std::deque<std::pair<index_t, size_t>> inflight;
        size_t         inflight_bytes     = 0;
    };

    struct pending_read
    {
        node_id  from    = no_node;
        uint64_t request = 0;
        index_t  index   = 0;
        uint64_t round   = 0;
        std::vector<node_id> acks;
    };

    uint32_t random_below(uint32_t bound);
    static void clear_inflight(progress& p);
    message make(msg_type type, node_id to) const;

    size_t quorum() const { return m_voters.size() / 2 + 1; }
    bool promotable() const { return is_voter(m_opts.id); }
    bool in_lease() const;

    void reset(term_t term);
    void become_follower(term_t term, node_id leader);
    void become_leader();
    void campaign(bool pre, bool transfer = false);
    void tally(const message& m);
    size_t count_votes(bool granted) const;
    void tick_election();
    void tick_leader();

    void send(message m);
    // The highest index this node counts as its own match: what it made durable when the host writes asynchronously.
    index_t own_match() const;
    // The highest committed index take_now() may hand out.
    index_t applicable() const;
    // `past_window`: one message even when the window is full, so a lost answer cannot stop the follower for good.
    void send_append(node_id to, progress& p, bool past_window = false);
    void send_heartbeat(node_id to, const progress& p);
    void bcast_append();
    void bcast_heartbeat();

    void handle_vote_request(const message& m);
    void handle_append(const message& m);
    void handle_heartbeat(const message& m);
    void handle_snapshot(const message& m);
    void handle_append_resp(const message& m);
    void handle_heartbeat_resp(const message& m);
    void handle_leader_read(node_id from, uint64_t request);
    void send_timeout_now(node_id to);

    void append_entry(entry e);
    // options::release_bytes: lets go of what is applied, durable and replicated, or past the window.
    void release_applied();
    void truncate_from(index_t i);
    void commit_to(index_t i);
    bool maybe_commit();
    void after_commit();
    void refresh_config();
    void sync_progress();
    membership config_at(index_t i) const;
    void install(const membership& m);
    proposal propose_config(std::vector<node_id> voters, std::vector<node_id> learners);
    bool backlogged() const;

    void ack_read(node_id from, uint64_t round);
    void release_reads();
    void release_read(const pending_read& r);

    options  m_opts;
    uint64_t m_rng;

    term_t     m_term   = 0;
    node_id    m_vote   = no_node;
    node_id    m_leader = no_node;
    raft::role m_role   = raft::role::follower;

    std::shared_ptr<const snapshot> m_snap;
    std::deque<entry> m_log;
    index_t m_commit  = 0;
    index_t m_applied = 0;

    std::vector<node_id> m_voters;
    std::vector<node_id> m_learners;
    // Index of the entry that installed the membership, or the snapshot's index.
    index_t m_conf_index = 0;

    uint32_t m_election_elapsed   = 0;
    uint64_t m_ticks              = 0;
    uint32_t m_heartbeat_elapsed  = 0;
    uint32_t m_randomized_timeout = 0;

    std::map<node_id, bool>     m_votes;
    std::map<node_id, progress> m_progress;
    // First index of the leader's own term, so "committed an entry of this term" is one comparison.
    index_t m_term_start = 0;

    node_id  m_transferee = no_node;
    uint32_t m_transfer_elapsed = 0;

    uint64_t m_read_round = 0;
    std::deque<pending_read> m_pending_reads;
    // Reads that arrived before this leader committed in its term.
    std::vector<std::pair<node_id, uint64_t>> m_deferred_reads;

    // Output bookkeeping for take_ready().
    hard_state m_last_hard;
    soft_state m_last_soft;
    bool       m_snap_dirty = false;
    index_t    m_unstable_from = 1;
    index_t    m_truncate_from = 0;
    std::shared_ptr<const snapshot> m_pending_restore;
    std::vector<message>    m_msgs;
    // async_writes: messages that leave only once the next write is durable (a vote, an acknowledged append).
    std::vector<message>    m_msgs_after;
    std::vector<read_state> m_reads;
    // async_writes: the log is durable through m_stable, and m_durable_hard is the hard state on disk.
    index_t    m_stable = 0;
    hard_state m_durable_hard;
    // async_writes: a snapshot installed and not yet written, whose restore must reach the host before any entry above it.
    bool       m_restore_unwritten = false;

    loader     m_loader;
    // Entries at or below this index were looked at for release.
    index_t    m_released = 0;
    size_t     m_held_bytes = 0;
};

}   // namespace socketley::raft
