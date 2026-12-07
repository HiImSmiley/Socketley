#pragma once
// A sql runtime's node of a cluster (--nodes, plan sqldb_P61 8.10): shard s's links to shard s of the other nodes on
// the node port plus s, since a database is the same shard's on every node (every node runs the same --shards), and a
// Raft group per database this shard owns, socketley_global's on shard 0. A group's log is its database's log
// (db_storage.h's replicated_log): a commit is a proposal, answered once most voters hold it, and every node applies
// the committed bundles in log order. A checkpoint is the group's snapshot; a node behind the leader's last one copies
// the leader's page file and control.
//
// Frames after the node links' greeting (shared/cluster/node_links.h), each a tag and its body:
//   'R' u64 database, raft wire message                Raft between the database's groups
//   'G' u64 database, u64 cookie                       a node behind the leader's checkpoint asks for it
//   'g' u64 database, u64 cookie, u8 part, u64 offset, bytes
//                                                      a piece of it: part 0 the page file, part 1 control, part 2
//                                                      (empty) the end, part 3 a refusal with its reason
// An entry's data begins with 'B' (a whole bundle), 'P' (a part of one, more to come) or 'L' (its last part): a bundle
// over a link frame's size goes as parts of consecutive entries, applied when the last commits.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "db_storage.h"
#include "../../shared/cluster/node_links.h"
#include "../../shared/cluster/raft_group.h"

class event_loop;

namespace socketley::sql
{

class sql_run;
class sql_nodes;

// One database's Raft group on this node.
class sql_group final : public db::replicated_log
{
public:
    sql_group(sql_nodes& nodes, uint64_t key, std::string name, uint32_t pref)
        : m_nodes(nodes), m_key(key), m_name(std::move(name)), m_pref(pref)
    {
    }
    bool propose(std::string bundle, uint64_t& index, uint64_t& term, std::string& sqlstate,
                 std::string& message) override;
    bool propose_piece(std::string piece, char kind, uint64_t& index, uint64_t& term, std::string& sqlstate,
                       std::string& message) override;
    size_t room() const override;
    void checkpointed(uint64_t index) override;

    bool leads() const override;
    std::string leader() const override;
    void read_index(std::function<void(bool)> done) override;

private:
    friend class sql_nodes;
    void applied(const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed);
    // A committed entry to the store: its kind byte, then its bytes; empty for one that holds no bundle.
    void deliver(uint64_t index, uint64_t term, std::string_view data);
    // Whether this node may propose now; false with the refusal's sqlstate and message.
    bool may_propose(std::string& sqlstate, std::string& message) const;

    sql_nodes& m_nodes;
    uint64_t m_key;
    std::string m_name;
    std::string m_dir;
    raft::raft_group m_group;
    db::disk_store* m_store{nullptr};
    // Committed entries the store could not take yet: before it opened, or while its checkpoint is copied.
    std::vector<std::pair<raft::entry, bool>> m_held;
    bool m_copying{false};
    uint64_t m_copy_cookie{0};
    int64_t m_copy_asked_ms{0};
    // Until when this node, leading, hands its lead to no other: one it sends a copy to, or one that did not take it.
    int64_t m_hold_lead_ms{0};
    // Participant sessions running on this node's lead, which follow_preferred does not hand away under them.
    uint32_t m_pins{0};
    bool m_led{false};
    int64_t m_lost_ms{0};
    // The node whose lead this group follows: slot mod nodes for a participant database (plan P3), else no_node for
    // socketley_global's leader.
    uint32_t m_pref;
    // Why this node's log of the database could not be written: it takes no more of its commits until a restart.
    std::string m_fatal;
    // Read rounds asked of the leader, by request, each with the time it is given up at.
    struct read_wait
    {
        std::function<void(bool)> done;
        int64_t until_ms{0};
    };
    std::map<uint64_t, read_wait> m_reads;
    // Leading: each follower's committed bytes not yet read into its pages, the last entry it was handed, and when it
    // said so (by node index).
    struct behind_at
    {
        uint64_t bytes{0}, seen{0};
        int64_t at_ms{0};
    };
    std::vector<behind_at> m_behind;
    // Following: the backlog this node last told the leader, and when.
    uint64_t m_said{0};
    int64_t m_said_ms{0};
};

class sql_nodes
{
public:
    sql_nodes(sql_run& run, event_loop& loop, const cluster::nodes_config& nodes, uint32_t shard);
    ~sql_nodes();

    bool start(std::string& why);
    void stop();
    bool drained() const;
    // Each of the run's ticks: Raft's clock, links not up dialled again, proposals of a lost leadership answered.
    void tick();

    // Database `key`'s group (0 for socketley_global), recovered from or founded in `dir`/raft, before its store opens.
    sql_group* open_group(uint64_t key, const std::string& name, const std::string& dir, std::string& why);
    // The store committed entries go to, once it is open; null when it closes (a copy it was sending stops).
    void attach(uint64_t key, db::disk_store* store);
    // A copy of the leader's checkpoint is in `key`'s files now (`ok`): what committed after it goes to the store opened
    // on it.  Not `ok`: it was not put in place, and is asked for again.
    void copy_installed(uint64_t key, uint64_t cookie, bool ok);
    // The group stopped and forgotten (a database closed or dropped).
    void close_group(uint64_t key);
    // Whether this node leads `key`'s group and may take its writes.
    bool leads(uint64_t key) const;
    // Where clients write to `key`: the leading node's name and client address, empty while none is known.
    std::string leader_of(uint64_t key) const;
    // A read round of `key`'s leader (ReadIndex): `done(true)` once this node has published every commit answered
    // before the call, false when no leader is known or it did not answer within the election timeout.
    void read_index(uint64_t key, std::function<void(bool)> done);
    // A line a group: database, term, role, leader, commit and applied index.
    std::string describe() const;
    uint64_t links_up() const { return m_links.links_up(); }
    // The node every database's leadership goes to, as Postgres clients expect one primary: socketley_global's leader,
    // known on shard 0 and told to the other shards. no_node while none is known.
    static constexpr uint32_t no_node = UINT32_MAX;
    uint32_t global_leader() const;
    void set_preferred(uint32_t number) { m_preferred = number; }
    // This node's number, and the number of the node leading `key`'s group (no_node while none is known).
    uint32_t self() const { return m_nodes.self_node()->number; }
    // The node every database but the participants follows: socketley_global's leader.
    uint32_t lead_node() const { return m_groups.count(0) ? global_leader() : m_preferred; }
    uint32_t leader_number(uint64_t key) const;
    // The same, but no_node while the lead is still on its way to the node the group follows and that node is up.
    uint32_t settled_leader(uint64_t key) const;
    // A participant session on group `key` begins (true) or ends here: while any runs, its lead stays on this node.
    void pin_lead(uint64_t key, bool on);
    // An op of the shards' protocol run by the same shard of node `to`: `done(false)` when the link is down, the node
    // went silent, or it did not answer within `wait_ms`.
    void call(uint32_t to, std::string payload, int64_t wait_ms, std::function<void(bool, std::string_view)> done);
    void reply(uint32_t to, uint64_t request, std::string_view answer);
    // Another node's call: the op, answered with reply(from, request, ...).
    std::function<void(uint32_t from, uint64_t request, std::string_view payload)> on_call;
    // Told when this node becomes or stops being `key`'s leader.
    std::function<void(uint64_t key, bool leader)> on_leadership;

private:
    friend class sql_group;
    static raft::node_id raft_id(uint32_t number) { return static_cast<raft::node_id>(number) + 1; }
    bool on_frame(uint32_t from, char tag, std::string_view body);
    void send_raft(uint64_t key, const raft::message& m);
    // The leader's side of a copy: its page file and control sent under held checkpoints.
    void serve_copy(uint32_t to, uint64_t key, uint64_t cookie);
    // The follower's side: a piece taken, the store opened on the copy once it ends.
    void take_copy(uint64_t key, uint64_t cookie, uint8_t part, uint64_t offset, std::string_view bytes);
    void ask_copy(sql_group& g);
    void refuse_copy(uint32_t to, uint64_t key, uint64_t cookie, const std::string& why);
    // Pieces of the copies being sent, each link's queue kept under what it holds.
    void send_copies();
    void end_copy_in(uint64_t key);
    sql_group* group(uint64_t key);

    sql_run& m_run;
    event_loop& m_loop;
    cluster::nodes_config m_nodes;
    uint32_t m_shard;
    cluster::node_links m_links;
    std::map<uint64_t, std::unique_ptr<sql_group>> m_groups;
    bool m_stopped{false};
    uint32_t m_preferred{no_node};
    // Each group this node leads handed to the preferred node once it holds the whole log.
    void follow_preferred();
    int64_t m_last_tick_ms{0};
    // When each node's last frame came, by its place in the nodes file: a lead given up names how long the others were
    // silent.
    std::vector<int64_t> m_heard_ms;
    std::string silence(int64_t now_ms) const;
    uint64_t m_next_request{1};
    struct pending_call
    {
        uint32_t to{0};
        int64_t until_ms{0};
        std::function<void(bool, std::string_view)> done;
    };
    std::map<uint64_t, pending_call> m_calls;
    void end_calls(bool all);
    uint64_t m_next_cookie{1};
    // A copy on its way here: its file being written, by group.
    struct copy_in
    {
        uint64_t cookie{0};
        int fd{-1};
        uint64_t offset{0};
        std::string control;
        int64_t moved_ms{0};
        // Bytes up to which its writeback was begun.
        uint64_t written_back{0};
        // Received whole, being synced and put in place.
        bool installing{false};
    };
    std::map<uint64_t, copy_in> m_copies;
    // A copy on its way to node `to`: the leader's page file read under held checkpoints, then its control.
    struct copy_out
    {
        uint32_t to{0};
        uint64_t key{0}, cookie{0};
        db::disk_store* store{nullptr};
        int fd{-1};
        uint64_t size{0}, offset{0};
        std::string control;
    };
    std::vector<copy_out> m_sending;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql
