#pragma once
// A stream's node in a cluster (--nodes, P2): shard 0's links to the other nodes on their node ports, and the
// controller, a Raft group of the nodes' shards 0 (the voters the file names, the others learners) whose log holds the
// cluster's metadata records — topics with their replicas, partition leaders, epochs and in-sync sets — so every node
// applies the same metadata in the same order (8.5).
//
// The node link: TLS when the nodes file gives the node a ca= (this node's --cert and --key presented), otherwise
// cleartext, which only an address that is not public may use (loopback, a private network, a mesh address). Every link
// opens with the called node's challenge and the caller's greeting signed with the file's key: HMAC-SHA256 over the
// speaking and the spoken-to node's names, a fresh nonce and that challenge, so a node that does not hold the key is
// nobody, the key never crosses, and a greeting read off one link opens no other.
//
// Frames, each a tag and its body inside the daemon's IPC framing:
//   'C' nonce(16)                      the called node's challenge, the first and only frame it sends on a link
//   'H' name '\0' nonce(16) mac(32)    the greeting, the caller's first frame, after the challenge
//   'R' <raft wire message>            Raft between the controller's members
//   'P' u64 cookie, record             a record for the controller, sent to its leader by a node that is not
//   'p' u64 cookie, u8 ok              its answer, once the record is committed (or it is refused)
//   'K' u64 cookie, principal, flags, frame   a client's Kafka request only the controller's node answers
//   'k' u64 cookie, answer bytes
//   'V' u64 cookie, stream command   'v' u64 cookie, its answer: a CLI's or a script's topic change at the controller
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>

#include "stream_nodes.h"
#include "../../shared/cluster/peer_link.h"
#include "../../shared/cluster/raft_group.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/loop/event_loop_definitions.h"

class event_loop;

namespace socketley::stream
{

class stream_run;
struct kconn;

class stream_cluster : public socketley::cluster::link_owner, public io_handler
{
public:
    stream_cluster(stream_run& run, event_loop& loop, const nodes_config& nodes);
    ~stream_cluster() override;

    // The node port bound, the links dialled, the controller's group opened from `dir`; false with `why`.
    bool start(const std::string& dir, std::string& why);
    void stop();
    bool drained() const;
    // Each of the run's ticks: Raft's clock, links not up dialled again.
    void tick(int64_t now_ms);

    // A metadata record proposed: at the controller's leader into its log, elsewhere passed to the leader; `done`
    // once it is committed and applied here, or false when it could not be.
    void propose(std::string record, std::function<void(bool)> done);
    // Whether this node's shard 0 leads the controller, and the broker id of the one that does (-1 for none known).
    bool is_leader() const;
    // At its leader: whether a quorum of the controller's voters answered within the election timeout.
    bool has_quorum() const;
    // The controller's log: committed as this node knows it, and applied here.
    uint64_t commit_index() const;
    uint64_t applied_index() const;
    int32_t controller_broker() const;
    // A client's Kafka request handed to the controller's node, its answer's bytes to `done` (empty on failure).
    void ask_controller(const kconn& from, std::string frame, std::function<void(bool, std::string_view)> done);
    // A stream command (the CLI's, a script's) only the controller's node runs, its answer to `done`.
    void ask_controller_verb(std::string payload, std::function<void(bool, std::string_view)> done);
    // A stream command run at node `node`'s shard 0, its answer to `done` (false: no link to it).
    void ask_node_verb(uint32_t node, std::string payload, std::function<void(bool, std::string_view)> done);
    // A frame of the run's own to another node ('F' and after: replication), false when no link is up.
    bool send_to(uint32_t node, char tag, std::string_view body);

    // Told every committed record, in order, on every node, the leader's own included.
    std::function<void(std::string_view record)> on_record;
    // Asked for every record that makes the metadata whole, for a snapshot.
    std::function<std::vector<std::string>()> records_now;
    // Told a snapshot's records, which replace what the metadata held.
    std::function<void(const std::vector<std::string>&)> on_snapshot;
    // Told when this node becomes or stops being the controller's leader.
    std::function<void(bool leader)> on_leadership;

    // link_owner
    event_loop& link_loop() override { return m_loop; }
    bool link_tls() const override { return m_tls; }
    tls_context* link_server_tls() override { return &m_server_tls; }
    tls_context* link_client_tls() override { return &m_client_tls; }
    bool on_link_frame(socketley::cluster::peer_link& l, std::string_view payload) override;
    void on_link_dead(socketley::cluster::peer_link* l) override;
    void on_cqe(struct io_uring_cqe* cqe) override;

    uint64_t links_up() const;
    uint64_t raft_term() const;
    // `nodes promote`: this node, a learner of the controller, made its only voter while the voter is gone (two
    // nodes, 8.5 and 10); `file` the nodes file as it reads now, which must name this node the one voter. The
    // controller's state as this node applied it is founded again; the old one stays beside it.
    bool promote(const nodes_config& file, std::string& why);
    // A line a node: name, number, client and node addresses, rack, voter or learner, link up or down (this one:
    // self), and whether it leads the controller.
    std::string describe_nodes() const;
    // The controller's Raft group as DescribeQuorum tells it: the leader's broker, term, commit index, and each member.
    struct quorum_member
    {
        int32_t broker;
        bool voter;
        int64_t log_end, last_fetch_ms, last_caught_up_ms;
    };
    struct quorum_state
    {
        int32_t leader{-1};
        uint64_t term{0}, commit{0};
        std::vector<quorum_member> members;
    };
    quorum_state quorum() const;
    // `nodes reload`: the nodes file read again, which may only add nodes after the ones it had (a node's number is
    // its place) and change the voters; the new nodes are dialled, and the controller's leader moves its membership
    // to the file's one single-server change a second. False with `why`, nothing changed.
    bool reload(const nodes_config& file, std::string& why);
    // At the controller's leader: the next change toward the file's voters and the learners the other nodes are,
    // a removed node (`nodes remove`) no member at all.
    void reconcile();
    // The membership as the controller has it now, for `nodes`.
    std::string membership_line() const;

private:
    using link = socketley::cluster::peer_link;
    static raft::node_id raft_id(uint32_t number) { return static_cast<raft::node_id>(number) + 1; }

    void dial(const cluster_node& n);
    void arm_accept();
    void send(link& l, char tag, std::string_view body);
    link* to_node(uint32_t number);
    std::string greeting(const std::string& to, std::string_view challenge) const;
    // The challenge each inbound link was sent, and what an outbound one is to send once it has greeted.
    std::map<const link*, std::string> m_challenge;
    std::map<const link*, std::string> m_held;
    bool check_greeting(link& l, std::string_view body);
    void on_raft_send(const raft::message& m);
    void applied(const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed);
    static std::string encode_snapshot(const std::vector<std::string>& records);
    static std::vector<std::string> decode_snapshot(std::string_view data);

    stream_run& m_run;
    event_loop& m_loop;
    nodes_config m_nodes;
    const cluster_node* m_self{nullptr};
    bool m_tls{false};
    tls_context m_server_tls, m_client_tls;
    int m_listen_fd{-1};
    io_request m_accept_req{};
    sockaddr_storage m_accept_addr{};
    socklen_t m_accept_len{0};
    bool m_accept_armed{false};
    bool m_stopped{false};
    uint32_t m_owner_token{0};
    // Each other node's address, resolved at start; its outbound link, and the inbound ones, by who they are.
    std::map<uint32_t, sockaddr_storage> m_addr;
    std::map<uint32_t, socklen_t> m_addr_len;
    std::map<uint32_t, std::unique_ptr<link>> m_out;
    std::vector<std::unique_ptr<link>> m_in;
    std::vector<std::unique_ptr<link>> m_retired;
    std::map<uint32_t, std::chrono::steady_clock::time_point> m_dial_after;

    raft::raft_group m_group;
    std::string m_dir;
    raft::options m_opts;
    bool m_was_leader{false};
    int64_t m_last_tick_ms{0};
    int64_t m_last_reconcile_ms{0};
    // The last tick at which this leader had a quorum of voters answering (has_quorum).
    int64_t m_quorum_seen_ms{0};
    // Proposals waiting for their index to be applied, and those of other nodes' to answer when they are.
    std::map<raft::index_t, std::function<void(bool)>> m_waiting;
    uint64_t m_next_cookie{1};
    std::map<uint64_t, std::function<void(bool)>> m_forwarded;
    // Until when each is waited for: the leader it went to may step down, or its link drop, with the verdict unsent.
    std::map<uint64_t, int64_t> m_forwarded_until;
    void fail_forwarded(int64_t due_ms);
    std::map<uint64_t, std::function<void(bool, std::string_view)>> m_asked;
    // When each of them is given up as unanswered: a link that died with a question on it answers none.
    std::map<uint64_t, int64_t> m_asked_until;
    // The controller's leader each question to it went to: one whose leader is no longer that node is answered
    // "ask again" at the next tick, not after its 30 s (the leader stopped, paused or cut off, another elected).
    std::map<uint64_t, raft::node_id> m_asked_of;
    void asked(uint64_t cookie, std::function<void(bool, std::string_view)> done);
};

}   // namespace socketley::stream
