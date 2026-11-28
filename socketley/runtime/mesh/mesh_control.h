#pragma once
// A mesh runtime's coordination (--mode control): the registry, the HTTP front behind the entrance, every node's
// socketley-mesh/1 link with its netmap, and the relay between links.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "mesh_tailscale.h"
#include "mesh_link.h"
#include "mesh_policy.h"
#include "mesh_registry.h"
#include "mesh_replicas.h"
#include "mesh_join.h"
#include "../../shared/net/upgrade_dial.h"
#include "../../shared/crypto/noise_handshake.h"
#include "mesh_run.h"
#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/notifier.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/ipc/runtime_ask.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/net/rate_bucket.h"
#include "../../shared/net/udp_port.h"
#include "../../shared/persist/appending_file.h"
#include "../../shared/persist/file_stamp.h"
#include "../../shared/util/said_once.h"

namespace socketley::idp
{
class session_verifier;
}

namespace socketley::mesh
{

class control_run;

class control_front : public http::conn_hooks
{
public:
    explicit control_front(control_run& run);
    control_run& run;
    http::conn_server srv;

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    bool keeps_open(const http::server_conn& c) const override;
    bool written(const std::shared_ptr<http::server_conn>& c) override;
    bool fin_at_once(const http::server_conn&) const override { return false; }
    void closing(const std::shared_ptr<http::server_conn>& c) override;
};

class control_run : public mesh_run, public link_events, public replica_events, public net::upgrade_dial::events
{
public:
    control_run(mesh_instance& owner, event_loop& loop);
    ~control_run() override;

    bool start(std::string& why) override;
    void stop() override;
    bool drained() const override;
    void on_loop_turn() override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    size_t conn_count() const override;
    std::string stats() const override;
    void call(uint64_t ticket, std::string_view verb_and_args) override;
    // `member find <text>` and `member add ... --user <name>` with --idp: the idp's people search asked first, the
    // verb answered from what it found; false where the call is not one of them.
    bool call_people(uint64_t ticket, const std::vector<std::string_view>& args);

    void message(link& l, kind k, std::string& body) override;
    void datagram(link& l, uint32_t flow, std::string_view bytes) override;

    // replica_events: the network as the replicas' log holds it.
    void replica_restore(std::string_view state) override;
    void replica_entry(std::string_view record) override;
    void replica_applied(uint64_t term) override;
    std::string replica_state() override;
    void replica_leads(bool leader) override;

    // upgrade_dial::events: the dial of a coordination that joins another's network as a replica.
    void upgraded(std::string_view head, std::string_view rest) override;
    void data(std::string_view) override {}
    void refused(std::string_view status_line, std::string_view body) override;
    void gone(std::string_view why) override;

private:
    friend class control_front;

    void arm_tick();
    void tick();
    // A UDP session given: two nodes, a relay, a port of it for each.
    struct udp_given
    {
        session_id id{};
        uint32_t relay{0};
        uint32_t a{0};
        uint32_t b{0};
        uint16_t port_a{0};
        uint16_t port_b{0};
        int64_t expires{0};
    };
    // STUN on --stun, one socket on each address of the machine so an answer leaves from the address asked; false
    // with `why` only for a port given that cannot be had.
    bool open_stun(std::string& why);
    void stun_request(net::udp_port& p, std::string_view bytes);
    void request(const std::shared_ptr<http::server_conn>& c);
    void answer(const std::shared_ptr<http::server_conn>& c, int status, std::string_view type, std::string_view body,
                std::string_view headers = {});
    // Who a request is from: the connection's address, or behind the entrance the client it names last.
    std::string client_of(http::server_conn& c, std::string_view head) const;
    // A refused attempt counted against its address, and said once a minute per address with how often since.
    void missed(const std::string& client, std::string_view what);
    // Whether the address may try now: not barred by its misses, not past its rate, and the coordination not past what
    // it does in handshakes a second; false with the answer written.
    bool may_try(const std::shared_ptr<http::server_conn>& c, const std::string& client, bool handshake);
    void upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void join(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void link_bytes(const std::shared_ptr<http::server_conn>& c);
    void flush(link& l);
    void link_gone(link& l);
    // The registration a node's hello asks for: registered, pending or refused, with the welcome that says it.
    welcome admit(const hello& h, const noise::key& machine, std::string& refusal);
    // The same for a relay's hello: a pre-auth key lets a new one in, its machine key any time after.
    welcome admit_relay(const hello& h, const noise::key& machine, std::string& refusal);
    // The nodes a relay may carry for, as they are now, to every relay that has not been told them.
    void send_members();
    // A session for the node of link `l` and `peer`, made or renewed, and both told; nothing where no relay has a
    // free pair of ports.
    void relay_ask(link& l, uint32_t peer);
    // One of a session's nodes told it, or with `ended` that it is over.
    void offer(const udp_given& s, bool to_a, bool ended);
    // Sessions that ran out, or whose relay or nodes went, taken away; each relay told what it carries now.
    void tend_sessions(int64_t now);
    bool relay_linked(uint32_t id) const;
    std::string verb_relays(std::vector<std::string_view>& args, bool& ok);
    std::string verb_dns_record(std::vector<std::string_view>& args, bool& ok);
    std::string verb_service(std::vector<std::string_view>& args, bool& ok);
    bool save(std::string& why);
    // What start() does once the coordination has its key: the registry, the front, STUN, the replicas' group.
    bool begin(std::string& why);
    // Whether this coordination answers nodes and takes changes: the only one there is, or the replicas' leader with
    // everything committed before its term applied.
    bool serving() const;
    // Where another machine reaches this coordination: its --domain, else its --bind and port; empty for neither.
    std::string own_url() const;
    // Where the replica that leads is reached; "-" while none is known.
    std::string leader_url() const;
    // A request this replica does not answer, told who does.
    void follow(const std::shared_ptr<http::server_conn>& c);
    // An upgrade whose hello is a coordination's: a replica's link, or one that joins as a replica.
    void upgrade_control(const std::shared_ptr<http::server_conn>& c, noise::ik_handshake& hs, const hello& h,
                         const std::string& client);
    welcome admit_control(const hello& h, std::string& refusal);
    bool open_replicas(uint32_t self, const std::vector<uint32_t>& voters, std::string& why);
    void arm_raft();
    // The registry and the policy made what the replicas' log holds, where they are not.
    void adopt();
    // The policy file as a record holds it: "0" for none, "1" and its text.
    std::string policy_form() const;
    // Every link of a node or a relay closed: they come back to the replica that leads.
    void drop_links();
    void dial_join();
    std::string verb_replicas(std::vector<std::string_view>& args, bool& ok);

    // An unchanged Tailscale client (mesh_control_ts.cpp): its handshake at POST /ts2021, the records and the HTTP/2
    // after it, its registration and its map.
    void ts_upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void ts_bytes(const std::shared_ptr<http::server_conn>& c);
    void ts_schedule(const std::shared_ptr<http::server_conn>& c);
    void ts_forget(const std::shared_ptr<http::server_conn>& c, uint32_t sid);
    void ts_offline(const std::shared_ptr<http::server_conn>& c);
    void ts_answer(const std::shared_ptr<http::server_conn>& c, uint32_t sid, int status, std::string_view type,
                   std::string_view body, bool end);
    void ts_request(const std::shared_ptr<http::server_conn>& c, uint32_t sid);
    void ts_register(const std::shared_ptr<http::server_conn>& c, uint32_t sid, std::string_view body);
    void ts_map(const std::shared_ptr<http::server_conn>& c, uint32_t sid, std::string_view body);
    void ts_send_map(const std::shared_ptr<http::server_conn>& c, const node_record& n);
    void ts_tick(const std::shared_ptr<http::server_conn>& c, int64_t now);

    std::unique_ptr<replica_set> m_replicas;
    uint32_t m_replica_id{0};
    // The replicas a coordination that joined was told of, dialled until the log names them.
    std::vector<replica_record> m_told;
    // The link each other replica dialled to this one, by its number.
    std::unordered_map<uint32_t, std::weak_ptr<http::server_conn>> m_replica_links;
    // The relay each Tailscale client said is its home, by node.
    std::unordered_map<uint32_t, uint32_t> m_ts_home;
    // The network's names for this daemon's resolvers (<state>/names, a netmap of every node and member), as last
    // written; and --dns's resolver as the members' server, looked at every five seconds.
    std::string m_names_written;
    std::string m_dns_server;
    int64_t m_dns_looked{0};
    bool m_dns_said{false};
    void write_names();
    void look_dns(int64_t now);
    // Members' HTTPS certificates (`<node> cert`): the name each was asked for, issued over DNS-01 into
    // <state>/certs/<id>/ and renewed there, and the file as last sent to the node.
    struct member_cert_want
    {
        std::string name;
        file_stamp sent;
    };
    std::unordered_map<uint32_t, member_cert_want> m_certs;
    int64_t m_last_cert_look{0};
    void cert_asked(const node_record& n);
    // A node whose certificate the CA issued or renewed since it was last sent is sent it.
    void send_certs(int64_t now);
    // The registry's lines and the policy as the replicas' log holds them, and whether the log has said either.
    std::vector<std::string> m_committed;
    std::string m_committed_policy;
    bool m_adopt_due{false};
    // The leader has applied everything committed before its term.
    bool m_ready{false};
    // False at a replica that joined and has not been sent the network yet.
    bool m_have_registry{true};
    std::string m_policy_proposed;
    io_request m_raft_req{};
    struct __kernel_timespec m_raft_ts{};
    bool m_raft_armed{false};
    // A coordination that joins: its dial to the one it joins, the pair it shows until it holds the network's.
    bool m_joining{false};
    std::unique_ptr<net::upgrade_dial> m_join_dial;
    std::unique_ptr<noise::ik_handshake> m_join_hs;
    noise::keypair m_join_key{};
    pin m_pin;
    int64_t m_join_next_ms{0};
    std::string m_join_why;
    // Every link sent the netmap it should have now.
    // `moved_only`: nothing but endpoints changed, which the links are told in their netmap and a Tailscale client was
    // told already, by ts_patch_round.
    void send_netmaps(bool moved_only = false);
    // Endpoints moved: every Tailscale client told at once of the peers it holds, as a patch, no map built, at most
    // every 100 ms; the one that moved is sent its own delta map.
    void ts_patch_round();
    // A node's endpoints as its peers are told them: the one the coordination saw, then the ones it reported.
    std::vector<std::string> endpoints_of(uint32_t id) const;
    // A map message onto a Tailscale client's map stream, counted.
    void ts_push(const std::shared_ptr<http::server_conn>& c, const std::string& json);
    // Which node routes each approved prefix now.
    void choose_routers();
    std::string verb_routes(std::vector<std::string_view>& args, bool& ok);
    netmap netmap_for(const node_record& n) const;
    bool node_live(const node_record& n, int64_t now) const;
    // `<id>.<secret>.<key>` with this coordination's key, the form every credential it gives has.
    std::string credential(std::string_view id, std::string_view secret) const;
    // Whether `cred` is one of this coordination's, its id and secret split out.
    bool split_ours(std::string_view cred, std::string& id, std::string& secret) const;

    std::string verb(std::vector<std::string_view>& args, bool& ok);
    // One line of the audit log, audit.log in the state directory, appended only: when, what, and the fields that say
    // of whom, as JSON; an admin's verb is by "admin", a person's or a node's own doing by its name.
    void audit(std::string_view event, std::initializer_list<std::pair<std::string_view, std::string_view>> fields);
    // An event for --notify-targets, {"event":..., "network":..., "at":..., fields}, to every target named.
    void notify(std::string_view event, std::initializer_list<std::pair<std::string_view, std::string_view>> fields);
    std::string verb_audit(std::vector<std::string_view>& args, bool& ok);
    std::string verb_nodes() const;
    // One node as the coordination holds it, with the endpoints it last reported.
    std::string verb_show(std::string_view name, bool& ok);
    std::string verb_policy(std::vector<std::string_view>& args, bool& ok);
    // The access rules: from --acl, else policy.hujson in the state directory, read again when the file changes; one
    // that does not read or whose tests fail leaves the rules before it, and is said once.
    void load_policy();
    bool take_policy(std::string_view text, std::string& why);
    std::string policy_path() const;
    // Every node and member as the rules see it, and what the idp says of its users.
    std::vector<device> devices() const;
    identities who() const;
    std::string verb_key(std::vector<std::string_view>& args, bool& ok);
    std::string verb_member(std::vector<std::string_view>& args, bool& ok);
    std::string member_config(const member_record& m, std::string_view private_key, bool& ok) const;

    mesh_instance& m_owner;
    event_loop& m_loop;
    bool m_stopped{false};
    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};

    std::string m_dir;
    std::string m_registry_path;
    policy m_policy;
    std::string m_policy_from;
    file_stamp m_policy_stamp;
    std::string m_policy_error;
    registry m_reg;
    registry_store m_store;
    socketley::appending_file m_audit;
    socketley::file_io m_io;
    std::unique_ptr<socketley::notifier> m_notify;
    std::vector<std::string> m_notify_names;
    // The nodes told that their key ends within a week, so each is told once a key.
    std::unordered_map<uint32_t, int64_t> m_warned_expiry;
    uint64_t m_events{0};
    uint64_t m_audit_events{0};
    noise::keypair m_key;
    std::unique_ptr<control_front> m_front;
    std::unique_ptr<socketley::idp::session_verifier> m_idp;
    // Questions to the idp's people search (`member find`, `member add --user`), made at the first.
    std::unique_ptr<socketley::runtime_asker> m_asker;
    // Each node's link by its id, and the endpoints it last reported.
    std::unordered_map<uint32_t, std::weak_ptr<http::server_conn>> m_links;
    std::unordered_map<uint32_t, std::vector<std::string>> m_endpoints;
    // Each relay's link by its id, and the relay each node says it listens at.
    std::unordered_map<uint32_t, std::weak_ptr<http::server_conn>> m_relay_links;
    // What each relay was last told of the other relays of its region, by a hash of the message.
    std::unordered_map<uint32_t, uint64_t> m_relay_peers_sent;
    std::unordered_map<uint32_t, uint32_t> m_home;
    // The UDP ports each linked relay gives sessions on, and the sessions given: two nodes, a relay, a port each.
    std::unordered_map<uint32_t, std::pair<uint16_t, uint16_t>> m_relay_udp;
    std::vector<udp_given> m_sessions;
    // Each node's disco key, as it said in its last hello; a worker that starts again makes a new one.
    std::unordered_map<uint32_t, noise::key> m_disco;
    // The address each node's link comes from with its WireGuard port, the way to it through a NAT that keeps ports.
    std::unordered_map<uint32_t, std::string> m_observed;
    // Configurations a member fetches once at /.mesh/wg/<token>, by the token's hash, never written to disk.
    struct one_time
    {
        std::string config;
        int64_t until{0};
    };
    std::unordered_map<std::string, one_time> m_one_time;
    // Ten refused attempts in five minutes bar an address for the rest of them; any address may try five times a
    // second, twenty at once; and the coordination does at most 500 handshakes a second, each two X25519s.
    socketley::failure_bar m_misses{10, std::chrono::minutes(5)};
    socketley::rate_table m_attempts{16384};
    socketley::rate_bucket m_dh_budget;
    socketley::said_once m_said;
    net::udp_ports m_udp;
    std::vector<std::unique_ptr<net::udp_port>> m_stun;
    uint16_t m_stun_port{0};
    // Answers at most twenty a second to each /24 or /48, and two thousand in all, so a forged source gains little.
    socketley::rate_table m_stun_rates{4096};
    socketley::rate_bucket m_stun_all;
    uint64_t m_stun_answers{0}, m_stun_limited{0};
    bool m_netmap_due{false};
    int64_t m_last_holds{0};
    int64_t m_last_ephemeral{0};
    int64_t m_last_expiry_look{0};
    std::string m_forward_sent;
    // When each ephemeral node was last linked, and how long one may be gone.
    std::unordered_map<uint32_t, int64_t> m_seen;
    int64_t ephemeral_s{30 * 60};
    // The router of each approved prefix, by the prefix's text, and when a node's link went.
    std::unordered_map<std::string, uint32_t> m_route_primary;
    std::unordered_map<uint32_t, int64_t> m_gone_at;
    // Endpoints a report changed, whose netmaps go with the next tick rather than the next turn.
    bool m_endpoints_due{false};
    // The nodes whose endpoints moved since the Tailscale clients were last told, which they are as a patch.
    std::vector<uint32_t> m_endpoints_moved;
    int64_t m_patched_ms{0};
    ts::move_pacer m_move_pacer;
    uint64_t m_serial{0};

    struct counters
    {
        uint64_t ts_clients{0};
        uint64_t registrations{0}, refused{0}, handshakes_failed{0}, netmaps{0}, netmap_bytes{0}, relay_packets{0},
            relay_bytes{0}, relay_dropped{0}, joins{0}, barred{0}, busy{0}, netmaps_unchanged{0},
            ts_whole{0}, ts_whole_bytes{0}, ts_peers_changed{0}, map_rounds{0}, map_round_us{0}, map_build_us{0},
            map_encode_us{0};
    } m_c;
};

}   // namespace socketley::mesh
