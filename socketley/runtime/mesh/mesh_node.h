#pragma once
// A mesh runtime's node (--mode node): its keys, its link to the coordination, the kernel WireGuard interface it
// programs over netlink from each netmap, and the loopback sockets through which a peer it reaches no other way goes
// over the coordination's relay.
#include <cstdint>
#include <memory>
#include <deque>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

#include "mesh_disco.h"
#include "mesh_dns.h"
#include "mesh_link.h"
#include "mesh_run.h"
#include "mesh_userpath.h"
#include "mesh_wire.h"
#include "mesh_join.h"
#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/loop/child_process.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/mesh_whois.h"
#include "../../shared/net/nat_behavior.h"
#include "../../shared/net/nft.h"
#include "../../shared/net/nl_channel.h"
#include "../../shared/net/portmap.h"
#include "../../shared/net/raw_udp.h"
#include "../../shared/net/reconnect_policy.h"
#include "../../shared/net/udp_port.h"
#include "../../shared/net/upgrade_dial.h"
#include "../../shared/net/wg_netlink.h"

namespace socketley::mesh
{

class node_run;

// A loopback UDP socket standing in for one peer reached through the relay: the kernel sends that peer's packets to
// it, and what the relay brings from the peer leaves it for the WireGuard port.
struct shim
{
    std::unique_ptr<net::udp_port> io;
    uint16_t port{0};
};

class node_run;

// A node's link to a relay of its own: to its home, kept, or to a peer's home, made when a packet is for that peer
// and let go after a minute of none.
struct relay_link : net::upgrade_dial::events
{
    explicit relay_link(node_run& r) : run(r) {}
    node_run& run;
    relay_info info;
    std::unique_ptr<net::upgrade_dial> dial;
    std::unique_ptr<noise::ik_handshake> hs;
    std::unique_ptr<link> l;
    int64_t dialled_us{0};
    // How long the link took to stand, which a home is chosen by; -1 until it stood once.
    int64_t took_us{-1};
    int64_t used_ms{0};
    int64_t next_dial_ms{0};
    // Dials that ended without a link since the last one that stood.
    uint32_t fails{0};
    std::string why;

    void upgraded(std::string_view head, std::string_view rest) override;
    void data(std::string_view bytes) override;
    void refused(std::string_view status_line, std::string_view body) override;
    void gone(std::string_view why) override;
};

class node_run : public mesh_run, public link_events, public net::upgrade_dial::events
{
public:
    node_run(mesh_instance& owner, event_loop& loop);
    ~node_run() override;

    bool start(std::string& why) override;
    void stop() override;
    bool drained() const override;
    void on_loop_turn() override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    size_t conn_count() const override;
    std::string stats() const override;
    void call(uint64_t ticket, std::string_view verb_and_args) override;

    // The link's.
    void message(link& l, kind k, std::string& body) override;
    void datagram(link& l, uint32_t flow, std::string_view bytes) override;
    void goaway(link& l, std::string_view why) override;
    // The dial's.
    void upgraded(std::string_view head, std::string_view rest) override;
    void data(std::string_view bytes) override;
    void refused(std::string_view status_line, std::string_view body) override;
    void gone(std::string_view why) override;

private:
    enum class state : uint8_t
    {
        connecting,
        pending,
        running,
        needs_login,
        refused,
    };

    void arm_tick();
    void tick();
    void dial();
    void flush();
    // The relays of the netmap: links to them made and let go, the home chosen and said to the coordination.
    void tend_relays();
    void relay_dial(relay_link& r);
    void relay_flush(relay_link& r);
    relay_link* relay_of(uint32_t id);
    // A packet for `peer` through its home relay where this node is linked to it, else through the coordination's.
    bool relay_send(uint32_t peer, std::string_view bytes);
    std::string home_text() const;
    // The UDP sessions the coordination gave: binds sent, a relay's address learnt, one that carries nothing let go,
    // and a session asked for where a peer has no direct way.
    void tend_udp_ways();
    // The kernel made to match what is wanted now, one pass at a time.
    void reconcile();
    void pass_step();
    void pass_done(bool ok, const std::string& why);
    wg::wanted wanted_device();
    // The peer --exit-node names, where the coordination says it is approved as one; null otherwise.
    const peer_info* exit_peer() const;
    // The rules and routes that send everything through the interface, set or taken away.
    void exit_rules(bool on);
    std::string exit_text() const;
    void read_device();
    void report_endpoints();
    // The path to a peer: its hub's or its own address directly, or a shim through the relay.
    sockaddr_storage endpoint_for(const peer_info& p);
    shim* shim_for(uint32_t peer);
    bool save_control(std::string& why);
    void set_forwarding();
    // Disco: every peer's candidates pinged from the WireGuard port, a pong's address taken as the way to it, and
    // call-me-maybe through the relay so both sides ping at once.
    void disco_tick();
    void on_disco(const sockaddr_storage* from, std::string_view packet);
    void send_disco(uint32_t peer, const sockaddr_storage* to, const disco::message& m);
    const peer_info* peer_by_disco(const noise::key& k) const;

    mesh_instance& m_owner;
    event_loop& m_loop;
    bool m_stopped{false};
    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};

    std::string m_dir;
    std::string m_ifname;
    uint16_t m_port{0};
    uint32_t m_table{0};
    uint32_t m_priority{0};
    noise::keypair m_machine;
    noise::keypair m_node;
    // The coordination it joined, and the name and tags it last took from this node.
    pin m_pin;
    // When this node makes itself a new WireGuard key, a moment in the last tenth of its key's time; 0 for never.
    int64_t m_rekey_at{0};
    bool m_redial_now{false};
    void rekey();
    // The name and tags this node's last hello asked with.
    std::string m_asked_name, m_asked_tags;

    std::unique_ptr<net::upgrade_dial> m_dial;
    std::unique_ptr<noise::ik_handshake> m_hs;
    std::unique_ptr<link> m_link;
    friend struct relay_link;
    // Never taken away while the node runs: a relay that left the netmap keeps its place, its link closed.
    std::unordered_map<uint32_t, std::unique_ptr<relay_link>> m_relays;
    // The relay this node listens at, 0 for the coordination's own; what the coordination was last told; and when
    // every relay was last tried for how near it is.
    uint32_t m_home{0};
    uint32_t m_home_said{~0u};
    int64_t m_relays_tried{0};
    // A peer reached through a relay's UDP port: the kernel sends there itself.
    struct udp_way
    {
        uint32_t relay{0};
        uint16_t port{0};
        session_id id{};
        int64_t expires{0};
        int64_t since_ms{0};
        int64_t bound_ms{0};
        sockaddr_storage at{};
        bool failed{false};
    };
    std::unordered_map<uint32_t, udp_way> m_udp_ways;
    std::unordered_map<uint32_t, int64_t> m_udp_asked;
    // Relay addresses of sessions that ended, with when: a peer the kernel still sends there is sent back to a relay
    // link rather than left where it is.
    std::vector<std::pair<sockaddr_storage, int64_t>> m_udp_stale;
    reconnect_policy m_backoff{1000, 30000, 1000};
    // The coordination a follower named in its refusal, dialled next.
    std::string m_follows;
    // The next of the network's coordinations made the one dialled: `named` where the netmap knows it, else the one
    // after the one dialled now.
    void next_control(std::string_view named);
    int64_t m_next_dial_ms{0};
    state m_state{state::connecting};
    std::string m_why;

    netlink::nl_channel m_route;
    netlink::nl_channel m_generic;
    // The machine's links and addresses as they change, so the endpoints are reported again at the next tick.
    netlink::nl_channel m_watch;
    // --flow-logs: the kernel's word on each connection that ended, summed by whom it was with, and said once a
    // period.
    netlink::nl_channel m_flows;
    struct flow_sum
    {
        uint64_t connections{0};
        uint64_t sent{0};
        uint64_t received{0};
    };
    std::unordered_map<std::string, flow_sum> m_flow_sums;
    int64_t m_flows_said{0};
    int64_t m_flow_period_s{60};
    uint64_t m_flows_seen{0};
    void flow_ended(const netlink::header& h);
    void say_flows(int64_t now);
    bool m_addresses_changed{false};
    // nf_tables, where the policy's inbound rules are held: the table's name, what it holds now, and whether it is
    // there; a filter the kernel refused is said once and tried again with the next change.
    netlink::nl_channel m_netfilter;
    // WireGuard in this process (the default; --kernel-wireguard for the kernel's): the TUN and the UDP socket
    // its own, disco and STUN on that socket rather than the raw one, the peers given to it as the kernel's are.
    std::unique_ptr<user_path> m_user;
    bool wg_send(const sockaddr_storage& to, std::string_view payload);
    bool wg_has_v6() const;
    std::string m_table_name;
    std::string m_filter_key;
    // The prefixes this node offers to route, and whether its source NAT for them is set.
    std::vector<ip_block> m_advertised;
    // --anycast: the addresses of this daemon's resolvers that say they are up, offered beside m_advertised, and
    // when they were last looked at; what each named runtime lacked, said once.
    std::vector<ip_block> m_anycast_up;
    int64_t m_anycast_looked{0};
    std::string m_anycast_said;
    // Of several --exit-node names, the one in use, and when the choice was last looked at.
    uint32_t m_exit_choice{0};
    int64_t m_exit_chosen_at{0};
    void choose_exit(int64_t now);
    // The name the coordination last sent a certificate for, or why it sent none.
    std::string m_cert_state;
    void look_anycast(int64_t now);
    bool m_nat_set{false};
    // The prefixes other nodes route that this node takes: as the netmap says, and as its table holds.
    std::vector<ip_block> m_routes_wanted, m_routes_now;
    // The addresses of the services this node hosts that its interface holds now.
    std::vector<ip_block> m_service_addrs;
    // An app connector's: addresses its apps' names resolved to that the coordination is still to be told, and those
    // it was told.
    std::vector<ip_block> m_app_found;
    std::vector<std::string> m_app_told;
    bool m_connector{false};
    // Everything sent through an exit node: whether the rules for it are in the kernel, the coordination's address
    // they leave out, and the --exit-node they were last looked at for.
    bool m_exit_on{false};
    // Whether the rule that keeps the machine's own networks beside the exit node is in the kernel, and the
    // --exit-node-lan last looked at.
    bool m_exit_lan_on{false};
    bool m_exit_lan_seen{false};
    ip_block m_exit_coord;
    std::string m_exit_seen;
    bool m_rp_warned{false};
    size_t m_filter_rules{0};
    bool m_filter_set{false};
    bool m_filter_unknown{true};
    std::string m_filter_error;
    // The netmap's inbound rules as the table holds them: every protocol spelled out, ICMP from every source.
    // Those for this node itself (0), or for one of its static members by its id.
    std::vector<nft::allow> filter_wanted(uint32_t member) const;
    // Another table's base chain at prerouting, input or forward whose policy drops holds mesh traffic back whatever
    // our table lets in, as nftables takes no table's accept for another's: found by a dump once a minute, and what
    // to do about it said in the log once and in stats and `mesh status`.
    void look_for_firewalls();
    // <state>/mesh/<node>/whois from the netmap (shared/net/mesh_whois.h).
    void write_whois();
    // `ping <peer>`: disco pings sent every way at once, the verb answered by the first pong or after three seconds.
    struct verb_ping
    {
        uint64_t ticket{0};
        uint32_t peer{0};
        std::vector<disco::txid> tx;
        int64_t sent_us{0};
    };
    std::vector<verb_ping> m_verb_pings;
    bool start_verb_ping(uint64_t ticket, std::string_view peer, std::string& why);
    void answer(uint64_t ticket, bool ok, const std::string& text);
    int64_t m_last_firewall_look{0};
    bool m_looking{false};
    std::string m_firewall;
    uint16_t m_wg_family{0};
    int m_ifindex{0};
    welcome m_self;
    netmap m_map;
    bool m_have_map{false};
    // A pass over the kernel runs, and another is wanted after it.
    bool m_passing{false};
    // Which pass is under way, and when it began, for one the kernel never answers.
    uint64_t m_pass_gen{0};
    int64_t m_pass_began{0};
    bool m_pass_again{false};
    // A pass the kernel refused, begun again at m_retry_at, a second after the first refusal and twice as long after
    // each next one up to 30 s.
    int64_t m_retry_at{0};
    int64_t m_retry_s{0};
    int m_step{0};
    std::vector<netlink::message> m_pending_sets;
    wg::device m_device;
    bool m_reading{false};
    int64_t m_last_read{0};
    int64_t m_last_report{0};
    std::vector<std::string> m_reported;
    // The machine's own addresses among them, without what a NAT gives.
    std::vector<std::string> m_local;
    // STUN from the WireGuard port to the coordination's --stun: the address and port its NAT gives that port, the
    // way in for peers whose NAT does not keep ports; asked every 25 s, which also keeps the mapping.
    void ask_stun();
    void on_stun(const sockaddr_storage& from, std::string_view packet);
    sockaddr_storage m_stun_to{};
    uint8_t m_stun_tx[12]{};
    int64_t m_stun_asked{0};
    std::string m_reflexive;
    // Where STUN and each peer's pongs saw this node, the last sixteen, for what its NAT does.
    void observed(const sockaddr_storage& server, const sockaddr_storage& mapped);
    std::vector<nat::observation> m_nat_seen;
    std::string nat_text() const;
    // The other mesh node of this machine whose network's range overlaps this one's, empty for none.
    std::string range_taken_by() const;
    std::string m_range_taken;
    std::string peer_lines() const;
    // The stub on this node's addresses, and systemd-resolved told of it: the interface's DNS server and domain.
    void tend_dns();
    void resolvectl_next();
    std::string m_dns_on;
    int64_t m_dns_retry{0};
    uint32_t m_mtu_set{0};
    int64_t m_dns_warned{0};
    int64_t m_resolved_retry{0};
    std::string m_resolved{"waiting"};
    std::string m_resolved_for;
    std::vector<std::vector<std::string>> m_resolvectl_queue;
    std::string m_resolvectl_key;
    std::unique_ptr<proc::child> m_child;
    std::vector<std::unique_ptr<proc::child>> m_children_done;
    bool m_deleting{false};

    struct path_state
    {
        std::vector<sockaddr_storage> candidates;
        bool confirmed{false};
        sockaddr_storage way{};
        uint32_t unanswered{0};
        uint32_t rtt_us{0};
        int64_t last_ping{0};
        int64_t last_call{0};
        // Since when a way was looked for and none found, in seconds; 0 while there is one.
        int64_t tried_since{0};
        // When the peer's last call-me-maybe was answered with pings, so one a second is.
        int64_t last_called_ms{0};
        // When a ping from an address of the peer's was last pinged back (peer-reflexive).
        int64_t last_reflexive_ms{0};
        // When this node last tried the birthday method on the peer, which a NAT that maps each destination its own
        // way needs.
        int64_t birthday_last{0};
        struct sent
        {
            disco::txid tx{};
            sockaddr_storage to{};
            int64_t at_us{0};
        };
        std::vector<sent> pending;
    };
    noise::keypair m_disco;
    net::raw_udp m_raw;
    bool m_disco_ok{false};
    // The birthday method (hard NAT): probe_ports ports of this machine, from m_probe_lo on, that pings leave from to
    // open as many mappings at this side's NAT toward a peer, unmarked by conntrack; probes_sent pings from the
    // WireGuard port to random ports of the peer's public address, one of which may meet one of the peer's own. A ping
    // or a pong that makes it through pins the port: WireGuard's datagrams to that peer leave from it (nft::pin).
    static constexpr uint16_t probe_ports = 256;
    static constexpr uint16_t probes_sent = 1024;
    net::raw_udp m_probe;
    bool m_probe_open{false};
    uint16_t m_probe_lo{0};
    uint32_t m_probe_mark{0};
    int m_probe_ttl{3};
    struct birthday_tx
    {
        uint32_t peer{0};
        sockaddr_storage to{};
        uint16_t from_port{0};
        int64_t at{0};
    };
    std::unordered_map<std::string, birthday_tx> m_birthday_tx;
    // The probes still to send, 256 a second: a burst of 1500 overflows the raw socket and the queues on the way.
    std::deque<birthday_tx> m_birthday_queue;
    static constexpr size_t probes_a_second = 256;
    void send_probes(int64_t now);
    std::vector<nft::pin> m_pins;
    std::unordered_map<uint32_t, size_t> m_pinned;
    void birthday(uint32_t peer, path_state& ps, int64_t now);
    bool open_probes();
    void install_pins();
    // A disco packet heard on one of the probe ports: a ping answered from it, a pong of a probe taken as the way.
    void on_probe(uint16_t port, const sockaddr_storage& from, std::string_view packet);
    // `way` made the peer's direct way, through `port` of this machine where a NAT is pinned (0 for WireGuard's own).
    void found_way(uint32_t peer, const sockaddr_storage& way, uint16_t port);
    std::unordered_map<uint32_t, path_state> m_paths;
    // Each peer's box key, made once from its disco key when a netmap names it.
    std::unordered_map<uint32_t, std::pair<noise::key, noise::key>> m_box_keys;

    std::unordered_map<uint32_t, shim> m_shims;
    net::udp_ports m_udp;
    stub_dns m_dns;
    // What a UPnP call of the port mapping goes through: HTTP to the router, on the loop.
    file_io m_io;
    hash_pool m_resolver{1};
    // The WireGuard port kept mapped at this machine's router, where it has one that answers PCP or NAT-PMP.
    portmap::port_mapper m_portmap;

    struct counters
    {
        uint64_t anycast_changes{0}, exit_changes{0}, certs{0}, birthdays{0}, birthday_found{0}, probes_refused{0}, probes_heard{0};
        uint64_t netmaps{0}, netlink_errors{0}, passes{0}, filter_changes{0}, filter_errors{0}, relay_in{0}, relay_out{0}, relay_dropped{0}, disco_pings{0},
            disco_pongs{0}, directs_found{0}, directs_lost{0}, stun_asked{0}, stun_answered{0}, reflexive_pings{0};
    } m_c;
};

}   // namespace socketley::mesh
