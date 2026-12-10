#pragma once
// A mesh relay of its own (--mode relay), on another machine than the coordination: it joins the coordination with a
// pre-auth key, is told the network's nodes by their machine keys, and carries packets between those of them that
// link to it. A node proves its machine key in the same Noise IK its link to the coordination begins with; a packet
// goes under the id of the node it is for and arrives under the id of the node it is from, as at the coordination's
// own relay. Nothing is decrypted here: what is carried is WireGuard's and disco's, sealed by the nodes.
//
// Its second front is DERP, Tailscale's relay protocol (/derp, /derp/probe, /derp/latency-check): a client is known
// by its WireGuard key, which must be a node's of the network, and a packet between a DERP client and a linked node
// is carried across by that key.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/util/transparent_string.h"
#include "mesh_join.h"
#include "mesh_link.h"
#include "mesh_run.h"
#include "mesh_udp_relay.h"
#include "mesh_wire.h"
#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/net/derp_server.h"
#include "../../shared/net/nft.h"
#include "../../shared/net/nl_channel.h"
#include "../../shared/net/reconnect_policy.h"
#include "../../shared/net/upgrade_dial.h"

namespace socketley::mesh
{

class relay_run;

class relay_front : public http::conn_hooks
{
public:
    explicit relay_front(relay_run& run);
    relay_run& run;
    http::conn_server srv;

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    bool keeps_open(const http::server_conn& c) const override;
    bool written(const std::shared_ptr<http::server_conn>&) override { return false; }
    bool fin_at_once(const http::server_conn&) const override { return false; }
    void closing(const std::shared_ptr<http::server_conn>& c) override;
};

class relay_run : public mesh_run, public link_events, public net::upgrade_dial::events, public derp::server_events
{
public:
    relay_run(mesh_instance& owner, event_loop& loop);
    ~relay_run() override;

    bool start(std::string& why) override;
    void stop() override;
    bool drained() const override;
    void on_loop_turn() override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    size_t conn_count() const override;
    std::string stats() const override;
    void call(uint64_t ticket, std::string_view verb_and_args) override;

    // Both the link to the coordination and the nodes' links report here; `l` tells which.
    void message(link& l, kind k, std::string& body) override;
    void datagram(link& l, uint32_t flow, std::string_view bytes) override;
    void goaway(link& l, std::string_view why) override;

    // The dial to the coordination.
    void upgraded(std::string_view head, std::string_view rest) override;
    void data(std::string_view bytes) override;
    void refused(std::string_view status_line, std::string_view body) override;
    void gone(std::string_view why) override;

    bool derp_admit(derp::server_session& s) override;
    // A packet for the DERP client on `c` under `from`'s key, counted; dropped where the client has not taken what it
    // was given (datagram_queue_limit unsent, the links' bound), as derper drops at a full send queue.
    void derp_deliver(const std::shared_ptr<http::server_conn>& c, const noise::key& from, std::string_view bytes,
                      bool flush = true);
    void derp_packet(derp::server_session& s, const noise::key& to, std::string_view bytes) override;
    void shard_note(std::string_view payload) override;

private:
    friend class relay_front;

    void arm_tick();
    void tick();
    void dial();
    // What waits on the link to the coordination, written.
    void flush_up();
    void request(const std::shared_ptr<http::server_conn>& c);
    void upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void link_bytes(const std::shared_ptr<http::server_conn>& c);
    void flush(const std::shared_ptr<http::server_conn>& c);
    void link_gone(link& l);
    void derp_upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void derp_bytes(const std::shared_ptr<http::server_conn>& c);
    void derp_gone(http::server_conn& c);
    // The nodes the coordination named, taken: a link of one no longer among them is closed.
    void take_members(std::vector<relay_member> members);
    // The address nodes reach this relay at, from --domain or --bind and the port.
    std::string url() const;

    // --shards: every shard listens on the port; shard 0 alone joins the coordination, carries the UDP sessions and
    // writes the members, which its siblings follow from the file, and the machine key, which they wait for. A packet
    // for a node or DERP client a sibling holds goes there over the shard mesh.
    bool sharded() const;
    bool first_shard() const;
    bool open_front(std::string& why);
    void follow_shard_zero();
    // This shard's links and DERP clients told to its siblings, on a change and every five seconds.
    void announce();
    // A packet for a node or DERP client a sibling holds sent there; false where no sibling does.
    bool to_sibling(uint32_t to_id, const std::string& to_key, uint32_t from_id, const noise::key& from_key,
                    std::string_view bytes);
    // ─── the relays of this one's region (derper's --mesh-with) ───
    // Each relay of the same --region the coordination names: the one of the lower number dials, its machine key is
    // what the other knows it by, and the link carries which nodes and DERP clients each holds and the packets for
    // them. A packet from a peer is delivered here or to a sibling shard, and never sent on to another peer. Shard 0
    // holds the peers of a sharded relay.
    struct peer_events : net::upgrade_dial::events
    {
        peer_events(relay_run& r, uint32_t i) : run(r), id(i) {}
        void upgraded(std::string_view head, std::string_view rest) override { run.peer_upgraded(id, head, rest); }
        void data(std::string_view bytes) override { run.peer_data(id, bytes); }
        void refused(std::string_view status_line, std::string_view) override { run.peer_gone(id, status_line); }
        void gone(std::string_view why) override { run.peer_gone(id, why); }
        relay_run& run;
        uint32_t id;
    };
    struct peer
    {
        relay_info info;
        std::unique_ptr<peer_events> ev;
        std::unique_ptr<net::upgrade_dial> dial;
        std::unique_ptr<noise::ik_handshake> hs;
        // The link this relay dialled, or the connection the peer dialled in on.
        std::unique_ptr<link> l;
        std::weak_ptr<http::server_conn> conn;
        int64_t next_ms{0};
        reconnect_policy backoff{1000, 30000, 1000};
    };
    void take_peers(std::vector<relay_info> peers);
    void peer_dial(uint32_t id, peer& p);
    void peer_upgraded(uint32_t id, std::string_view head, std::string_view rest);
    void peer_data(uint32_t id, std::string_view bytes);
    void peer_gone(uint32_t id, std::string_view why);
    void peer_flush(peer& p);
    bool peer_send(uint32_t id, std::string_view note);
    void peer_note(uint32_t from, std::string_view payload);
    bool to_peer(uint32_t to_id, const std::string& to_key, uint32_t from_id, const noise::key& from_key,
                 std::string_view bytes);
    // A packet a sibling or a peer sent here, given to the node's link or the DERP client it is for.
    bool deliver_here(uint32_t to_id, std::string_view to_key, uint32_t from_id, std::string_view from_key,
                      std::string_view packet);
    // What this relay holds, its sibling shards' included where `with_siblings`, as an 'H' note.
    std::string held(bool with_siblings, bool with_peers) const;
    std::unordered_map<uint32_t, std::unique_ptr<peer>> m_peers;
    std::unordered_map<std::string, uint32_t> m_peer_keys;
    std::unordered_map<uint32_t, uint32_t> m_peer_links;
    std::unordered_map<std::string, uint32_t> m_peer_derp;
    struct
    {
        uint64_t out{0}, in{0}, lost{0};
    } m_peer_c;
    bool m_have_key{false};
    bool m_announce_due{false};
    int64_t m_announced{0};
    int64_t m_members_stamp{-1};
    std::unordered_map<uint32_t, uint32_t> m_sibling_links;
    std::unordered_map<std::string, uint32_t> m_sibling_derp;
    struct
    {
        uint64_t out{0}, in{0}, lost{0};
    } m_shard_c;

    mesh_instance& m_owner;
    event_loop& m_loop;
    bool m_stopped{false};
    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};

    std::string m_dir;
    noise::keypair m_machine;
    // The UDP side: the ports of --udp-relay, and the sessions the coordination names on them.
    net::udp_ports m_udp_ports;
    udp_relay m_udp;
    uint16_t m_udp_first{0};
    uint16_t m_udp_last{0};
    // The sessions the kernel carries in the process's place (nftables NAT), where the relay may change the kernel's
    // tables, the kernel forwards IPv4 and no other table drops what it forwards; the rest the process carries.
    void kernel_start();
    void kernel_tick();
    netlink::nl_channel m_netfilter;
    bool m_kernel{false};
    bool m_kernel_busy{false};
    std::string m_kernel_table;
    uint64_t m_kernel_generation{~uint64_t(0)};
    std::vector<nft::relay_flow> m_kernel_flows;
    // Its counters as last read, and what tables replaced since had counted.
    uint64_t m_kernel_packets{0}, m_kernel_bytes{0}, m_kernel_before_packets{0}, m_kernel_before_bytes{0};
    pin m_pin;
    std::unique_ptr<net::upgrade_dial> m_dial;
    std::unique_ptr<noise::ik_handshake> m_hs;
    std::unique_ptr<link> m_up;
    reconnect_policy m_backoff{1000, 30000, 1000};
    int64_t m_next_dial_ms{0};
    // What the coordination said of this relay: joined, refused and why.
    bool m_joined{false};
    std::string m_why;
    welcome m_self;

    // --tls: the relay ends TLS on its own port, the send key in the kernel once a link or a DERP client is upgraded.
    tls_context m_tls;
    std::unique_ptr<relay_front> m_front;
    // Machine key -> node id, and each linked node's connection.
    std::unordered_map<std::string, uint32_t> m_members;
    std::unordered_map<uint32_t, std::weak_ptr<http::server_conn>> m_links;
    // A member's WireGuard key by its id and its id by that key, and each DERP client's connection by its key.
    std::unordered_map<uint32_t, noise::key> m_node_of;
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> m_by_node;
    std::unordered_map<std::string, std::weak_ptr<http::server_conn>, string_hash, string_equal> m_derp;
    // The connection whose bytes are being read, which the session's events are of.
    std::shared_ptr<http::server_conn> m_derp_now;
    // Any key taken as a DERP client (SOCKETLEY_MESH_DERP_OPEN), for a probe or a measurement; such a client reaches
    // other DERP clients only.
    bool m_derp_open{false};

    struct counters
    {
        uint64_t links{0}, refused{0}, handshakes_failed{0}, packets{0}, bytes{0}, dropped{0}, unknown{0};
        uint64_t derp_clients{0}, derp_refused{0}, derp_packets{0}, derp_dropped{0};
    } m_c;
};

}   // namespace socketley::mesh
