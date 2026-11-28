#pragma once
// The mesh runtime: a private WireGuard network of a user's machines and devices.  Not the shards' mesh of a cache
// (shared/ipc/shard_mesh.h) and not the proxy's service mesh; texts call this one "mesh runtime".
//
//   control  the coordination: its registry of nodes, static members and keys, the HTTP front behind the entrance
//            where nodes join and keep a socketley-mesh/1 link, the netmap each node is sent, and the relay that
//            carries WireGuard packets between nodes that have no direct way
//   node     a Linux machine in the network: its kernel WireGuard interface programmed over netlink from the netmap,
//            its link to the coordination, and the relay for the peers it reaches no other way
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/runtime/run_holder.h"
#include "../../shared/runtime/runtime_instance.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/ipc/call_markers.h"

namespace socketley::mesh
{
class mesh_run;
// A node's WireGuard port unless -p names another, Tailscale's, so a wg-quick on 51820 beside it is not in its way.
inline constexpr uint16_t default_wg_port = 41641;
inline constexpr uint32_t default_mtu = 1280;
// A node's key lasts this long unless --key-expiry says otherwise, Tailscale's 180 days.
inline constexpr uint64_t default_key_expiry_s = 180ull * 86400;
// A coordination answers STUN on this UDP port unless --stun says another or 0; taken already, it answers on none.
inline constexpr uint16_t default_stun_port = 3478;
}

class mesh_instance : public runtime_instance, public deferred_request_sink
{
public:
    enum class mode : uint8_t
    {
        control,
        node,
        // A relay of its own: it joins a coordination and carries packets between its nodes.
        relay,
    };

    explicit mesh_instance(std::string_view name);
    ~mesh_instance() override;

    void set_mode(mode m) { m_mode = m; }
    mode get_mode() const { return m_mode; }
    // The coordination a node dials (--to), https:// or http://, the key it pins coming from its credential.
    void set_to(std::string_view url) { m_to = std::string(url); }
    std::string_view get_to() const { return m_to; }
    // The flag, or where a node or relay was given none, SOCKETLEY_MESH_TO of the daemon's environment: a container
    // is told its coordination where it is started, not where its image is made, and the runtime keeps no word of it.
    std::string_view joins_to() const;
    // The join token or pre-auth key a node joins with once (--join).
    void set_join(std::string_view j) { m_join = std::string(j); }
    std::string_view get_join() const { return m_join; }
    // The flag, or SOCKETLEY_MESH_JOIN in the same way.
    std::string_view joins_with() const;
    void set_idp(std::string_view n) { m_idp = std::string(n); }
    std::string_view get_idp() const { return m_idp; }
    void set_idp_audience(std::string_view a) { m_idp_audience = std::string(a); }
    std::string_view get_idp_audience() const { return m_idp_audience; }
    // The network's ranges (--prefixes), one of 100.64.0.0/10 and one unique local IPv6; a random pair when empty.
    void set_prefixes(std::string_view p) { m_prefixes = std::string(p); }
    std::string_view get_prefixes() const { return m_prefixes; }
    // How long a node's key holds (--key-expiry), seconds, 0 for ever.
    void set_key_expiry(uint64_t s) { m_key_expiry = s; }
    uint64_t get_key_expiry() const { return m_key_expiry; }
    // New devices wait for an admin (--device-approval).
    void set_device_approval(bool on) { m_device_approval = on; }
    bool get_device_approval() const { return m_device_approval; }
    // A node's name in the network (--hostname), the machine's when empty.
    void set_hostname(std::string_view h) { m_hostname = std::string(h); }
    std::string_view get_hostname() const { return m_hostname; }
    // The node's interface (--interface), sl-<name> cut to 15 when empty.
    void set_interface(std::string_view i) { m_interface = std::string(i); }
    std::string_view get_interface() const { return m_interface; }
    std::string interface_name() const;
    void set_mtu(uint32_t m) { m_mtu = m; }
    uint32_t get_mtu() const { return m_mtu; }
    // The tags a node asks for (--tags), `tag:x` a comma between each.
    void set_tags(std::string_view t) { m_tags = std::string(t); }
    std::string_view get_tags() const { return m_tags; }
    // host:port where this node takes static members' packets (--hub), empty when it is no hub.
    void set_hub(std::string_view h) { m_hub = std::string(h); }
    std::string_view get_hub() const { return m_hub; }
    // Who a coordination tells of what happens in its network (--notify-targets): a file of webhooks and runtimes.
    void set_notify_targets(std::string_view p) { m_notify_targets = std::string(p); }
    std::string_view get_notify_targets() const { return m_notify_targets; }
    // Where the network's nodes send names that are not its own (--forward at a coordination), in the resolver's
    // format: `zone=server` for one zone's names, a server alone for every other name.
    void set_forward(std::string_view f) { m_forward = std::string(f); }
    // A coordination's dns runtime of this daemon (--dns), as mail has one: a resolver whose --recursion takes the
    // mesh is told to the members as their server for every name that is not the network's.
    void set_dns(std::string_view d) { m_dns = std::string(d); }
    std::string_view get_dns() const { return m_dns; }
    std::string_view get_forward() const { return m_forward; }
    // The policy file a coordination reads its access rules from (--acl), read again when it changes.
    void set_acl(std::string_view p) { m_acl = std::string(p); }
    std::string_view get_acl() const { return m_acl; }
    // The prefixes behind this node it routes for the network (--advertise-routes), a comma between each; whether it
    // takes the routes other nodes offer (--accept-routes); and a router that leaves its packets' sources (--no-snat).
    void set_advertise_routes(std::string_view r) { m_advertise_routes = std::string(r); }
    std::string_view get_advertise_routes() const { return m_advertise_routes; }
    void set_accept_routes(bool on) { m_accept_routes = on; }
    bool get_accept_routes() const { return m_accept_routes; }
    void set_no_snat(bool on) { m_no_snat = on; }
    bool get_no_snat() const { return m_no_snat; }
    // A node that carries the network's traffic to the internet for those who choose it (--advertise-exit-node), and
    // the node this one sends everything through (--exit-node), by its name.
    // Where a relay stands (--region), a name nodes and people tell relays apart by.
    void set_region(std::string_view r) { m_region = std::string(r); }
    std::string_view get_region() const { return m_region; }
    // The UDP ports a relay gives sessions on (--udp-relay), <first>-<last>, two of them a session; and the two read.
    void set_udp_relay(std::string_view r) { m_udp_relay = std::string(r); }
    std::string_view get_udp_relay() const { return m_udp_relay; }
    static bool udp_range(std::string_view text, uint16_t& first, uint16_t& last);
    void set_advertise_exit_node(bool on) { m_advertise_exit_node = on; }
    bool get_advertise_exit_node() const { return m_advertise_exit_node; }
    void set_exit_node(std::string_view n) { m_exit_node = std::string(n); }
    std::string_view get_exit_node() const { return m_exit_node; }
    // Runtimes of this daemon (a resolver with --health) whose address the node offers the network as a route while
    // each says it is up, so several nodes offering one address make it an anycast address (--anycast).
    void set_anycast(std::string_view n) { m_anycast = std::string(n); }
    std::string_view get_anycast() const { return m_anycast; }
    // With an exit node in use, the network the machine stands in is still reached directly (--exit-node-lan).
    void set_exit_node_lan(bool on) { m_exit_node_lan = on; }
    bool get_exit_node_lan() const { return m_exit_node_lan; }
    // A node writes down who it spoke with over the network, a line a minute for each (--flow-logs).
    void set_flow_logs(bool on) { m_flow_logs = on; }
    // A node's WireGuard the kernel's interface rather than this process's own (--kernel-wireguard).
    void set_kernel_wireguard(bool on) { m_kernel_wireguard = on; }
    bool get_kernel_wireguard() const { return m_kernel_wireguard; }
    bool get_flow_logs() const { return m_flow_logs; }
    // A node that leaves the system's DNS as it is (--no-dns): its stub answers on its mesh addresses all the same.
    void set_no_dns(bool on) { m_no_dns = on; }
    bool get_no_dns() const { return m_no_dns; }
    // The UDP port a coordination answers STUN on (--stun), 0 for none; -1 until given, the default's.
    void set_stun(int32_t p) { m_stun = p; }
    int32_t get_stun() const { return m_stun; }

    std::string config_refusal() const override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool setup(event_loop& loop) override;
    void teardown(event_loop& loop) override;
    void on_loop_turn() override;
    bool runs_drained() override;
    size_t get_connection_count() const override;
    std::string stats_lines() const override;
    void on_shard_note(std::string_view payload) override;
    void listen_addresses(std::vector<std::string>& out) const override;
    uint16_t effective_port() const override;
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;
    request_sink* as_request_sink() override { return sink_or(this); }

private:
    mode m_mode{mode::control};
    std::string m_to;
    std::string m_join;
    std::string m_idp;
    std::string m_idp_audience;
    std::string m_prefixes;
    uint64_t m_key_expiry{socketley::mesh::default_key_expiry_s};
    bool m_device_approval{false};
    std::string m_hostname;
    std::string m_interface;
    uint32_t m_mtu{socketley::mesh::default_mtu};
    std::string m_tags;
    std::string m_hub;
    std::string m_acl;
    std::string m_notify_targets;
    std::string m_forward;
    std::string m_dns;
    int32_t m_stun{-1};
    bool m_no_dns{false};
    std::string m_advertise_routes;
    bool m_accept_routes{false};
    bool m_no_snat{false};
    bool m_advertise_exit_node{false};
    std::string m_exit_node;
    bool m_exit_node_lan{false};
    bool m_flow_logs{false};
    bool m_kernel_wireguard{false};
    std::string m_anycast;
    std::string m_region;
    std::string m_udp_relay;

    socketley::run_holder<socketley::mesh::mesh_run> m_runs;
};
