#include "mesh_instance.h"
#include "../../shared/net/bind_address.h"

#include "mesh_control.h"
#include "mesh_node.h"
#include "mesh_relay.h"
#include "mesh_registry.h"
#include "../../shared/dns/forward.h"

#include <charconv>
#include "../../shared/net/peer_address.h"
#include "../../shared/net/wg_config.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"

mesh_instance::mesh_instance(std::string_view name) : runtime_instance(runtime_mesh, name) {}

mesh_instance::~mesh_instance() = default;

std::string mesh_instance::interface_name() const
{
    if (!m_interface.empty())
        return m_interface;
    // An interface's name has room for 15 bytes.
    return ("sl-" + std::string(get_name())).substr(0, 15);
}

namespace
{

bool tags_ok(std::string_view tags)
{
    std::string_view list = tags;
    while (!list.empty())
    {
        const std::string_view t = socketley::trim_blanks(socketley::take_item(list));
        if (!t.starts_with("tag:") || t.size() < 5)
            return false;
    }
    return true;
}

}   // namespace

std::string_view mesh_instance::joins_to() const
{
    if (!m_to.empty() || m_mode == mode::control)
        return m_to;
    const char* e = socketley::settings::text("SOCKETLEY_MESH_TO");
    return e ? std::string_view(e) : std::string_view();
}

std::string_view mesh_instance::joins_with() const
{
    if (!m_join.empty() || m_mode == mode::control)
        return m_join;
    const char* e = socketley::settings::text("SOCKETLEY_MESH_JOIN");
    return e ? std::string_view(e) : std::string_view();
}

bool mesh_instance::udp_range(std::string_view text, uint16_t& first, uint16_t& last)
{
    const size_t dash = text.find('-');
    uint32_t a = 0, b = 0;
    if (dash == std::string_view::npos)
        return false;
    const std::string_view x = text.substr(0, dash), y = text.substr(dash + 1);
    if (x.empty() || y.empty() || std::from_chars(x.data(), x.data() + x.size(), a).ptr != x.data() + x.size() ||
        std::from_chars(y.data(), y.data() + y.size(), b).ptr != y.data() + y.size() || a < 1024 || b > 65535 || b <= a)
        return false;
    first = static_cast<uint16_t>(a);
    last = static_cast<uint16_t>(b);
    return true;
}

std::string mesh_instance::config_refusal() const
{
    if (m_mode != mode::relay && !m_region.empty())
        return "mesh: --region is a relay's (--mode relay)\n";
    if (m_mode != mode::relay && !m_udp_relay.empty())
        return "mesh: --udp-relay is a relay's (--mode relay)\n";
    if (m_mode != mode::relay && get_shards() > 1)
        return "mesh: --shards is a relay's (--mode relay): a coordination's registry has one writer and its links must "
               "reach the process that changes it, and a node's interface has one owner\n";
    if (m_mode != mode::relay && get_tls())
        return "mesh: --tls is a relay's (--mode relay); a coordination stands behind an entrance that ends TLS (a proxy "
               "with --tls, its --domain naming it)\n";
    if (m_mode != mode::control && !m_forward.empty())
        return "mesh: --forward is a coordination's, which tells its nodes where names go (--mode control)\n";
    if (!m_forward.empty())
    {
        std::vector<socketley::dns::forward_rule> rules;
        std::string why;
        if (!socketley::dns::parse_forward(m_forward, 53, rules, why))
            return "mesh: " + why + "\n";
    }
    uint16_t udp_first = 0, udp_last = 0;
    if (!m_udp_relay.empty() && !udp_range(m_udp_relay, udp_first, udp_last))
        return "mesh: --udp-relay takes the UDP ports sessions are given on as <first>-<last>, from 1024, two ports a "
               "session, such as 41700-41899\n";
    if (m_mode == mode::relay)
    {
        if (!get_port())
            return "mesh: a relay needs -p, the port nodes reach it on\n";
        if (get_domains().empty() && get_bind_address().empty())
            return "mesh: a relay needs --domain, its name at the entrance, or --bind, the address nodes reach it at\n";
        if (!joins_to().starts_with("https://") && !joins_to().starts_with("http://"))
            return "mesh: a relay needs --to, the coordination's address\n";
        std::string control;
        if (joins_with().empty() &&
            !(socketley::read_file(socketley::mesh::state_dir(get_name()) + "/control", control, {.missing_ok = true},
                                   nullptr) &&
              !control.empty()))
            return "mesh: a relay that has not joined needs --join, a key `socketley <mesh> key create` printed\n";
        if (!m_interface.empty() || !m_tags.empty() || !m_hub.empty() || m_mtu != socketley::mesh::default_mtu || m_no_dns ||
            !m_advertise_routes.empty() || m_accept_routes || m_no_snat || m_advertise_exit_node || !m_exit_node.empty() ||
            m_exit_node_lan || m_flow_logs || m_kernel_wireguard || !m_anycast.empty() ||
            !m_idp.empty() || !m_idp_audience.empty() || !m_prefixes.empty() || m_device_approval ||
            m_key_expiry != socketley::mesh::default_key_expiry_s || !m_acl.empty() || m_stun >= 0 || !m_notify_targets.empty())
            return "mesh: a relay takes --to, --join, --region, --hostname, -p, --domain or --bind, --udp-relay, --shards and "
                   "--tls with --cert and --key; the other flags are a coordination's or a node's\n";
        if (get_tls() && (get_cert_path().empty() || get_key_path().empty()))
            return "mesh: a relay's --tls needs --cert and --key, the certificate it presents under its --domain\n";
        if (!m_region.empty() && socketley::mesh::label_of(m_region) != m_region)
            return "mesh: --region is lower-case letters, digits and -, such as fra\n";
        return {};
    }
    if (m_mode == mode::control)
    {
        if (!get_port())
            return "mesh: a coordination needs -p, the port nodes reach it on behind the entrance\n";
        // A coordination with --to joins that network as another of its coordinations.
        if (!m_to.empty())
        {
            if (!m_to.starts_with("https://") && !m_to.starts_with("http://"))
                return "mesh: --to takes the address of the coordination to join, https:// or http://\n";
            const std::string_view bind = get_bind_address();
            if (get_domains().empty() && (socketley::net::bind_every(bind) || socketley::net::bind_loopback(bind)))
                return "mesh: a coordination that joins another needs --domain or --bind, the address the others reach "
                       "it at\n";
            if (!m_prefixes.empty())
                return "mesh: a coordination that joins another takes that network's ranges, and no --prefixes\n";
            std::string key;
            if (m_join.empty() && !socketley::read_file(socketley::mesh::state_dir(get_name()) + "/control.key", key,
                                                        {.missing_ok = true}, nullptr))
                return "mesh: a coordination joins another with --join, a key `key create --control` printed there\n";
        }
        else if (!m_join.empty())
            return "mesh: --join at a coordination goes with --to, the coordination to join\n";
        if (!m_dns.empty() && (m_dns.size() > 64 || m_dns.find_first_of(" /\\:,") != std::string::npos))
            return "mesh: --dns takes the name of a dns runtime of this daemon\n";
        if (!m_hostname.empty() || !m_interface.empty() || !m_tags.empty() ||
            !m_hub.empty() || m_mtu != socketley::mesh::default_mtu || m_no_dns || !m_advertise_routes.empty() ||
            m_accept_routes || m_no_snat || m_advertise_exit_node || !m_exit_node.empty() || m_exit_node_lan || m_flow_logs ||
            m_kernel_wireguard ||
            !m_anycast.empty())
            return "mesh: --hostname, --interface, --mtu, --tags, --hub, --no-dns, --advertise-routes, "
                   "--accept-routes, --no-snat, --advertise-exit-node, --exit-node, --kernel-wireguard and --anycast are a node's; this "
                   "is a "
                   "coordination (--mode node for one)\n";
        if (!m_prefixes.empty())
        {
            socketley::mesh::registry r;
            std::string why;
            if (!r.create(m_prefixes, why))
                return "mesh: " + why + "\n";
        }
        return {};
    }
    if (!m_dns.empty())
        return "mesh: --dns names a coordination's dns runtime; this is a node (--mode control for one)\n";
    if (!get_domains().empty() || !m_idp.empty() || !m_idp_audience.empty() || !m_prefixes.empty() ||
        m_device_approval || m_key_expiry != socketley::mesh::default_key_expiry_s || !m_acl.empty() || m_stun >= 0 ||
        !m_notify_targets.empty())
        return "mesh: --domain, --idp, --idp-audience, --prefixes, --device-approval, --key-expiry, --acl, --stun and "
               "--notify-targets are a coordination's; this is a node (--mode control for one)\n";
    if (!get_bind_address().empty())
        return "mesh: a node takes no --bind; its WireGuard port is on every address of the machine\n";
    if (!get_congestion().empty())
        return "mesh: a node takes no --congestion; it accepts no TCP connections, and its link is the "
               "coordination's to tune\n";
    if (!joins_to().starts_with("https://") && !joins_to().starts_with("http://"))
        return "mesh: a node needs --to, the coordination's address (or SOCKETLEY_MESH_TO in the daemon's environment)\n";
    std::string control;
    if (joins_with().empty() &&
        !(socketley::read_file(socketley::mesh::state_dir(get_name()) + "/control", control, {.missing_ok = true},
                               nullptr) &&
          !control.empty()))
        return "mesh: a node that has not joined needs --join, the token `socketley mesh join` asked for or a key "
               "`socketley <mesh> key create` printed\n";
    if (m_interface.size() > 15 || (!m_interface.empty() && m_interface.find_first_of("/ \t") != std::string::npos))
        return "mesh: --interface is a name of at most 15 bytes, without / or blanks\n";
    if (m_mtu < 1280 || m_mtu > 65535)
        return "mesh: --mtu is from 1280, which every IPv6 path carries, to 65535\n";
    if (!m_tags.empty() && !tags_ok(m_tags))
        return "mesh: --tags takes tag:<name>, a comma between each\n";
    if (!m_advertise_routes.empty())
    {
        std::vector<socketley::ip_block> routes;
        std::string bad;
        if (!socketley::ip_block::parse_list(m_advertise_routes, routes, bad) || routes.empty() || routes.size() > 32)
            return "mesh: --advertise-routes takes prefixes such as 192.168.10.0/24, a comma between each, at most 32\n";
        for (const socketley::ip_block& r : routes)
            if (r.bits == 0)
                return "mesh: --advertise-routes takes no default route; a node that carries everything is an exit node\n";
    }
    for (std::string_view list = m_anycast; !list.empty();)
        if (const std::string_view r = socketley::trim_blanks(socketley::take_item(list)); r.empty() || r.size() > 64 ||
                                                                    r.find_first_of(" /\\:") != std::string_view::npos)
            return "mesh: --anycast takes the names of runtimes of this daemon, a comma between each\n";
    if (m_no_snat && m_advertise_routes.empty())
        return "mesh: --no-snat is a router's, which --advertise-routes makes this node\n";
    if (m_no_snat && m_advertise_exit_node)
        return "mesh: --no-snat and --advertise-exit-node do not go together; an exit node gives what it carries its "
               "own address, or no answer finds the way back\n";
    if (m_advertise_exit_node && !m_exit_node.empty())
        return "mesh: --advertise-exit-node and --exit-node do not go together; a node that carries everything sends "
               "its own through no other\n";
    if (!m_exit_node.empty() && m_exit_node != "none")
    {
        size_t names = 0;
        for (std::string_view list = m_exit_node; !list.empty(); ++names)
            if (const std::string_view n = socketley::trim_blanks(socketley::take_item(list));
                n.empty() || socketley::mesh::label_of(n) != n || names >= 4)
                return "mesh: --exit-node takes a node's name in the network, as socketley <mesh> peers lists it, or "
                       "up to four, a comma between each, the nearest of which is used\n";
    }
    if (!m_hub.empty() && !socketley::wg::is_endpoint(m_hub))
        return "mesh: --hub takes the host:port static members reach this node at\n";
    return {};
}

void mesh_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner.
}

bool mesh_instance::setup(event_loop& loop)
{
    std::unique_ptr<socketley::mesh::mesh_run> run;
    if (m_mode == mode::control)
        run = std::make_unique<socketley::mesh::control_run>(*this, loop);
    else if (m_mode == mode::relay)
        run = std::make_unique<socketley::mesh::relay_run>(*this, loop);
    else
        run = std::make_unique<socketley::mesh::node_run>(*this, loop);
    return m_runs.setup("mesh", get_name(), std::move(run));
}

void mesh_instance::teardown(event_loop&)
{
    m_runs.teardown();
}

bool mesh_instance::runs_drained()
{
    return m_runs.drained();
}

void mesh_instance::on_loop_turn()
{
    m_runs.on_loop_turn();
}

size_t mesh_instance::get_connection_count() const
{
    return m_runs ? m_runs->conn_count() : 0;
}

std::string mesh_instance::stats_lines() const
{
    return m_runs ? m_runs->stats() : std::string();
}

void mesh_instance::listen_addresses(std::vector<std::string>& out) const
{
    if (m_mode != mode::node && get_port())
        out.push_back("tcp:" + std::to_string(get_port()));
    else if (m_mode == mode::node)
        out.push_back("udp:" + std::to_string(effective_port()));
}

uint16_t mesh_instance::effective_port() const
{
    if (m_mode == mode::node)
        return get_port() ? get_port() : socketley::mesh::default_wg_port;
    return get_port();
}

void mesh_instance::on_shard_note(std::string_view payload)
{
    if (auto* run = m_runs.get())
        run->shard_note(payload);
}

bool mesh_instance::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    // Only what the daemon's mesh verbs send; any other runtime's request is no call this runtime takes.
    auto* run = m_runs.get();
    if (!run || !payload.starts_with(socketley::mesh::call_marker))
        return false;
    run->call(ticket, payload.substr(socketley::mesh::call_marker.size()));
    return true;
}
