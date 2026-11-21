#include "mesh_instance.h"

#include "mesh_control.h"
#include "mesh_node.h"
#include "mesh_registry.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/wg_config.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/logging.h"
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

std::string mesh_instance::config_refusal() const
{
    if (m_mode == mode::control)
    {
        if (!get_port())
            return "mesh: a coordination needs -p, the port nodes reach it on behind the entrance\n";
        if (!m_to.empty() || !m_join.empty() || !m_hostname.empty() || !m_interface.empty() || !m_tags.empty() ||
            !m_hub.empty() || m_mtu != socketley::mesh::default_mtu)
            return "mesh: --to, --join, --hostname, --interface, --mtu, --tags and --hub are a node's; this is a "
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
    if (!get_domains().empty() || !m_idp.empty() || !m_idp_audience.empty() || !m_prefixes.empty() ||
        m_device_approval || m_key_expiry != socketley::mesh::default_key_expiry_s)
        return "mesh: --domain, --idp, --idp-audience, --prefixes, --device-approval and --key-expiry are a "
               "coordination's; this is a node (--mode control for one)\n";
    if (!get_bind_address().empty())
        return "mesh: a node takes no --bind; its WireGuard port is on every address of the machine\n";
    if (!get_congestion().empty())
        return "mesh: a node takes no --congestion; it accepts no TCP connections, and its link is the "
               "coordination's to tune\n";
    if (!m_to.starts_with("https://") && !m_to.starts_with("http://"))
        return "mesh: a node needs --to, the coordination's address\n";
    std::string control;
    if (m_join.empty() &&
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
    else
        run = std::make_unique<socketley::mesh::node_run>(*this, loop);
    std::string why;
    if (!run->start(why))
    {
        LOG_ERROR(("mesh " + std::string(get_name()) + ": " + why).c_str());
        m_graveyard.retire(std::move(run));
        return false;
    }
    m_run = std::move(run);
    return true;
}

void mesh_instance::teardown(event_loop&)
{
    m_graveyard.retire(std::move(m_run));
}

bool mesh_instance::runs_drained()
{
    return m_graveyard.drain();
}

void mesh_instance::on_loop_turn()
{
    m_graveyard.reap();
    if (m_run)
        m_run->on_loop_turn();
}

size_t mesh_instance::get_connection_count() const
{
    return m_run ? m_run->conn_count() : 0;
}

std::string mesh_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

void mesh_instance::listen_addresses(std::vector<std::string>& out) const
{
    if (m_mode == mode::control && get_port())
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

bool mesh_instance::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    // Only what the daemon's mesh verbs send; any other runtime's request is no call this runtime takes.
    if (!m_run || !payload.starts_with(socketley::mesh::call_marker))
        return false;
    m_run->call(ticket, payload.substr(socketley::mesh::call_marker.size()));
    return true;
}
