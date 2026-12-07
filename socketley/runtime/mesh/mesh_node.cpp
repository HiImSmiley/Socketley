#include "mesh_node.h"
#include "mesh_instance.h"
#include "mesh_join.h"
#include "mesh_lua.h"
#include "mesh_registry.h"

#include <algorithm>
#include <sys/wait.h>
#include <filesystem>
#include <cerrno>
#include <chrono>
#include <charconv>
#include <cstring>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "../../shared/crypto/key_file.h"
#include "../../shared/crypto/nacl_box.h"
#include "../../shared/net/conntrack.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/stun_codec.h"
#include "../../shared/net/rtnl.h"
#include "../../shared/util/capabilities.h"
#include "../../shared/util/settings.h"

#include <linux/capability.h>
#include <linux/rtnetlink.h>
#include "../../shared/persist/private_dir.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/version.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::mesh
{

namespace
{

constexpr size_t shim_buf = 2048;

int64_t mono_us()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}
// How often the device is read for its peers' handshakes and bytes, and the machine's addresses for its endpoints.
constexpr int64_t read_every_s = 2;
constexpr int64_t report_every_s = 30;

// An FNV-1a of the runtime's name, for the routing table and rule priority it owns.
uint32_t name_hash(std::string_view s)
{
    uint32_t h = 2166136261u;
    for (const char c : s)
    {
        h ^= static_cast<uint8_t>(c);
        h *= 16777619u;
    }
    return h;
}

sockaddr_storage loopback(uint16_t port)
{
    sockaddr_storage s{};
    auto& in = reinterpret_cast<sockaddr_in&>(s);
    in.sin_family = AF_INET;
    in.sin_port = htons(port);
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return s;
}

std::string endpoint_text(const sockaddr_storage& e)
{
    char buf[INET6_ADDRSTRLEN];
    if (e.ss_family == AF_INET)
    {
        const auto& in = reinterpret_cast<const sockaddr_in&>(e);
        ::inet_ntop(AF_INET, &in.sin_addr, buf, sizeof buf);
        return std::string(buf) + ":" + std::to_string(ntohs(in.sin_port));
    }
    if (e.ss_family == AF_INET6)
    {
        const auto& in = reinterpret_cast<const sockaddr_in6&>(e);
        ::inet_ntop(AF_INET6, &in.sin6_addr, buf, sizeof buf);
        return "[" + std::string(buf) + "]:" + std::to_string(ntohs(in.sin6_port));
    }
    return "-";
}

// host:port with a literal address, an IPv6 one in brackets.
bool literal(std::string_view hp, sockaddr_storage& out)
{
    const size_t colon = hp.rfind(':');
    if (colon == std::string_view::npos)
        return false;
    uint32_t port = 0;
    const std::string_view p = hp.substr(colon + 1);
    if (std::from_chars(p.data(), p.data() + p.size(), port).ec != std::errc{} || port == 0 || port > 65535)
        return false;
    std::string host(hp.substr(0, colon));
    if (host.size() > 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    endpoint ep;
    if (!literal_endpoint(host, static_cast<uint16_t>(port), ep))
        return false;
    out = ep.addr;
    return true;
}

}   // namespace

node_run::node_run(mesh_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_route(loop, this), m_generic(loop, this), m_watch(loop, this), m_flows(loop, this), m_netfilter(loop, this),
      m_raw(loop, this), m_probe(loop, this), m_udp(loop, *this), m_dns(loop, m_udp, this), m_io(loop, this), m_portmap(m_udp, &loop, &m_io, &m_resolver)
{
}

node_run::~node_run()
{
    m_loop.deregister_owner(this);
}

void node_run::flow_ended(const netlink::header& h)
{
    ct::flow f;
    if (!ct::parse_destroy(h, f) || !m_self.v4.family)
        return;
    // Only what this node began towards the network or took from it: one end is this node's own mesh address.
    const auto mine = [&](const ip_block& a) {
        const ip_block& self = a.family == AF_INET ? m_self.v4 : m_self.v6;
        return self.family == a.family && std::memcmp(self.addr, a.addr, a.family == AF_INET ? 4 : 16) == 0;
    };
    const bool out = mine(f.src), in = mine(f.dst);
    if (out == in)
        return;
    const ip_block& other = out ? f.dst : f.src;
    std::string who = block_text(other, false);
    for (const peer_info& p : m_map.peers)
        for (const ip_block* a : {&p.v4, &p.v6})
            if (a->family == other.family && std::memcmp(a->addr, other.addr, other.family == AF_INET ? 4 : 16) == 0)
                who = p.name;
    const std::string proto = f.proto == 6 ? "tcp" : f.proto == 17 ? "udp" : f.proto == 1 || f.proto == 58 ? "icmp" : std::to_string(f.proto);
    // By peer, direction, protocol and the port asked for; at most a few thousand of them a period.
    const std::string key = who + "\t" + (out ? "out" : "in") + "\t" + proto + "\t" + std::to_string(f.dport);
    if (m_flow_sums.size() >= 4096 && !m_flow_sums.contains(key))
        return;
    flow_sum& s = m_flow_sums[key];
    ++s.connections;
    s.sent += out ? f.bytes_out : f.bytes_in;
    s.received += out ? f.bytes_in : f.bytes_out;
    ++m_flows_seen;
}

void node_run::say_flows(int64_t now)
{
    m_flows_said = now;
    for (const auto& [key, s] : m_flow_sums)
    {
        std::string_view rest = key;
        std::string_view parts[4];
        for (auto& p : parts)
        {
            const size_t tab = rest.find('\t');
            p = rest.substr(0, tab);
            rest.remove_prefix(tab == std::string_view::npos ? rest.size() : tab + 1);
        }
        // One line each, in the log a metrics runtime keeps beside every other runtime's.
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": flow {\"peer\":\"" + std::string(parts[0]) + "\",\"direction\":\"" +
                  std::string(parts[1]) + "\",\"proto\":\"" + std::string(parts[2]) + "\",\"port\":" + std::string(parts[3]) +
                  ",\"connections\":" + std::to_string(s.connections) + ",\"bytes_sent\":" + std::to_string(s.sent) +
                  ",\"bytes_received\":" + std::to_string(s.received) + ",\"seconds\":" + std::to_string(m_flow_period_s) + "}").c_str());
    }
    m_flow_sums.clear();
}

void node_run::rekey()
{
    // A new WireGuard key in place of the one that is about to end: kept first, then set on the interface, then said
    // to the coordination with a new link, which gives it to the peers for the old one.
    m_rekey_at = 0;
    const std::string path = m_dir + "/node.key";
    noise::keypair fresh;
    std::string why;
    if (::rename(path.c_str(), (path + ".old").c_str()) != 0 || !load_pair(path, "the node's WireGuard key", fresh, why))
    {
        if (::rename((path + ".old").c_str(), path.c_str()) != 0) {}
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no new key could be made before this one ends: " +
                  (why.empty() ? std::string(std::strerror(errno)) : why)).c_str());
        return;
    }
    ::unlink((path + ".old").c_str());
    m_node = fresh;
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a new WireGuard key, before the old one ends").c_str());
    reconcile();
    // Said at once, with no wait before the link is made again.
    m_redial_now = true;
    if (m_dial)
        m_dial->close();
}

bool node_run::save_control(std::string& why)
{
    return save_pin(m_dir, m_pin, why);
}

bool node_run::start(std::string& why)
{
    m_loop.register_owner(this);
    caps::mesh_caps_into_effect();
    if (!caps::in_effect(CAP_NET_ADMIN))
    {
        why = "a mesh node needs CAP_NET_ADMIN for its interface, routes and rules, and CAP_NET_RAW for direct ways: run "
              "the daemon as the packaged service, as root, or from a binary given `setcap cap_net_admin,cap_net_raw,cap_setpcap+p`";
        return false;
    }
    m_dir = state_dir(m_owner.get_name());
    if (!private_dir(m_dir, false))
    {
        why = m_dir + " is not a directory of this user's alone";
        return false;
    }
    if (!load_pair(m_dir + "/machine.key", "the node's machine key", m_machine, why) ||
        !load_pair(m_dir + "/node.key", "the node's WireGuard key", m_node, why))
        return false;
    m_ifname = m_owner.interface_name();
    m_port = m_owner.get_port() ? m_owner.get_port() : default_wg_port;
    const uint32_t h = name_hash(m_ifname);
    m_table = 0x5300 + (h & 0xff);
    m_priority = 5300 + (h % 100);

    // A node that joined before dials the coordination it pinned then; one that has not, the one its credential names.
    if (!load_pin(m_dir, m_owner.joins_with(), m_owner.joins_to(), m_pin, why))
        return false;

    // The network as it was when this node last heard of it, so a worker that comes back adopts the interface with the
    // same peers before the coordination answers, and a node starts without it.
    std::string saved;
    if (read_file(m_dir + "/welcome", saved, {.missing_ok = true}, nullptr) && !saved.empty() && decode(saved, m_self) &&
        read_file(m_dir + "/netmap", saved, {.missing_ok = true}, nullptr) && !saved.empty() && decode(saved, m_map))
    {
        m_have_map = true;
        write_whois();
    }
    else
        m_self = welcome{};

    if (!m_route.open(NETLINK_ROUTE, why) || !m_generic.open(NETLINK_GENERIC, why) ||
        !m_netfilter.open(NETLINK_NETFILTER, why))
        return false;
    // Without the watch the endpoints still go every 30 s; with it, as soon as an address comes or goes.
    std::string no_watch;
    if (m_watch.open(NETLINK_ROUTE, no_watch) && m_watch.subscribe(RTNLGRP_LINK, no_watch) &&
        m_watch.subscribe(RTNLGRP_IPV4_IFADDR, no_watch) && m_watch.subscribe(RTNLGRP_IPV6_IFADDR, no_watch))
        m_watch.notified = [this](const netlink::header& h) {
            if (h.type == RTM_NEWADDR || h.type == RTM_DELADDR || h.type == RTM_NEWLINK || h.type == RTM_DELLINK)
                m_addresses_changed = true;
        };
    m_table_name = "socketley_mesh_" + std::string(m_owner.get_name());
    if (m_owner.get_flow_logs())
    {
        // The kernel counts a connection's bytes only where it is told to; set, and left set as forwarding is.
        if (const int fd = ::open("/proc/sys/net/netfilter/nf_conntrack_acct", O_WRONLY | O_CLOEXEC); fd >= 0)
        {
            if (::write(fd, "1", 1) != 1) {}
            ::close(fd);
        }
        std::string no_flows;
        if (m_flows.open(NETLINK_NETFILTER, no_flows) && m_flows.subscribe(ct::destroy_group(), no_flows))
            m_flows.notified = [this](const netlink::header& h) { flow_ended(h); };
        else
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": --flow-logs: the kernel's connection events are not " +
                      "to be had: " + no_flows).c_str());
        if (const auto v = settings::number<uint32_t>("SOCKETLEY_MESH_FLOW_S"))
            m_flow_period_s = *v;
        // A table that filters nothing and asks for the connection state, so the kernel tracks what the interface
        // carries also where no policy asks already.
        size_t track_ack = 0;
        m_netfilter.ask_batch(nft::replace_tracking(m_table_name + "_flows", m_ifname, track_ack), track_ack,
                              [this](int err, const std::string& text) {
                                  if (err < 0)
                                      LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": --flow-logs: connections " +
                                                "are not tracked, so none is logged: " + std::strerror(-err) +
                                                (text.empty() ? std::string() : " (" + text + ")")).c_str());
                              });
        m_flows_said = wall::now_sec();
    }
    m_dial = std::make_unique<net::upgrade_dial>(m_loop, this, m_owner, *this);
    if (!m_dial->target(m_pin.to, why))
        return false;
    // What it offers to route, read once: an edit of it takes a restart.
    std::string bad;
    if (!m_owner.get_advertise_routes().empty())
        ip_block::parse_list(m_owner.get_advertise_routes(), m_advertised, bad);
    // An exit node offers everything, which the coordination knows as its two widest prefixes.
    if (m_owner.get_advertise_exit_node())
        for (const char* all : {"0.0.0.0/0", "::/0"})
            if (ip_block b; ip_block::parse(all, b))
                m_advertised.push_back(b);
    if (!m_owner.get_hub().empty() || !m_advertised.empty())
        set_forwarding();
    // What this node itself sends to peers' addresses carries the table's number as its mark, as its WireGuard
    // packets do, so a rule for everything else leaves them their way.
    m_raw.set_mark(m_table);
    m_dns.learned = [this](const ip_block& a) {
        const std::string text = block_text(a);
        if (m_app_found.size() < 256 && std::find(m_app_told.begin(), m_app_told.end(), text) == m_app_told.end())
        {
            m_app_told.push_back(text);
            m_app_found.push_back(a);
        }
    };
    // A disco key of this start only, so one stolen from an earlier run steers no path.
    if (!noise::generate(m_disco))
    {
        why = "no disco key could be made";
        return false;
    }
    std::string no_disco;
    const auto heard = [this](const sockaddr_storage& from, std::string_view packet) {
        if (stun::looks_like_stun({reinterpret_cast<const uint8_t*>(packet.data()), packet.size()}))
            on_stun(from, packet);
        else if (packet.starts_with(disco::magic))
            on_disco(&from, packet);
    };
    // WireGuard of this process unless --kernel-wireguard asks for the kernel's, or the machine has no TUN to give it.
    const bool tun = ::access("/dev/net/tun", R_OK | W_OK) == 0;
    if (!tun && !m_owner.get_kernel_wireguard())
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": no /dev/net/tun here, so the kernel's WireGuard carries this "
                  "node (as --kernel-wireguard would)").c_str());
    if (tun && !m_owner.get_kernel_wireguard())
    {
        m_user = std::make_unique<user_path>(m_loop, this);
        // The port may be held by this node's kernel WireGuard of an earlier start, which the first pass takes
        // away; the socket is opened again after it.
        std::string busy;
        if (!m_user->open(m_port, m_table, busy))
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": socketley's WireGuard: " + busy +
                      "; opened again once the interface of the name is gone").c_str());
        m_user->foreign = heard;
        m_disco_ok = true;
    }
    else if ((m_disco_ok = m_raw.open(m_port, disco::magic, no_disco)))
        m_raw.got = heard;
    else
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no direct ways are looked for, every peer is reached "
                  "through the relay: " + no_disco).c_str());
    // The router is asked for a way in to the WireGuard port; what it maps is one more endpoint peers are told.
    std::string no_map;
    m_portmap.changed = [this] {
        m_addresses_changed = true;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": port mapping: " + m_portmap.text()).c_str());
    };
    if (m_disco_ok && !m_portmap.start(m_port, no_map)) {}
    reconcile();
    dial();
    arm_tick();
    return true;
}

void node_run::set_forwarding()
{
    // A hub forwards its members' packets and a router those for the prefixes behind it; set and left set, since other
    // software may want it too.
    for (const char* path : {"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"})
    {
        const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
        const bool ok = fd >= 0 && ::write(fd, "1", 1) == 1;
        if (fd >= 0)
            ::close(fd);
        if (!ok)
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": a hub or router forwards, and " + path + " could not be set: " +
                      std::strerror(errno)).c_str());
    }
}

void node_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    // Its interface goes with it, and so does what said whose its addresses are.
    ::unlink((m_dir + "/whois").c_str());
    for (const verb_ping& vp : m_verb_pings)
        answer(vp.ticket, false, "the node stopped\n");
    m_verb_pings.clear();
    if (m_dial)
        m_dial->stop();
    for (auto& [id, r] : m_relays)
        r->dial->stop();
    for (auto& [id, s] : m_shims)
        m_udp.retire(std::move(s.io));
    m_shims.clear();
    m_dns.stop();
    m_portmap.close();
    if (m_user)
        m_user->close();
    m_watch.close();
    m_flows.close();
    m_resolvectl_queue.clear();
    if (m_child)
        m_child->stop(0);
    m_raw.close();
    m_probe.close();
    // The filter table goes with the node; the channel closes once the kernel has answered.
    if (m_netfilter.is_open())
    {
        if (m_nat_set)
        {
            size_t nat_ack = 0;
            m_netfilter.ask_batch(nft::delete_table(m_table_name + "_nat", nat_ack), nat_ack, nullptr);
        }
        if (m_owner.get_flow_logs())
        {
            size_t track_ack = 0;
            m_netfilter.ask_batch(nft::delete_table(m_table_name + "_flows", track_ack), track_ack, nullptr);
        }
        if (m_probe_open)
        {
            size_t pin_ack = 0;
            m_netfilter.ask_batch(nft::delete_table(m_table_name + "_pins", pin_ack), pin_ack, nullptr);
        }
        size_t ack = 0;
        std::vector<netlink::message> parts = nft::delete_table(m_table_name, ack);
        m_netfilter.ask_batch(std::move(parts), ack, [this](int, const std::string&) { m_netfilter.close(); });
    }
    // What this node made in the kernel goes with it: the interface, and with it its addresses and routes; the rules
    // are taken away one by one.
    if (m_ifindex && m_route.is_open())
    {
        m_deleting = true;
        for (const ip_block& p : {m_self.prefix4, m_self.prefix6})
            if (p.family)
                m_route.ask(rtnl::del_rule(m_table, m_priority, p), nullptr, nullptr);
        for (const ip_block& r : m_routes_now)
            m_route.ask(rtnl::del_rule(m_table, m_priority, r), nullptr, nullptr);
        if (m_exit_on)
            exit_rules(false);
        m_route.ask(rtnl::del_link(m_ifindex), nullptr, [this](int, const std::string&) {
            m_deleting = false;
            m_route.close();
            m_generic.close();
        });
        return;
    }
    m_route.close();
    m_generic.close();
}

bool node_run::drained() const
{
    for (const auto& c : m_children_done)
        if (!c->done())
            return false;
    return (!m_user || m_user->drained()) && m_portmap.released() && m_loop.owner_drained(this) && m_udp.drained() && !m_deleting && m_raw.drained() && m_probe.drained() &&
           m_netfilter.drained() && (!m_child || m_child->done()) && m_watch.drained() && m_flows.drained();
}

void node_run::on_loop_turn()
{
    if (m_dial)
        m_dial->on_loop_turn();
    flush();
    for (auto& [id, r] : m_relays)
    {
        r->dial->on_loop_turn();
        relay_flush(*r);
    }
}

void node_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        tick();
        return;
    }
    if ((m_user && m_user->on_cqe(req, cqe)) || m_route.on_cqe(req, cqe) || m_generic.on_cqe(req, cqe) || m_netfilter.on_cqe(req, cqe) || m_raw.on_cqe(req, cqe) || m_probe.on_cqe(req, cqe) ||
        m_watch.on_cqe(req, cqe) || m_flows.on_cqe(req, cqe))
        return;
    if (m_udp.on_cqe(req, cqe->res, m_stopped))
        return;
    if (m_dns.on_cqe(req, cqe))
        return;
    if (m_dial && m_dial->on_cqe(req, cqe))
        return;
    for (auto& [id, r] : m_relays)
        if (r->dial->on_cqe(req, cqe))
            return;
    // Last, since a link's own connect is of a type file I/O knows too.
    if (file_io::owns_type(req->type))
        m_io.on_cqe(cqe);
}

void node_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void node_run::tick()
{
    if (m_user)
        m_user->tick(wall::now_ms());
    if (m_stopped)
        return;
    const int64_t now = wall::now_sec();
    if (m_link)
    {
        if (now - m_link->last_heard > silent_limit_s)
            m_dial->close();
        else if (now - m_link->last_ping >= ping_every_s)
        {
            m_link->last_ping = now;
            m_link->ping();
        }
    }
    else if (m_dial && m_dial->idle() && wall::now_ms() >= m_next_dial_ms)
        dial();
    if (!m_owner.get_anycast().empty() || !m_anycast_up.empty())
        look_anycast(now);
    if (!m_passing && !m_reading && m_ifindex && now - m_last_read >= read_every_s)
        read_device();
    if (m_state == state::running && m_disco_ok && m_self.stun && now - m_stun_asked >= 25)
        ask_stun();
    if (m_state == state::running && (m_addresses_changed || now - m_last_report >= report_every_s))
    {
        m_addresses_changed = false;
        report_endpoints();
    }
    if (m_state == state::running && m_disco_ok)
        disco_tick();
    if (!m_looking && m_netfilter.is_open() && now - m_last_firewall_look >= 60)
        look_for_firewalls();
    // A pass whose step the kernel never answered would hold the interface as it is for good: said, and begun again.
    if (m_passing && now - m_pass_began > 10)
    {
        ++m_c.netlink_errors;
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the kernel answered nothing to step " +
                  std::to_string(m_step) + " of setting the interface up in 10 s; begun again").c_str());
        m_passing = false;
        reconcile();
    }
    m_dns.tick(wall::now_ms());
    tend_dns();
    tend_relays();
    tend_udp_ways();
    // What a connector's apps resolved to since the last tick, said to the coordination in one message.
    if (!m_app_found.empty() && m_link && m_state == state::running)
    {
        m_link->send(kind::app_addresses, encode(m_app_found));
        m_app_found.clear();
        flush();
        if (m_app_told.size() > 2048)
            m_app_told.erase(m_app_told.begin(), m_app_told.begin() + 1024);
    }
    m_portmap.tick(wall::now_ms());
    // An edit's --hostname or --tags: the node says them to the coordination with a new link.
    if (m_link && m_state == state::running &&
        (m_owner.get_hostname() != m_asked_name || m_owner.get_tags() != m_asked_tags) && m_dial)
        m_dial->close();
    if (m_owner.get_flow_logs() && now - m_flows_said >= m_flow_period_s)
        say_flows(now);
    if (m_rekey_at && now >= m_rekey_at && m_link && m_state == state::running && !m_passing)
        rekey();
    choose_exit(now);
    // An edit's --exit-node, taken with the next pass: one running is asked to run again, as passes come back to back
    // under load and a tick between two may never come.
    if (m_exit_seen != m_owner.get_exit_node() || m_exit_lan_seen != m_owner.get_exit_node_lan())
    {
        m_exit_seen = std::string(m_owner.get_exit_node());
        m_exit_lan_seen = m_owner.get_exit_node_lan();
        reconcile();
    }
    // An edit's --mtu, set on the interface that is there.
    if (m_ifindex && m_mtu_set && m_mtu_set != m_owner.get_mtu())
        reconcile();
    if (m_retry_at && now >= m_retry_at && !m_passing)
    {
        m_retry_at = 0;
        reconcile();
    }
    for (auto vp = m_verb_pings.begin(); vp != m_verb_pings.end();)
        if (mono_us() - vp->sent_us > 3'000'000)
        {
            std::string name = std::to_string(vp->peer);
            for (const peer_info& x : m_map.peers)
                if (x.id == vp->peer)
                    name = x.name;
            answer(vp->ticket, false, "no pong from " + name + " in 3 s\n");
            vp = m_verb_pings.erase(vp);
        }
        else
            ++vp;
    if (m_dial)
        m_dial->trim(now);
    flush();
    arm_tick();
}

void node_run::look_for_firewalls()
{
    m_looking = true;
    m_last_firewall_look = wall::now_sec();
    auto found = std::make_shared<std::vector<nft::chain_info>>();
    m_netfilter.ask(nft::dump_chains(),
                    [found, this](const netlink::header& h) {
                        nft::chain_info c;
                        if (nft::parse_chain(h, c) && c.base && c.policy == 0 /* NF_DROP */ && c.table != m_table_name &&
                            (c.hook == 0 || c.hook == 1 || c.hook == 2))
                            found->push_back(std::move(c));
                    },
                    [found, this](int err, const std::string&) {
                        m_looking = false;
                        if (err < 0)
                            return;
                        std::string now;
                        for (const nft::chain_info& c : *found)
                        {
                            const char* fam = c.family == 1 ? "inet" : c.family == 2 ? "ip" : c.family == 10 ? "ip6" : "other";
                            const char* hook = c.hook == 0 ? "prerouting" : c.hook == 1 ? "input" : "forward";
                            now += std::string(now.empty() ? "" : "; ") + fam + " " + c.table + " " + c.name + " (" + hook +
                                   ") drops by default: let " + m_ifname + " in there (ufw allow in on " + m_ifname +
                                   ", firewall-cmd --zone=trusted --add-interface=" + m_ifname + ", or nft add rule " +
                                   fam + " " + c.table + " " + c.name + " iifname " + m_ifname + " accept)";
                        }
                        if (!now.empty() && now != m_firewall)
                            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": " + now).c_str());
                        m_firewall = std::move(now);
                    });
}

void node_run::dial()
{
    if (m_stopped || !m_dial || !m_dial->idle())
        return;
    m_hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(m_machine, m_pin.control, upgrade_token));
    hello h;
    h.credential = m_pin.credential;
    h.node_key = m_node.pub;
    std::string host(m_owner.get_hostname());
    if (host.empty())
    {
        char buf[256] = {};
        if (::gethostname(buf, sizeof buf - 1) == 0)
            host = buf;
    }
    h.hostname = host;
    utsname u{};
    if (::uname(&u) == 0)
        h.os = std::string(u.sysname) + " " + u.release;
    h.tags = std::string(m_owner.get_tags());
    h.hub = std::string(m_owner.get_hub());
    // A name or tags an edit set since the coordination last took this node's: asked for anew.
    m_asked_name = std::string(m_owner.get_hostname());
    m_asked_tags = std::string(m_owner.get_tags());
    if (!m_asked_name.empty() && m_asked_name != m_pin.name)
        h.sets |= 1;
    if (m_asked_tags != m_pin.tags)
        h.sets |= 2;
    h.routes = m_advertised;
    h.routes.insert(h.routes.end(), m_anycast_up.begin(), m_anycast_up.end());
    h.wg_port = m_port;
    h.disco_key = m_disco.pub;
    std::string msg1;
    if (!m_hs->write_message(encode(h), msg1))
    {
        m_why = "the handshake could not be written";
        return;
    }
    m_dial->dial("GET /.mesh HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                 "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                 "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
}

void node_run::upgraded(std::string_view head, std::string_view rest)
{
    std::string msg2, payload;
    welcome w;
    noise::cipher_state send, recv;
    if (!m_hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) || !m_hs->read_message(msg2, payload) ||
        !decode(payload, w) || !m_hs->split(send, recv))
    {
        m_why = "the coordination's answer is not the one its key makes";
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": " + m_why).c_str());
        m_dial->close();
        return;
    }
    m_hs.reset();
    if (!replace_file(m_dir + "/welcome", encode(w), durability::none, nullptr, 0600)) {}
    // Its addresses for the runtimes of this machine that bind them (--bind mesh:<node>), kept over its stops.
    if (w.v4.family && !replace_file(m_dir + "/addresses", net::render_addresses(w.v4, w.v6), durability::none, nullptr, 0644)) {}
    m_link = std::make_unique<link>(true, noise::transport(std::move(send), std::move(recv)), *this);
    m_link->last_heard = wall::now_sec();
    m_backoff.reset();
    // The coordination is told this node's home again with each link.
    m_home_said = ~0u;
    // A new key some time in the last tenth of this one's life, not the same moment for every node.
    m_rekey_at = 0;
    if (w.expires && w.key_life >= 10)
    {
        uint32_t roll = 0;
        if (!random_bytes(&roll, sizeof roll)) {}
        // In the first half of that tenth, so the link that says the new key stands well before the old one ends.
        const uint64_t tenth = w.key_life / 10;
        m_rekey_at = static_cast<int64_t>(w.expires) - static_cast<int64_t>(tenth) + static_cast<int64_t>(roll % (tenth / 2 + 1));
    }
    const bool first = !m_pin.credential.empty();
    m_self = w;
    if (w.st == status::pending)
    {
        m_state = state::pending;
        m_why = "waiting for an admin to approve this node";
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": joined " + w.network + " as " + w.name +
                  ", waiting to be approved").c_str());
    }
    else
    {
        m_state = state::running;
        m_why.clear();
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": " + (first ? "joined " : "linked to ") + w.network +
                  " as " + w.name + " " + block_text(w.v4, false)).c_str());
    }
    // Two networks of one machine may not share addresses: the routes and rules of one would take the other's packets.
    m_range_taken = range_taken_by();
    if (!m_range_taken.empty() && m_state == state::running)
    {
        m_state = state::refused;
        m_why = "its range " + block_text(w.prefix4) + " or " + block_text(w.prefix6) + " overlaps that of " + m_range_taken +
                ", a mesh node of this machine: one of the two networks needs other --prefixes";
        LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": " + m_why).c_str());
        ::unlink((m_dir + "/whois").c_str());
    }
    // What the coordination has taken of this node's name and tags, so only an edit of them is asked for again.
    if (w.st != status::refused && (m_pin.name != m_asked_name || m_pin.tags != m_asked_tags))
    {
        m_pin.name = m_asked_name;
        m_pin.tags = m_asked_tags;
        std::string kept;
        if (!first && !save_control(kept)) {}
    }
    // The credential is spent; from here the machine key is what the coordination knows this node by.
    if (first)
    {
        std::string why;
        m_pin.spent = m_pin.credential.substr(0, m_pin.credential.find('.'));
        if (save_control(why))
            m_pin.credential.clear();
        else
            LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the coordination could not be kept: " + why).c_str());
    }
    reconcile();
    if (m_state == state::running)
        report_endpoints();
    if (!rest.empty())
        data(rest);
    flush();
}

void node_run::data(std::string_view bytes)
{
    if (!m_link)
        return;
    m_link->last_heard = wall::now_sec();
    if (!m_link->feed(bytes))
    {
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the coordination broke the protocol: " +
                  m_link->error()).c_str());
        m_dial->close();
        return;
    }
    flush();
}

void node_run::next_control(std::string_view named)
{
    const std::vector<std::string>& all = m_map.controls;
    std::string to;
    if (!named.empty() && (all.empty() || std::find(all.begin(), all.end(), named) != all.end()))
        to = std::string(named);
    else if (all.size() > 1)
    {
        const auto at = std::find(all.begin(), all.end(), m_pin.to);
        to = at == all.end() || at + 1 == all.end() ? all.front() : *(at + 1);
    }
    std::string why;
    if (to.empty() || to == m_pin.to || !m_dial || !m_dial->target(to, why))
        return;
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the coordination at " + to + " is dialled next").c_str());
    m_pin.to = to;
}

void node_run::refused(std::string_view status_line, std::string_view body)
{
    const std::string text = std::string(trim_blanks(body.substr(0, body.find('\n'))));
    // A coordination that follows another answers no node, and says which one does.
    if (text.starts_with("follows "))
    {
        m_follows = text.substr(8) == "-" ? std::string() : text.substr(8);
        m_why = "the coordination asked follows another";
        if (m_state != state::running && m_state != state::pending)
            m_state = state::connecting;
        return;
    }
    const std::string why = std::string(status_line) + (text.empty() ? "" : ": " + text);
    if (why != m_why)
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the coordination refused: " + why).c_str());
    m_why = why;
    // Only the node's own key running out asks for a sign-in; a used or expired credential is a refusal.
    m_state = text.find("the node's key expired") != std::string::npos ? state::needs_login : state::refused;
}

void node_run::gone(std::string_view why)
{
    m_link.reset();
    m_hs.reset();
    if (m_stopped)
        return;
    if (m_state == state::running || m_state == state::pending)
    {
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the link to the coordination ended: " + std::string(why) +
                  "; the network stays as it was").c_str());
        m_state = state::connecting;
    }
    if (m_state == state::connecting)
    {
        m_why = std::string(why);
        // Where the network has more than one coordination, the one named or the next is asked.
        next_control(m_follows);
        if (!m_follows.empty())
            m_redial_now = true;
        m_follows.clear();
    }
    // The peers stay in the kernel, and so do the shims; only the relay waits for the link.
    m_next_dial_ms = m_redial_now ? 0 : wall::now_ms() + m_backoff.next();
    m_redial_now = false;
}

void node_run::goaway(link& l, std::string_view why)
{
    if (&l != m_link.get())
        return;
    if (why == "the node's key expired")
        m_state = state::needs_login;
    m_why = std::string(why);
}

void node_run::flush()
{
    if (!m_link || !m_dial || !m_dial->is_upgraded() || !m_link->has_output())
        return;
    std::string out;
    if (!m_link->take(out))
    {
        m_dial->close();
        return;
    }
    m_dial->send(out);
}

void node_run::message(link& l, kind k, std::string& body)
{
    // Only the coordination says what the network is; a relay's link carries packets.
    if (&l != m_link.get())
        return;
    if (k == kind::member_cert)
    {
        member_cert c;
        if (!decode(body, c))
            return;
        if (!c.refusal.empty())
        {
            m_cert_state = c.refusal;
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no certificate: " + c.refusal).c_str());
            return;
        }
        std::string why;
        // The key first, so a runtime that sees the new certificate finds its key beside it.
        if (!replace_file(m_dir + "/key.pem", c.key, durability::data, &why, 0600) ||
            !replace_file(m_dir + "/cert.pem", c.cert, durability::data, &why, 0644))
        {
            m_cert_state = "the certificate could not be kept: " + why;
            LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": " + m_cert_state).c_str());
            return;
        }
        m_cert_state = c.name;
        ++m_c.certs;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a certificate for " + c.name + " in " + m_dir + "/cert.pem").c_str());
        return;
    }
    if (k == kind::relay_session)
    {
        session_offer o;
        if (!decode(body, o))
            return;
        if (const auto had = m_udp_ways.find(o.peer); had != m_udp_ways.end() && had->second.at.ss_family)
            m_udp_stale.push_back({had->second.at, wall::now_sec()});
        if (o.port == 0)
            m_udp_ways.erase(o.peer);
        else
        {
            udp_way w;
            w.relay = o.relay;
            w.port = o.port;
            w.id = o.id;
            w.expires = static_cast<int64_t>(o.expires);
            w.since_ms = wall::now_ms();
            m_udp_ways[o.peer] = w;
        }
        tend_udp_ways();
        reconcile();
        return;
    }
    if (k != kind::netmap)
        return;
    netmap m;
    if (!decode(body, m))
    {
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": a netmap that cannot be read").c_str());
        return;
    }
    ++m_c.netmaps;
    if (!replace_file(m_dir + "/netmap", body, durability::none, nullptr, 0600)) {}
    // What a peer routes beyond the network's own range is taken only by a node told to (--accept-routes); a hub's
    // members lie inside the range and are always its.
    const auto inside = [&](const ip_block& r) {
        const ip_block& range = r.family == AF_INET ? m_self.prefix4 : m_self.prefix6;
        if (!range.family || r.bits < range.bits)
            return false;
        for (int i = 0; i < range.bits; ++i)
            if ((r.addr[i / 8] ^ range.addr[i / 8]) & (0x80 >> (i % 8)))
                return false;
        return true;
    };
    for (peer_info& p : m.peers)
        std::erase_if(p.routes, [&](const ip_block& r) { return !inside(r) && !p.member && !m_owner.get_accept_routes(); });
    m_routes_wanted.clear();
    for (const peer_info& p : m.peers)
        for (const ip_block& r : p.routes)
            if (!inside(r))
                m_routes_wanted.push_back(r);
    // A peer that came or went, by its name, for the script.
    for (const peer_info& now : m.peers)
        if (std::none_of(m_map.peers.begin(), m_map.peers.end(), [&](const peer_info& x) { return x.id == now.id; }))
            hook_event(m_owner, "on_mesh_peer", now.name, "up");
    for (const peer_info& was : m_map.peers)
        if (std::none_of(m.peers.begin(), m.peers.end(), [&](const peer_info& x) { return x.id == was.id; }))
            hook_event(m_owner, "on_mesh_peer", was.name, "down");
    m_map = std::move(m);
    m_have_map = true;
    write_whois();
    m_dns.names(m_map, m_self);
    m_dns.rules(m_map.forward);
    m_dns.apps(m_map);
    // A connector carries its apps' packets on, under its own address, as a router does.
    const bool connector = std::any_of(m_map.apps.begin(), m_map.apps.end(), [](const netmap::app& a) { return a.self; });
    if (connector && !m_connector)
        set_forwarding();
    m_connector = connector;
    tend_dns();
    // Each peer's candidates as the netmap says now; a way already found stays while it answers.
    std::unordered_map<uint32_t, path_state> paths;
    for (const peer_info& p : m_map.peers)
    {
        if (p.member || !p.hub.empty())
            continue;
        path_state ps = m_paths.contains(p.id) ? std::move(m_paths[p.id]) : path_state{};
        const std::vector<sockaddr_storage> before = std::move(ps.candidates);
        ps.candidates.clear();
        for (const std::string& e : p.endpoints)
        {
            sockaddr_storage a{};
            // An IPv6 way only where this node has a raw IPv6 socket to ping it from.
            if (literal(e, a) && (a.ss_family == AF_INET || (a.ss_family == AF_INET6 && wg_has_v6())) &&
                ps.candidates.size() < 8)
                ps.candidates.push_back(a);
        }
        // IPv6 first, which needs no hole; then an address of a LAN, which is the short way where both are on it.
        const auto rank = [](const sockaddr_storage& a) {
            if (a.ss_family == AF_INET6)
                return 0;
            const uint32_t h = ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr);
            const bool lan = (h >> 24) == 10 || (h >> 20) == 0xAC1 || (h >> 16) == 0xC0A8;
            return lan ? 1 : 2;
        };
        std::stable_sort(ps.candidates.begin(), ps.candidates.end(),
                         [&](const sockaddr_storage& a, const sockaddr_storage& b) { return rank(a) < rank(b); });
        // A peer with no way yet that names an endpoint it did not name before is pinged on the next tick, not the
        // next round: a mapping its router just gave is the way, and five seconds is what a round waits.
        if (!ps.confirmed && std::any_of(ps.candidates.begin(), ps.candidates.end(), [&](const sockaddr_storage& c) {
                return std::none_of(before.begin(), before.end(),
                                    [&](const sockaddr_storage& b) { return std::memcmp(&b, &c, sizeof b) == 0; });
            }))
            ps.last_ping = 0;
        paths.emplace(p.id, std::move(ps));
    }
    m_paths = std::move(paths);
    // The box key of each peer's disco key, made again only when the key is new.
    std::unordered_map<uint32_t, std::pair<noise::key, noise::key>> keys;
    for (const peer_info& p : m_map.peers)
    {
        noise::key none{};
        if (p.disco == none)
            continue;
        if (const auto it = m_box_keys.find(p.id); it != m_box_keys.end() && it->second.first == p.disco)
            keys.emplace(p.id, it->second);
        else if (noise::key shared{}; crypto::nacl::beforenm(m_disco.priv, p.disco, shared))
            keys.emplace(p.id, std::make_pair(p.disco, shared));
    }
    m_box_keys = std::move(keys);
    reconcile();
}

// ─── the kernel ─────────────────────────────────────────────────────────────

sockaddr_storage node_run::endpoint_for(const peer_info& p)
{
    sockaddr_storage none{};
    if (p.member)
        return none;
    // A hub is reached where it says the world reaches it; any other peer through the relay until a way is proven.
    sockaddr_storage direct{};
    if (!p.hub.empty() && literal(p.hub, direct))
        return direct;
    if (const auto it = m_paths.find(p.id); it != m_paths.end() && it->second.confirmed)
    {
        return it->second.way;
    }
    // No way of its own found, but a relay's UDP port given for this peer: the kernel sends there.
    if (const auto w = m_udp_ways.find(p.id); w != m_udp_ways.end() && !w->second.failed && w->second.at.ss_family)
        return w->second.at;
    const auto stale = [&](const sockaddr_storage& e) {
        return std::any_of(m_udp_stale.begin(), m_udp_stale.end(),
                           [&](const auto& s) { return endpoint_text(s.first) == endpoint_text(e); });
    };
    // A peer the kernel found directly -- WireGuard takes the source of the last authentic packet as the endpoint --
    // is left where it is while its handshakes are fresh, rather than sent back to the relay.
    for (const wg::peer_state& k : m_device.peers)
        if (k.pub == p.key && k.endpoint.ss_family &&
            !(k.endpoint.ss_family == AF_INET &&
              reinterpret_cast<const sockaddr_in&>(k.endpoint).sin_addr.s_addr == htonl(INADDR_LOOPBACK)) &&
            k.last_handshake_s && wall::now_sec() - k.last_handshake_s < 180 && !stale(k.endpoint))
            return none;
    if (shim* s = shim_for(p.id))
        return loopback(s->port);
    return none;
}

const peer_info* node_run::exit_peer() const
{
    const std::string_view want = m_owner.get_exit_node();
    if (want.empty() || want == "none" || !m_have_map)
        return nullptr;
    // The one chosen among those named while it still is one of them; else the first named that is.
    const peer_info* first = nullptr;
    for (std::string_view list = want; !list.empty();)
    {
        const std::string_view name = trim_blanks(take_item(list));
        for (const peer_info& p : m_map.peers)
            if (p.exit && !p.member && p.name == name)
            {
                if (p.id == m_exit_choice)
                    return &p;
                if (!first)
                    first = &p;
            }
    }
    return first;
}

void node_run::choose_exit(int64_t now)
{
    const std::string_view want = m_owner.get_exit_node();
    if (want.find(',') == std::string_view::npos || !m_have_map || now - m_exit_chosen_at < 5)
        return;
    m_exit_chosen_at = now;
    // A named exit node's round trip: a direct way's as disco measured it, a relayed one counted as far.
    const auto rtt_of = [&](const peer_info& p) -> uint64_t {
        const auto it = m_paths.find(p.id);
        return it != m_paths.end() && it->second.confirmed ? it->second.rtt_us : 10'000'000;
    };
    const peer_info* now_on = nullptr;
    const peer_info* best = nullptr;
    for (std::string_view list = want; !list.empty();)
    {
        const std::string_view name = trim_blanks(take_item(list));
        for (const peer_info& p : m_map.peers)
            if (p.exit && !p.member && p.online && p.name == name)
            {
                if (p.id == m_exit_choice)
                    now_on = &p;
                if (!best || rtt_of(p) < rtt_of(*best))
                    best = &p;
            }
    }
    // The one in use is left for another only when that one is nearer by a fifth and two milliseconds, so two exit
    // nodes about as far do not take turns.
    if (!best || best->id == m_exit_choice ||
        (now_on && rtt_of(*best) + 2000 + rtt_of(*now_on) / 5 >= rtt_of(*now_on)))
        return;
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": exit node " + best->name + " now, " +
              std::to_string(rtt_of(*best) / 1000) + " ms away" +
              (now_on ? " where " + now_on->name + " is " + std::to_string(rtt_of(*now_on) / 1000) + " ms" : std::string()))
                 .c_str());
    m_exit_choice = best->id;
    ++m_c.exit_changes;
    reconcile();
}

std::string node_run::exit_text() const
{
    if (m_owner.get_advertise_exit_node())
        return "offered";
    const std::string want(m_owner.get_exit_node());
    if (want.empty() || want == "none")
        return m_exit_on ? "- (its rules still set)" : "-";
    const peer_info* p = exit_peer();
    const std::string name = p && want.find(',') != std::string::npos ? p->name : want;
    return name + (m_exit_on ? "" : p ? " (not yet set)" : " (not approved as one, or not of this network)");
}

void node_run::exit_rules(bool on)
{
    ip_block all4, all6, v4 = m_self.v4, v6 = m_self.v6;
    ip_block::parse("0.0.0.0/0", all4);
    ip_block::parse("::/0", all6);
    v4.bits = 32;
    v6.bits = 128;
    // After the rules for the network's own prefixes, so the way to the coordination, which stays the machine's own,
    // is looked at first.
    const uint32_t after = m_priority + 100;
    if (!on)
    {
        if (m_exit_lan_on)
            for (const uint8_t family : {AF_INET, AF_INET6})
                m_route.ask(rtnl::del_main_but_default_rule(after - 1, family), nullptr, nullptr);
        m_exit_lan_on = false;
        for (const uint8_t family : {AF_INET, AF_INET6})
            m_route.ask(rtnl::del_unmarked_rule(m_table, after, m_table, family), nullptr, nullptr);
        m_route.ask(rtnl::del_route(m_table, all4, m_ifindex), nullptr, nullptr);
        m_route.ask(rtnl::del_route(m_table, all6, m_ifindex), nullptr, nullptr);
        if (m_exit_coord.family)
            m_route.ask(rtnl::del_rule(RT_TABLE_MAIN, m_priority, m_exit_coord), nullptr, nullptr);
        return;
    }
    if (m_exit_coord.family)
        m_route.ask(rtnl::add_rule(RT_TABLE_MAIN, m_priority, m_exit_coord), nullptr, nullptr);
    m_route.ask(rtnl::add_route(m_table, all4, m_ifindex, v4), nullptr, nullptr);
    m_route.ask(rtnl::add_route(m_table, all6, m_ifindex, v6), nullptr, nullptr);
    // --exit-node-lan: the machine's own networks first, by every route of the main table but its default.
    if (m_owner.get_exit_node_lan())
    {
        for (const uint8_t family : {AF_INET, AF_INET6})
            m_route.ask(rtnl::add_main_but_default_rule(after - 1, family), nullptr, nullptr);
        m_exit_lan_on = true;
    }
    for (const uint8_t family : {AF_INET, AF_INET6})
        m_route.ask(rtnl::add_unmarked_rule(m_table, after, m_table, family), nullptr, nullptr);
    // A strict reverse-path filter drops the exit node's encrypted packets, whose answers would leave by the interface.
    char rp = 0;
    const int fd = m_rp_warned ? -1 : ::open("/proc/sys/net/ipv4/conf/all/rp_filter", O_RDONLY | O_CLOEXEC);
    const bool strict = fd >= 0 && ::read(fd, &rp, 1) == 1 && rp == '1';
    if (fd >= 0)
        ::close(fd);
    if (strict)
    {
        m_rp_warned = true;
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": net.ipv4.conf.all.rp_filter is 1 (strict), which drops what "
                  "the exit node sends back; sysctl -w net.ipv4.conf.all.rp_filter=2 lets it in").c_str());
    }
}

wg::wanted node_run::wanted_device()
{
    wg::wanted w;
    w.priv = m_node.priv;
    w.port = m_port;
    w.fwmark = m_table;
    // With no netmap yet, the peers the kernel holds stay as they are: they are the network's until it says otherwise.
    if (!m_have_map)
    {
        for (const wg::peer_state& k : m_device.peers)
        {
            wg::peer x;
            x.pub = k.pub;
            x.allowed = k.allowed;
            x.keepalive = k.keepalive;
            w.peers.push_back(std::move(x));
        }
        return w;
    }
    if (m_state != state::running && m_state != state::connecting)
        return w;
    for (const peer_info& p : m_map.peers)
    {
        wg::peer x;
        x.pub = p.key;
        if (p.v4.family)
            x.allowed.push_back(p.v4);
        if (p.v6.family)
            x.allowed.push_back(p.v6);
        x.allowed.insert(x.allowed.end(), p.routes.begin(), p.routes.end());
        // Everything that is no other peer's is the exit node's.
        if (&p == exit_peer())
            for (const char* all : {"0.0.0.0/0", "::/0"})
                if (ip_block b; ip_block::parse(all, b))
                    x.allowed.push_back(b);
        x.endpoint = endpoint_for(p);
        x.keepalive = p.keepalive;
        w.peers.push_back(std::move(x));
    }
    // Shims of peers no longer in the netmap are let go.
    std::vector<uint32_t> gone;
    for (const auto& [id, s] : m_shims)
        if (std::none_of(m_map.peers.begin(), m_map.peers.end(), [&](const peer_info& p) { return p.id == id; }))
            gone.push_back(id);
    for (const uint32_t id : gone)
    {
        m_udp.retire(std::move(m_shims[id].io));
        m_shims.erase(id);
    }
    return w;
}

void node_run::reconcile()
{
    if (m_stopped)
        return;
    if (m_passing)
    {
        m_pass_again = true;
        return;
    }
    m_passing = true;
    m_pass_again = false;
    m_step = 0;
    ++m_pass_gen;
    m_pass_began = wall::now_sec();
    ++m_c.passes;
    pass_step();
}

void node_run::pass_done(bool ok, const std::string& why)
{
    m_passing = false;
    if (!ok)
    {
        ++m_c.netlink_errors;
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the kernel refused: " + why).c_str());
        m_retry_s = std::min<int64_t>(30, m_retry_s ? m_retry_s * 2 : 1);
        m_retry_at = wall::now_sec() + m_retry_s;
    }
    else
        m_retry_at = m_retry_s = 0;
    if (m_pass_again && !m_stopped)
        reconcile();
}

void node_run::pass_step()
{
    if (m_stopped)
    {
        m_passing = false;
        return;
    }
    const auto next = [this, gen = m_pass_gen](int err, const std::string& text) {
        // An answer to a pass that was given up for one begun again is nobody's.
        if (gen != m_pass_gen)
            return;
        if (err < 0 && err != -EEXIST)
        {
            if (err == -ENODEV)
                m_ifindex = 0;
            pass_done(false, std::strerror(-err) + (text.empty() ? std::string() : " (" + text + ")"));
            return;
        }
        ++m_step;
        pass_step();
    };
    switch (m_step)
    {
        case 0:
            if (m_wg_family || m_user)
                return next(0, {});
            m_generic.ask(wg::get_family(),
                          [this](const netlink::header& h) { wg::parse_family(h, m_wg_family); },
                          [this, next](int err, const std::string& text) {
                              if (err == 0 && !m_wg_family)
                                  err = -ENOENT;
                              if (err < 0)
                              {
                                  pass_done(false, "the kernel has no WireGuard (modprobe wireguard): " +
                                                       std::string(std::strerror(-err)) + " " + text);
                                  return;
                              }
                              next(0, {});
                          });
            return;
        case 1:
            if (m_ifindex)
                return next(0, {});
            // The TUN this process opens is the interface. An interface of the name that is no TUN -- the kernel's
            // WireGuard of this node of an earlier start -- goes first, then the TUN is opened and its index taken.
            if (m_user)
            {
                auto found = std::make_shared<rtnl::link_info>();
                m_route.ask(rtnl::get_link(m_ifname),
                            [found](const netlink::header& h) { rtnl::parse_link(h, *found); },
                            [this, next, found](int, const std::string&) {
                                const auto open = [this, next](int, const std::string&) {
                                    std::string why;
                                    if ((!m_user->has_udp() && !m_user->open(m_port, m_table, why)) ||
                                        (!m_user->has_tun() && !m_user->open_tun(m_ifname, why)))
                                        return pass_done(false, "socketley's WireGuard: " + why);
                                    m_route.ask(rtnl::get_link(m_ifname),
                                                [this](const netlink::header& h) {
                                                    rtnl::link_info li;
                                                    if (rtnl::parse_link(h, li))
                                                        m_ifindex = li.index;
                                                },
                                                [this, next](int, const std::string& text) {
                                                    if (!m_ifindex)
                                                        return pass_done(false, "the TUN " + m_ifname + " is not there: " + text);
                                                    ++m_step;
                                                    next(0, {});
                                                });
                                };
                                if (found->index && found->kind != "tun" && !m_user->has_tun())
                                {
                                    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the interface " + m_ifname +
                                              " (" + (found->kind.empty() ? std::string("of no kind") : found->kind) +
                                              ") makes way for this node's TUN").c_str());
                                    m_route.ask(rtnl::del_link(found->index), nullptr, open);
                                }
                                else
                                    open(0, {});
                            });
                return;
            }
            m_route.ask(rtnl::get_link(m_ifname),
                        [this](const netlink::header& h) {
                            rtnl::link_info li;
                            if (rtnl::parse_link(h, li) && li.kind == "wireguard")
                                m_ifindex = li.index;
                        },
                        [this, next](int err, const std::string&) {
                            if (m_ifindex)
                            {
                                LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": took over the interface " +
                                          m_ifname).c_str());
                                ++m_step;
                                return next(0, {});
                            }
                            if (err == 0)
                            {
                                pass_done(false, m_ifname + " is an interface that is not WireGuard; --interface names "
                                                            "another");
                                return;
                            }
                            next(0, {});
                        });
            return;
        case 2:
            // Made, then looked up again for its index.
            m_route.ask(rtnl::new_wireguard(m_ifname, m_owner.get_mtu()), nullptr,
                        [this, next](int err, const std::string& text) {
                            if (err < 0 && err != -EEXIST)
                                return next(err, text);
                            m_route.ask(rtnl::get_link(m_ifname),
                                        [this](const netlink::header& h) {
                                            rtnl::link_info li;
                                            if (rtnl::parse_link(h, li))
                                                m_ifindex = li.index;
                                        },
                                        [next](int e, const std::string& t) { next(e, t); });
                        });
            return;
        case 3:
            m_mtu_set = m_owner.get_mtu();
            m_route.ask(rtnl::set_link(m_ifindex, true, m_mtu_set), nullptr, next);
            return;
        case 4:
        {
            if (!m_self.v4.family || !m_range_taken.empty())
            {
                // Not registered yet: only the key and port go in, so a peer adopted from before keeps working.
                m_step = 7;
                return pass_step();
            }
            ip_block v4 = m_self.v4, v6 = m_self.v6;
            v4.bits = 32;
            v6.bits = 128;
            m_route.ask(rtnl::add_address(m_ifindex, v4), nullptr, nullptr);
            m_route.ask(rtnl::add_address(m_ifindex, v6), nullptr, next);
            return;
        }
        case 5:
        {
            ip_block v4 = m_self.v4, v6 = m_self.v6;
            v4.bits = 32;
            v6.bits = 128;
            m_route.ask(rtnl::add_route(m_table, m_self.prefix4, m_ifindex, v4), nullptr, nullptr);
            m_route.ask(rtnl::add_route(m_table, m_self.prefix6, m_ifindex, v6), nullptr, next);
            return;
        }
        case 6:
        {
            m_route.ask(rtnl::add_rule(m_table, m_priority, m_self.prefix4), nullptr, nullptr);
            // The prefixes other nodes route: a route in this node's table and a rule to it each, those no longer
            // offered taken away.
            const auto has = [](const std::vector<ip_block>& v, const ip_block& r) {
                return std::any_of(v.begin(), v.end(), [&](const ip_block& x) { return block_text(x) == block_text(r); });
            };
            ip_block v4 = m_self.v4, v6 = m_self.v6;
            v4.bits = 32;
            v6.bits = 128;
            for (const ip_block& r : m_routes_now)
                if (!has(m_routes_wanted, r))
                {
                    m_route.ask(rtnl::del_rule(m_table, m_priority, r), nullptr, nullptr);
                    m_route.ask(rtnl::del_route(m_table, r, m_ifindex), nullptr, nullptr);
                }
            for (const ip_block& r : m_routes_wanted)
            {
                m_route.ask(rtnl::add_route(m_table, r, m_ifindex, r.family == AF_INET ? v4 : v6), nullptr, nullptr);
                m_route.ask(rtnl::add_rule(m_table, m_priority, r), nullptr, nullptr);
            }
            m_routes_now = m_routes_wanted;
            // The services this node hosts answer on addresses of their own, which the interface holds beside the
            // node's; one of a service that went is taken off it.
            {
                std::vector<ip_block> wanted_addrs;
                for (const netmap::service& s : m_map.services)
                    for (ip_block a : {s.v4, s.v6})
                        if (a.family)
                        {
                            a.bits = a.family == AF_INET ? 32 : 128;
                            wanted_addrs.push_back(a);
                        }
                for (const ip_block& a : m_service_addrs)
                    if (!has(wanted_addrs, a))
                        m_route.ask(rtnl::del_address(m_ifindex, a), nullptr, nullptr);
                for (const ip_block& a : wanted_addrs)
                    if (!has(m_service_addrs, a))
                        m_route.ask(rtnl::add_address(m_ifindex, a), nullptr, nullptr);
                m_service_addrs = std::move(wanted_addrs);
            }
            // Everything through the exit node, but the link to the coordination, which is how this node learns
            // where the exit node is.
            {
                ip_block coord = m_exit_coord;
                sockaddr_storage far{};
                if (m_dial && m_dial->far_address(far))
                {
                    coord = ip_block{};
                    coord.family = far.ss_family;
                    coord.bits = far.ss_family == AF_INET ? 32 : 128;
                    if (far.ss_family == AF_INET)
                        std::memcpy(coord.addr, &reinterpret_cast<const sockaddr_in&>(far).sin_addr, 4);
                    else
                        std::memcpy(coord.addr, &reinterpret_cast<const sockaddr_in6&>(far).sin6_addr, 16);
                }
                const bool want = exit_peer() != nullptr && coord.family != 0;
                if (want != m_exit_on || (want && block_text(coord) != block_text(m_exit_coord)) ||
                    (want && m_owner.get_exit_node_lan() != m_exit_lan_on))
                {
                    if (m_exit_on)
                        exit_rules(false);
                    m_exit_coord = want ? coord : ip_block{};
                    if (want)
                        exit_rules(true);
                    m_exit_on = want;
                    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": " +
                              (want ? "everything goes through the exit node " + exit_peer()->name
                                    : std::string("nothing goes through an exit node any more"))).c_str());
                }
            }
            m_route.ask(rtnl::add_rule(m_table, m_priority, m_self.prefix6), nullptr, next);
            return;
        }
        case 7:
        {
            if (m_user)
            {
                m_device = m_user->snapshot();
                return next(0, {});
            }
            m_device = wg::device{};
            m_generic.ask(wg::get_device(m_wg_family, m_ifname),
                          [this](const netlink::header& h) { wg::parse_device(h, m_device); }, next);
            return;
        }
        case 8:
        {
            const wg::wanted w = wanted_device();
            if (m_user)
            {
                m_user->configure(w);
                m_device = m_user->snapshot();
                return next(0, {});
            }
            m_pending_sets = wg::set_device(m_wg_family, m_ifname, w, &m_device);
            if (m_pending_sets.empty())
                return next(0, {});
            // In order on the channel; the pass goes on after the last, or at the first the kernel refused.
            const size_t n = m_pending_sets.size();
            auto told = std::make_shared<bool>(false);
            for (size_t i = 0; i < n; ++i)
                m_generic.ask(std::move(m_pending_sets[i]), nullptr,
                              [next, told, last = i + 1 == n](int err, const std::string& text) {
                                  if (*told || (!last && err >= 0))
                                      return;
                                  *told = true;
                                  next(err, text);
                              });
            m_pending_sets.clear();
            return;
        }
        case 9:
        {
            // A router gives what it carries into its LAN its own address there, unless told the LAN routes back.
            const bool member_exit = std::any_of(m_map.peers.begin(), m_map.peers.end(),
                                                 [](const peer_info& p) { return p.member && p.exit; });
            if (((!m_advertised.empty() && !m_owner.get_no_snat()) || member_exit || m_connector) && !m_nat_set)
            {
                m_nat_set = true;
                size_t nat_ack = 0;
                std::vector<netlink::message> nat = nft::replace_nat(m_table_name + "_nat", m_ifname, nat_ack);
                m_netfilter.ask_batch(std::move(nat), nat_ack, [this](int err, const std::string& text) {
                    if (err < 0)
                        LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the router's source NAT could not be set, so " +
                                   "its LAN answers only if it routes the network back here: " + std::strerror(-err) +
                                   (text.empty() ? std::string() : " (" + text + ")")).c_str());
                });
            }
            // The policy's inbound rules, held in nftables; a change only, and the table removed once none is in force.
            const bool want = m_have_map && m_map.filtered;
            std::vector<nft::allow> wanted = want ? filter_wanted(0) : std::vector<nft::allow>{};
            // A hub holds its static members' rules for them, each member a pair of sets of its own.
            std::vector<nft::forwarded> members;
            if (want)
                for (const peer_info& p : m_map.peers)
                    if (p.member && members.size() < 256)
                        members.push_back({p.v4, p.v6, filter_wanted(p.id)});
            // A service this node hosts is held the same way: what goes to its address is asked of its own sets.
            if (want)
                for (const netmap::service& s : m_map.services)
                    if (members.size() < 256)
                        members.push_back({s.v4, s.v6, filter_wanted(s.id)});
            // What the table is to hold, as text, so a netmap that changes nothing of it changes nothing in the kernel.
            std::string key;
            const auto add = [&](const std::vector<nft::allow>& v) {
                for (const nft::allow& x : v)
                    key += block_text(x.src) + " " + std::to_string(x.proto) + " " + std::to_string(x.lo) + "-" +
                           std::to_string(x.hi) + ";";
            };
            add(wanted);
            for (const nft::forwarded& f : members)
            {
                key += "|" + block_text(f.v4) + " " + block_text(f.v6) + ":";
                add(f.allowed);
            }
            // What this node carries on to the ranges behind it, a range the rules name a part of each: by port.
            std::vector<nft::routed> routes;
            if (want)
                for (const inbound_rule& r : m_map.inbound)
                {
                    if (!r.dst.family)
                        continue;
                    auto it = std::find_if(routes.begin(), routes.end(),
                                           [&](const nft::routed& x) { return block_text(x.prefix) == block_text(r.dst); });
                    if (it == routes.end())
                    {
                        if (routes.size() >= 256)
                            continue;
                        routes.push_back({r.dst, {}});
                        it = routes.end() - 1;
                    }
                    if (r.proto == 0)
                        for (const uint8_t p : {uint8_t{6}, uint8_t{17}, uint8_t{132}})
                            it->allowed.push_back({r.src, p, r.lo, r.hi});
                    else
                        it->allowed.push_back({r.src, r.proto, r.lo, r.hi});
                    it->allowed.push_back({r.src, static_cast<uint8_t>(r.src.family == AF_INET ? 1 : 58), 0, 65535});
                }
            // An address two ranges of the rules hold is asked of the narrower one alone, so that one's set holds what
            // every range around it lets through as well.
            {
                const auto holds = [](const ip_block& wide, const ip_block& narrow) {
                    if (wide.family != narrow.family || narrow.bits <= wide.bits)
                        return false;
                    for (int i = 0; i < wide.bits; ++i)
                        if ((wide.addr[i / 8] ^ narrow.addr[i / 8]) & (0x80 >> (i % 8)))
                            return false;
                    return true;
                };
                const std::vector<nft::routed> as_ruled = routes;
                for (nft::routed& narrow : routes)
                    for (const nft::routed& wide : as_ruled)
                        if (holds(wide.prefix, narrow.prefix))
                            narrow.allowed.insert(narrow.allowed.end(), wide.allowed.begin(), wide.allowed.end());
            }
            for (const nft::routed& r : routes)
            {
                key += "~" + block_text(r.prefix) + ":";
                add(r.allowed);
            }
            if (!m_filter_unknown && want == m_filter_set && (!want || key == m_filter_key))
                return next(0, {});
            size_t ack = 0;
            ip_block self4 = m_self.v4, self6 = m_self.v6;
            self4.bits = 32;
            self6.bits = 128;
            std::vector<netlink::message> parts =
                want ? nft::replace_table(m_table_name, m_ifname, wanted, ack, members, self4, self6, routes)
                     : nft::delete_table(m_table_name, ack);
            size_t rules = wanted.size();
            for (const nft::forwarded& f : members)
                rules += f.allowed.size();
            for (const nft::routed& r : routes)
                rules += r.allowed.size();
            m_netfilter.ask_batch(std::move(parts), ack,
                                  [this, next, want, rules, key = std::move(key)](int err, const std::string& text) mutable {
                                      if (err < 0)
                                      {
                                          ++m_c.filter_errors;
                                          const std::string said = std::strerror(-err) + (text.empty() ? std::string() : " (" + text + ")");
                                          if (said != m_filter_error)
                                              LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the policy could not be held in " +
                                                         "nftables, so " + m_ifname + " lets in what WireGuard lets in: " + said).c_str());
                                          m_filter_error = said;
                                          m_filter_unknown = true;
                                          return next(0, {});
                                      }
                                      m_filter_error.clear();
                                      m_filter_unknown = false;
                                      m_filter_set = want;
                                      m_filter_key = std::move(key);
                                      m_filter_rules = want ? rules : 0;
                                      ++m_c.filter_changes;
                                      next(0, {});
                                  });
            return;
        }
        default:
            m_last_read = 0;
            pass_done(true, {});
            return;
    }
}

std::string node_run::range_taken_by() const
{
    // The other mesh nodes of this machine say their ranges in their whois files, beside this node's own.
    const auto overlap = [](const ip_block& a, const ip_block& b) {
        if (!a.family || a.family != b.family)
            return false;
        const int bits = std::min<int>(a.bits, b.bits);
        for (int i = 0; i < bits; ++i)
            if ((a.addr[i / 8] ^ b.addr[i / 8]) & (0x80 >> (i % 8)))
                return false;
        return true;
    };
    std::error_code ec;
    const std::filesystem::path all = std::filesystem::path(m_dir).parent_path();
    for (const auto& e : std::filesystem::directory_iterator(all, ec))
    {
        const std::string other = e.path().filename().string();
        std::string text, why;
        net::whois_table t;
        if (other == m_owner.get_name() || !read_file((e.path() / "whois").string(), text, {.missing_ok = true}, nullptr) ||
            text.empty() || !net::parse_whois(text, t, why))
            continue;
        // A second node of this same network, by the coordination's key both pin, shares its range by right.
        std::string control;
        if (read_file((e.path() / "control").string(), control, {.missing_ok = true}, nullptr) &&
            control.find("key " + key_text(m_pin.control) + "\n") != std::string::npos)
            continue;
        for (const ip_block& r : t.ranges)
            if (overlap(r, m_self.prefix4) || overlap(r, m_self.prefix6))
                return other;
    }
    return {};
}

void node_run::write_whois()
{
    if (!m_range_taken.empty())
        return;
    // Who each address of the network is, for the runtimes of this daemon that take connections over it; the whole
    // file once a netmap, however many peers changed, and readable by this user's runtimes alone.
    net::whois_table t;
    t.ranges = {m_self.prefix4, m_self.prefix6};
    std::erase_if(t.ranges, [](const ip_block& b) { return !b.family; });
    const auto put = [&](const ip_block& a, const net::mesh_identity& id) {
        if (a.family)
            t.by_address[std::string(reinterpret_cast<const char*>(a.addr), a.family == AF_INET ? 4 : 16)] = id;
    };
    const net::mesh_identity self{m_self.name, std::string(), std::string(m_owner.get_tags()), false, std::string()};
    put(m_self.v4, self);
    put(m_self.v6, self);
    for (const peer_info& p : m_map.peers)
    {
        const net::mesh_identity id{p.name, p.user, p.tags, p.member, p.groups};
        put(p.v4, id);
        put(p.v6, id);
    }
    std::string why;
    if (!replace_file(m_dir + "/whois", net::render_whois(t), durability::none, &why, 0600))
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the whois file could not be written: " + why).c_str());
}

std::vector<nft::allow> node_run::filter_wanted(uint32_t member) const
{
    std::vector<nft::allow> out;
    for (const inbound_rule& r : m_map.inbound)
    {
        if (r.member != member || r.dst.family)
            continue;
        // A rule that names no protocol is TCP, UDP and SCTP on its ports, and a ping from any source a rule lets in.
        if (r.proto == 0)
            for (const uint8_t p : {uint8_t{6}, uint8_t{17}, uint8_t{132}})
                out.push_back({r.src, p, r.lo, r.hi});
        else
            out.push_back({r.src, r.proto, r.lo, r.hi});
        out.push_back({r.src, static_cast<uint8_t>(r.src.family == AF_INET ? 1 : 58), 0, 65535});
    }
    return out;
}

bool node_run::wg_send(const sockaddr_storage& to, std::string_view payload)
{
    return m_user ? m_user->send_raw(to, payload) : m_raw.send(to, payload);
}

bool node_run::wg_has_v6() const
{
    return m_user ? m_user->has_v6() : m_raw.has_v6();
}

void node_run::read_device()
{
    if (m_user)
    {
        m_device = m_user->snapshot();
        m_last_read = wall::now_sec();
        return;
    }
    m_reading = true;
    auto dev = std::make_shared<wg::device>();
    m_generic.ask(wg::get_device(m_wg_family, m_ifname),
                  [dev](const netlink::header& h) { wg::parse_device(h, *dev); },
                  [this, dev](int err, const std::string&) {
                      m_reading = false;
                      m_last_read = wall::now_sec();
                      if (err == 0)
                          m_device = std::move(*dev);
                      else if (err == -ENODEV && !m_stopped)
                      {
                          // Someone took the interface away: made again.
                          m_ifindex = 0;
                          reconcile();
                      }
                  });
}

void node_run::report_endpoints()
{
    m_last_report = wall::now_sec();
    if (!m_link)
        return;
    // Every address of the machine but loopback, this interface and the bridges of containers, with this node's port.
    auto links = std::make_shared<std::unordered_map<int, std::string>>();
    auto addrs = std::make_shared<std::vector<rtnl::address_info>>();
    m_route.ask(rtnl::dump_links(),
                [links](const netlink::header& h) {
                    rtnl::link_info li;
                    if (rtnl::parse_link(h, li))
                        (*links)[li.index] = li.name;
                },
                nullptr);
    m_route.ask(rtnl::dump_addresses(AF_UNSPEC),
                [addrs](const netlink::header& h) {
                    rtnl::address_info ai;
                    if (rtnl::parse_address(h, ai))
                        addrs->push_back(ai);
                },
                [this, links, addrs](int err, const std::string&) {
                    if (err < 0 || !m_link)
                        return;
                    report r;
                    for (const rtnl::address_info& a : *addrs)
                    {
                        const std::string& name = (*links)[a.index];
                        if (a.index == m_ifindex || name == "lo" || name.starts_with("sl-") ||
                            name.starts_with("docker") || name.starts_with("br-") || name.starts_with("veth") ||
                            a.scope >= 200)
                            continue;
                        const std::string host = block_text(a.addr, false);
                        r.endpoints.push_back(a.addr.family == AF_INET6 ? "[" + host + "]:" + std::to_string(m_port)
                                                                        : host + ":" + std::to_string(m_port));
                        if (r.endpoints.size() >= 16)
                            break;
                    }
                    m_local = r.endpoints;
                    // What the NAT gives the WireGuard port first: the one way in a peer beyond it has.
                    if (!m_reflexive.empty() &&
                        std::find(r.endpoints.begin(), r.endpoints.end(), m_reflexive) == r.endpoints.end())
                        r.endpoints.insert(r.endpoints.begin(), m_reflexive);
                    // And what the router maps to it on request, which holds for every peer, whatever the NAT.
                    if (const std::string& mapped = m_portmap.mapped();
                        !mapped.empty() && std::find(r.endpoints.begin(), r.endpoints.end(), mapped) == r.endpoints.end())
                        r.endpoints.insert(r.endpoints.begin(), mapped);
                    if (r.endpoints.size() > 16)
                        r.endpoints.resize(16);
                    if (r.endpoints == m_reported)
                        return;
                    m_reported = r.endpoints;
                    m_link->send(kind::report, encode(r));
                    flush();
                });
}

// ─── names ───────────────────────────────────────────────────────────────────

void node_run::tend_dns()
{
    if (m_stopped)
        return;
    for (auto it = m_children_done.begin(); it != m_children_done.end();)
        it = (*it)->done() ? m_children_done.erase(it) : it + 1;
    if (m_child)
        m_child->tick();
    // The stub on this node's own addresses, once its interface holds them, and again when they change.
    const std::string on = m_self.v4.family ? block_text(m_self.v4, false) : std::string();
    if (!on.empty() && m_ifindex && on != m_dns_on && wall::now_sec() >= m_dns_retry)
    {
        std::string why;
        ip_block v4 = m_self.v4, v6 = m_self.v6;
        v4.bits = 32;
        v6.bits = 128;
        if (m_dns.open(v4, v6, why))
        {
            m_dns_on = on;
            if (m_have_map)
                m_dns.names(m_map, m_self);
        }
        else
        {
            m_dns_retry = wall::now_sec() + 5;
            // Said once in five minutes, as it is tried again every five seconds.
            if (wall::now_sec() - m_dns_warned >= 300)
            {
                m_dns_warned = wall::now_sec();
                LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no names answered: " + why).c_str());
            }
        }
    }
    if (!m_dns.is_open() || m_dns.suffix_text().empty() || m_child)
        return;
    if (m_owner.get_no_dns() && m_resolved_for.empty())
    {
        m_resolved = "left as it is (--no-dns)";
        return;
    }
    // resolvectl where systemd-resolved runs, or the one a test names.
    std::string tool = settings::text("SOCKETLEY_RESOLVECTL") ? settings::text("SOCKETLEY_RESOLVECTL") : "";
    if (tool.empty())
    {
        std::error_code ec;
        if (!std::filesystem::exists("/run/systemd/resolve/io.systemd.Resolve", ec))
        {
            m_resolved = "not running; ask the stub at " + m_dns_on + " directly";
            return;
        }
        for (const char* p : {"/usr/bin/resolvectl", "/bin/resolvectl"})
            if (::access(p, X_OK) == 0 && tool.empty())
                tool = p;
        if (tool.empty())
        {
            m_resolved = "running, without resolvectl to tell it";
            return;
        }
    }
    // --no-dns given to a node that had told resolved: what it was told is taken back.
    // The interface answers the network's own names, each zone the coordination names a server for, and, where it
    // names one for every other name, all of them: then the interface is the machine's way for names.
    std::vector<std::string> domains{m_dns.suffix_text()};
    for (const std::string& z : m_dns.zones())
        domains.push_back("~" + z);
    if (m_dns.takes_all())
        domains.push_back("~.");
    std::string all;
    for (const std::string& d : domains)
        all += " " + d;
    const std::string key = m_owner.get_no_dns() ? "revert " + tool + " " + m_ifname
                                                 : tool + " " + m_ifname + " " + m_dns_on + " " +
                                                       block_text(m_self.v6, false) + all;
    if (key == m_resolved_for || key == m_resolvectl_key || wall::now_sec() < m_resolved_retry)
        return;
    // The interface's server and its domain, a routing and search domain, and no default route for other names.
    m_resolvectl_key = key;
    if (m_owner.get_no_dns())
        m_resolvectl_queue = {{tool, "revert", m_ifname}};
    else
    {
        std::vector<std::string> domain{tool, "domain", m_ifname};
        domain.insert(domain.end(), domains.begin(), domains.end());
        m_resolvectl_queue = {{tool, "dns", m_ifname, m_dns_on, block_text(m_self.v6, false)},
                              std::move(domain),
                              {tool, "default-route", m_ifname, m_dns.takes_all() ? "true" : "false"}};
    }
    m_resolved = "being told";
    resolvectl_next();
}

void node_run::resolvectl_next()
{
    if (m_resolvectl_queue.empty())
    {
        m_resolved = m_resolvectl_key.starts_with("revert ") ? std::string("left as it is (--no-dns)")
                                                             : "told: " + m_ifname + " answers *." + m_dns.suffix_text();
        m_resolved_for = m_resolvectl_key.starts_with("revert ") ? std::string() : m_resolvectl_key;
        m_resolvectl_key.clear();
        return;
    }
    proc::plan p;
    p.argv = std::move(m_resolvectl_queue.front());
    m_resolvectl_queue.erase(m_resolvectl_queue.begin());
    p.path = p.argv.front();
    p.argv.front() = "resolvectl";
    p.env = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"};
    const std::string what = p.argv.size() > 1 ? p.argv[1] : std::string();
    std::string why;
    m_child = proc::child::start(m_loop, p, why);
    if (!m_child)
    {
        m_resolved = "not told: " + why;
        m_resolvectl_queue.clear();
        m_resolvectl_key.clear();
        return;
    }
    m_child->on_exit = [this, what](int status) {
        // Freed once the ring has let go of it, never here.
        m_children_done.push_back(std::move(m_child));
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        {
            m_resolved = "not told: resolvectl " + what + " exited " +
                         (WIFEXITED(status) ? std::to_string(WEXITSTATUS(status)) : std::string("on a signal"));
            m_resolvectl_queue.clear();
            // Tried again a minute on.
            m_resolvectl_key.clear();
            m_resolved_retry = wall::now_sec() + 60;
            return;
        }
        if (!m_stopped)
            resolvectl_next();
    };
}

// ─── STUN ────────────────────────────────────────────────────────────────────

void node_run::ask_stun()
{
    m_stun_asked = wall::now_sec();
    sockaddr_storage far{};
    if (!m_dial || !m_dial->far_address(far) || (far.ss_family != AF_INET && !(far.ss_family == AF_INET6 && wg_has_v6())))
        return;
    m_stun_to = far;
    if (far.ss_family == AF_INET)
        reinterpret_cast<sockaddr_in&>(m_stun_to).sin_port = htons(m_self.stun);
    else
        reinterpret_cast<sockaddr_in6&>(m_stun_to).sin6_port = htons(m_self.stun);
    stun::txid id;
    if (!random_bytes(id.b, sizeof id.b))
        return;
    std::memcpy(m_stun_tx, id.b, sizeof m_stun_tx);
    uint8_t req[32];
    const size_t n = stun::write_binding_request(req, sizeof req, id, true);
    if (n && wg_send(m_stun_to, std::string_view(reinterpret_cast<const char*>(req), n)))
        ++m_c.stun_asked;
}

std::string node_run::nat_text() const
{
    std::vector<sockaddr_storage> own;
    for (const std::string& e : m_local)
        if (sockaddr_storage a{}; literal(e, a))
            own.push_back(a);
    const nat::verdict v = nat::classify(m_nat_seen, own);
    return std::string("mapping ") + nat::name_of(v.map) + ", port " + (v.port_preserved ? "kept" : "changed") + " (" +
           v.why + ")";
}

void node_run::observed(const sockaddr_storage& server, const sockaddr_storage& mapped)
{
    nat::observation o;
    o.server = server;
    o.mapped = mapped;
    o.local_port = m_port;
    // One per server, the newest, so a chatty peer does not crowd the others out.
    std::erase_if(m_nat_seen, [&](const nat::observation& x) { return endpoint_text(x.server) == endpoint_text(server); });
    m_nat_seen.push_back(o);
    if (m_nat_seen.size() > 16)
        m_nat_seen.erase(m_nat_seen.begin());
}

void node_run::on_stun(const sockaddr_storage& from, std::string_view packet)
{
    stun::message_view m;
    sockaddr_storage seen{};
    // Only the answer to this node's last question, from where it was asked.
    if (endpoint_text(from) != endpoint_text(m_stun_to) ||
        stun::read({reinterpret_cast<const uint8_t*>(packet.data()), packet.size()}, m) != stun::parse::ok ||
        m.type != stun::binding_success || m.classic || std::memcmp(m.id.b, m_stun_tx, sizeof m_stun_tx) != 0 ||
        !stun::mapped_address(m, seen) || seen.ss_family != from.ss_family)
        return;
    std::memset(m_stun_tx, 0, sizeof m_stun_tx);
    ++m_c.stun_answered;
    observed(from, seen);
    const std::string mine = endpoint_text(seen);
    if (mine == m_reflexive)
        return;
    m_reflexive = mine;
    // A new address is reported now, not with the next round.
    report_endpoints();
}

// ─── relays of their own ────────────────────────────────────────────────────

void relay_link::upgraded(std::string_view head, std::string_view rest)
{
    std::string msg2, payload;
    welcome w;
    noise::cipher_state send, recv;
    if (!hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) || !hs->read_message(msg2, payload) ||
        !decode(payload, w) || !hs->split(send, recv))
    {
        why = "its answer is not the one its key makes";
        dial->close();
        return;
    }
    hs.reset();
    l = std::make_unique<link>(true, noise::transport(std::move(send), std::move(recv)), run);
    l->last_heard = wall::now_sec();
    took_us = mono_us() - dialled_us;
    used_ms = wall::now_ms();
    fails = 0;
    why.clear();
    if (!rest.empty())
        data(rest);
}

void relay_link::data(std::string_view bytes)
{
    if (!l)
        return;
    l->last_heard = wall::now_sec();
    if (!l->feed(bytes))
    {
        dial->close();
        return;
    }
    run.relay_flush(*this);
}

void relay_link::refused(std::string_view status_line, std::string_view body)
{
    const std::string text = std::string(trim_blanks(body.substr(0, body.find('\n'))));
    const std::string said = std::string(status_line) + (text.empty() ? "" : ": " + text);
    if (said != why)
        LOG_WARN(("mesh " + std::string(run.m_owner.get_name()) + ": the relay " + info.name + " refused this node: " + said).c_str());
    why = said;
    // Asked again in a minute: the coordination tells a relay of a new node within a second or two.
    next_dial_ms = wall::now_ms() + 60000;
}

void relay_link::gone(std::string_view said)
{
    ++fails;
    l.reset();
    hs.reset();
    if (why.empty())
        why = std::string(said);
    next_dial_ms = std::max(next_dial_ms, wall::now_ms() + 5000);
}

relay_link* node_run::relay_of(uint32_t id)
{
    const auto it = m_relays.find(id);
    return it == m_relays.end() ? nullptr : it->second.get();
}

void node_run::relay_dial(relay_link& r)
{
    if (m_stopped || !r.dial->idle() || wall::now_ms() < r.next_dial_ms)
        return;
    r.hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(m_machine, r.info.key, upgrade_token));
    hello h;
    h.node_key = m_node.pub;
    std::string msg1;
    if (!r.hs->write_message(encode(h), msg1))
        return;
    r.dialled_us = mono_us();
    r.dial->dial("GET /.mesh/relay HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                 "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                 "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
}

void node_run::relay_flush(relay_link& r)
{
    if (!r.l || !r.dial->is_upgraded() || !r.l->has_output())
        return;
    std::string out;
    if (!r.l->take(out))
    {
        r.dial->close();
        return;
    }
    r.dial->send(out);
}

bool node_run::relay_send(uint32_t peer, std::string_view bytes)
{
    uint32_t home = 0;
    for (const peer_info& p : m_map.peers)
        if (p.id == peer)
            home = p.home;
    if (relay_link* r = home ? relay_of(home) : nullptr)
    {
        r->used_ms = wall::now_ms();
        if (r->l && r->dial->is_upgraded())
        {
            const bool sent = r->l->send_datagram(peer, bytes, r->dial->backlog());
            relay_flush(*r);
            return sent;
        }
        // Linked to with this packet, which goes the coordination's way meanwhile.
        relay_dial(*r);
    }
    const bool sent = m_link && m_link->send_datagram(peer, bytes, m_dial ? m_dial->backlog() : 0);
    flush();
    return sent;
}

void node_run::tend_relays()
{
    if (m_stopped || m_state != state::running)
        return;
    const int64_t now = wall::now_sec(), now_ms = wall::now_ms();
    // Each relay the netmap names has its place; one it names no longer has its link closed.
    for (const relay_info& y : m_map.relays)
    {
        auto& r = m_relays[y.id];
        if (!r)
        {
            r = std::make_unique<relay_link>(*this);
            r->dial = std::make_unique<net::upgrade_dial>(m_loop, this, m_owner, *r);
        }
        if (r->info.url != y.url || r->info.key != y.key)
        {
            std::string why;
            r->dial->close();
            r->took_us = -1;
            if (!r->dial->target(y.url, why))
                r->why = why;
        }
        r->info = y;
    }
    const auto named = [&](uint32_t id) {
        return std::any_of(m_map.relays.begin(), m_map.relays.end(), [&](const relay_info& y) { return y.id == id; });
    };
    // Every relay is tried once in five minutes for how near it is, and at once while this node has no home.
    const bool try_all = !m_map.relays.empty() && now - m_relays_tried >= (m_home ? 300 : 5);
    if (try_all)
        m_relays_tried = now;
    relay_link* best = nullptr;
    for (auto& [id, r] : m_relays)
    {
        if (!named(id))
        {
            if (!r->dial->idle())
                r->dial->close();
            continue;
        }
        r->dial->trim(now);
        if (r->l)
        {
            if (now - r->l->last_heard > silent_limit_s)
            {
                r->dial->close();
                continue;
            }
            if (now - r->l->last_ping >= ping_every_s)
            {
                r->l->last_ping = now;
                r->l->ping();
                relay_flush(*r);
            }
            // A peer's home nothing was sent through for a minute is let go; this node's own is kept.
            if (id != m_home && now_ms - r->used_ms > 60000)
            {
                r->dial->close();
                continue;
            }
            if (!best || r->took_us < best->took_us)
                best = r.get();
        }
        else if (try_all || id == m_home)
            relay_dial(*r);
    }
    // The nearest relay that stands is the home; another takes its place only when the home is gone or the other
    // links in well under the time the home took.
    relay_link* home = m_home ? relay_of(m_home) : nullptr;
    if (home && (!named(m_home) || (!home->l && home->fails >= 2)))
        home = nullptr;
    if (best && (!home || !home->l || (best != home && best->took_us * 10 < home->took_us * 7)))
        home = best;
    const uint32_t chosen = home ? home->info.id : 0;
    if (chosen != m_home)
    {
        m_home = chosen;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": " +
                  (chosen ? "listens at the relay " + home->info.name : std::string("listens at the coordination's relay"))).c_str());
    }
    if (m_link && m_home_said != m_home)
    {
        m_home_said = m_home;
        m_link->send(kind::home, encode_home(m_home));
        flush();
    }
}

void node_run::tend_udp_ways()
{
    if (m_stopped || m_state != state::running)
        return;
    const int64_t now = wall::now_sec(), now_ms = wall::now_ms();
    std::erase_if(m_udp_stale, [&](const auto& s) { return now - s.second > 300; });
    bool changed = false;
    for (auto it = m_udp_ways.begin(); it != m_udp_ways.end();)
    {
        udp_way& w = it->second;
        if (w.expires <= now)
        {
            if (w.at.ss_family)
                m_udp_stale.push_back({w.at, now});
            it = m_udp_ways.erase(it);
            changed = true;
            continue;
        }
        relay_link* r = relay_of(w.relay);
        // The relay's address as this node reaches it: that of its link to it, made for this if there is none.
        if (!w.at.ss_family && r)
        {
            r->used_ms = now_ms;
            sockaddr_storage far{};
            if (r->l && r->dial->far_address(far))
            {
                if (far.ss_family == AF_INET)
                    reinterpret_cast<sockaddr_in&>(far).sin_port = htons(w.port);
                else
                    reinterpret_cast<sockaddr_in6&>(far).sin6_port = htons(w.port);
                w.at = far;
                w.since_ms = now_ms;
                changed = true;
            }
            else
                relay_dial(*r);
        }
        // A bind every five seconds: it tells the relay where this node is, again after its address changed, and
        // keeps a NAT's mapping for the port.
        if (w.at.ss_family && r && m_disco_ok && now_ms - w.bound_ms >= 5000)
        {
            std::string bind;
            if (disco::seal_bind(m_disco, r->info.key, w.id, bind))
                wg_send(w.at, bind);
            w.bound_ms = now_ms;
        }
        // Twenty seconds with no handshake through it: UDP to the relay does not go, and the relay's link carries.
        if (w.at.ss_family && !w.failed && now_ms - w.since_ms > 20000)
            for (const peer_info& p : m_map.peers)
                if (p.id == it->first)
                    for (const wg::peer_state& k : m_device.peers)
                        if (k.pub == p.key && k.last_handshake_s * 1000 < w.since_ms)
                        {
                            w.failed = true;
                            m_udp_stale.push_back({w.at, now});
                            changed = true;
                        }
        ++it;
    }
    // A peer no way was found to in ten seconds of looking, where a relay gives sessions: asked for by the node with
    // the lower id, once a minute, so the pair asks once.
    const bool given = m_disco_ok && std::any_of(m_map.relays.begin(), m_map.relays.end(), [](const relay_info& y) { return y.udp; });
    if (given && m_link)
        for (const peer_info& p : m_map.peers)
        {
            if (p.member || !p.hub.empty() || !p.online || p.id < m_self.id || m_udp_ways.contains(p.id))
                continue;
            const auto ps = m_paths.find(p.id);
            if (ps == m_paths.end() || ps->second.confirmed || !ps->second.tried_since || now - ps->second.tried_since < 10)
                continue;
            int64_t& asked = m_udp_asked[p.id];
            if (now - asked < 60)
                continue;
            asked = now;
            m_link->send(kind::relay_ask, encode_ask(p.id));
            flush();
        }
    if (changed)
        reconcile();
}

std::string node_run::home_text() const
{
    const auto it = m_relays.find(m_home);
    return m_home && it != m_relays.end() ? it->second->info.name : std::string("coordination");
}

// ─── the relay's shims ──────────────────────────────────────────────────────

shim* node_run::shim_for(uint32_t peer)
{
    if (const auto it = m_shims.find(peer); it != m_shims.end())
        return &it->second;
    std::string why;
    sockaddr_storage at = loopback(0);
    socklen_t len = sizeof(sockaddr_in);
    auto io = net::open_udp(at, len, false, shim_buf, why);
    if (!io || ::getsockname(io->fd, reinterpret_cast<sockaddr*>(&at), &len) < 0)
    {
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no loopback socket for a relayed peer: " +
                  (io ? std::string(std::strerror(errno)) : why)).c_str());
        if (io)
            m_udp.retire(std::move(io));
        return nullptr;
    }
    // Only what the kernel's WireGuard sent goes on: from this machine's loopback and its port.
    io->got = [this, peer](net::udp_port& u, std::string_view bytes) {
        const auto& from = reinterpret_cast<const sockaddr_in&>(u.from);
        if (from.sin_family != AF_INET || from.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || ntohs(from.sin_port) != m_port)
            return;
        if (relay_send(peer, bytes))
            ++m_c.relay_out;
        else
            ++m_c.relay_dropped;
    };
    shim& s = m_shims[peer];
    s.port = ntohs(reinterpret_cast<sockaddr_in&>(at).sin_port);
    s.io = std::move(io);
    m_udp.arm(*s.io);
    return &s;
}

void node_run::datagram(link&, uint32_t flow, std::string_view bytes)
{
    if (bytes.starts_with(disco::magic))
    {
        on_disco(nullptr, bytes);
        return;
    }
    // A packet the relay brought from peer `flow`, handed to the kernel from that peer's shim.
    shim* s = shim_for(flow);
    if (!s)
    {
        ++m_c.relay_dropped;
        return;
    }
    const sockaddr_storage wg = loopback(m_port);
    if (::sendto(s->io->fd, bytes.data(), bytes.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&wg),
                 sizeof(sockaddr_in)) < 0)
        ++m_c.relay_dropped;
    else
        ++m_c.relay_in;
}

// ─── what it says ───────────────────────────────────────────────────────────

size_t node_run::conn_count() const
{
    return m_link ? 1 : 0;
}

// A line of figures a peer, by its name: the 256 with the most traffic, so a large network's node stays a bounded scrape.
std::string node_run::peer_lines() const
{
    struct row
    {
        const peer_info* p;
        const wg::peer_state* k;
    };
    std::vector<row> rows;
    for (const peer_info& p : m_map.peers)
        for (const wg::peer_state& k : m_device.peers)
            if (k.pub == p.key)
                rows.push_back({&p, &k});
    if (rows.size() > 256)
    {
        std::partial_sort(rows.begin(), rows.begin() + 256, rows.end(),
                          [](const row& a, const row& b) { return a.k->rx + a.k->tx > b.k->rx + b.k->tx; });
        rows.resize(256);
    }
    const int64_t now = wall::now_sec();
    std::string out;
    for (const row& r : rows)
    {
        const bool loop = r.k->endpoint.ss_family == AF_INET &&
                          reinterpret_cast<const sockaddr_in&>(r.k->endpoint).sin_addr.s_addr == htonl(INADDR_LOOPBACK);
        const auto way = m_udp_ways.find(r.p->id);
        const bool udp = way != m_udp_ways.end() && endpoint_text(way->second.at) == endpoint_text(r.k->endpoint);
        const int path = !r.k->endpoint.ss_family ? 0 : loop ? 3 : udp ? 2 : 1;
        out += "peer_rx_" + r.p->name + ":" + std::to_string(r.k->rx) + "\npeer_tx_" + r.p->name + ":" +
               std::to_string(r.k->tx) + "\npeer_path_" + r.p->name + ":" + std::to_string(path) + "\n";
        if (r.k->last_handshake_s)
            out += "peer_handshake_age_" + r.p->name + ":" + std::to_string(std::max<int64_t>(0, now - r.k->last_handshake_s)) + "\n";
    }
    return out;
}

void node_run::look_anycast(int64_t now)
{
    if (now - m_anycast_looked < 2)
        return;
    m_anycast_looked = now;
    const auto root = socketley_paths::resolve().state_dir;
    std::vector<ip_block> up;
    std::string said;
    for (std::string_view list = m_owner.get_anycast(); !list.empty();)
    {
        const std::string name(trim_blanks(take_item(list)));
        if (name.empty())
            continue;
        // The address is the runtime's --bind as its daemon keeps it; the health is what its --health last wrote.
        std::string state, health;
        json::jvalue d;
        ip_block a;
        if (!read_file((root / (name + ".json")).string(), state, {.missing_ok = true, .max_bytes = 1 << 20}, nullptr) ||
            state.empty() || !json::json_reader(state).document(d))
        {
            said += name + " is no runtime of this daemon; ";
            continue;
        }
        if (!ip_block::parse(json::string_of(d, "bind"), a) || a.bits != (a.family == AF_INET ? 32 : 128))
        {
            said += name + " has no --bind address to offer; ";
            continue;
        }
        if (!read_file((root / "dns" / (name + ".resolver") / "health").string(), health, {.missing_ok = true}, nullptr) ||
            health.empty())
        {
            said += name + " writes no health (--health); ";
            continue;
        }
        int64_t checked = 0;
        if (const size_t at = health.find("\nchecked "); at != std::string::npos)
            parse_whole(std::string_view(health).substr(at + 9, health.find('\n', at + 9) - at - 9), checked);
        // A health file nobody wrote for a minute is a resolver that stopped without a word: down as well.
        if (health.starts_with("up") && now - checked <= 60)
            up.push_back(a);
    }
    if (said != m_anycast_said)
    {
        m_anycast_said = said;
        if (!said.empty())
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": --anycast: " + said.substr(0, said.size() - 2)).c_str());
    }
    std::vector<std::string> was, now_up;
    for (const ip_block& b : m_anycast_up)
        was.push_back(block_text(b));
    for (const ip_block& b : up)
        now_up.push_back(block_text(b));
    if (was == now_up)
        return;
    for (const std::string& b : now_up)
        if (std::find(was.begin(), was.end(), b) == was.end())
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": anycast " + b + " offered, its resolver is up").c_str());
    for (const std::string& b : was)
        if (std::find(now_up.begin(), now_up.end(), b) == now_up.end())
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": anycast " + b + " withdrawn, its resolver is down").c_str());
    m_anycast_up = std::move(up);
    ++m_c.anycast_changes;
    // The offer goes to the coordination with the next hello, which the node makes at once.
    if (m_link && m_dial)
    {
        m_redial_now = true;
        m_dial->close();
    }
}

std::string node_run::stats() const
{
    size_t relayed = 0, direct = 0;
    for (const wg::peer_state& p : m_device.peers)
    {
        if (p.endpoint.ss_family == AF_INET &&
            reinterpret_cast<const sockaddr_in&>(p.endpoint).sin_addr.s_addr == htonl(INADDR_LOOPBACK))
            ++relayed;
        else if (p.endpoint.ss_family)
            ++direct;
    }
    const char* st = m_state == state::running      ? "running"
                     : m_state == state::pending    ? "pending"
                     : m_state == state::needs_login ? "needs-login"
                     : m_state == state::refused    ? "refused"
                                                    : "connecting";
    return std::string("mode:node\nstate:") + st + "\ninterface:" + m_ifname + "\naddress:" +
           block_text(m_self.v4, false) + "\npeers:" + std::to_string(m_device.peers.size()) +
           "\npeers_direct:" + std::to_string(direct) + "\npeers_relayed:" + std::to_string(relayed) +
           "\nnetmaps:" + std::to_string(m_c.netmaps) + "\nnetlink_errors:" + std::to_string(m_c.netlink_errors) +
           "\nrelay_in:" + std::to_string(m_c.relay_in) + "\nrelay_out:" + std::to_string(m_c.relay_out) +
           "\nrelay_dropped:" + std::to_string(m_c.relay_dropped) + "\nflows:" + std::to_string(m_flows_seen) + "\nportmap:" + m_portmap.text() + "\nportmaps:" + std::to_string(m_portmap.mapped().empty() ? 0 : 1) +
           (m_user ? "\ndatapath:user\nuser_tun_reads:" + std::to_string(m_user->c.tun_reads) +
                         "\nuser_tun_packets:" + std::to_string(m_user->c.tun_packets) +
                         "\nuser_udp_reads:" + std::to_string(m_user->c.udp_reads) +
                         "\nuser_udp_datagrams:" + std::to_string(m_user->c.udp_datagrams) +
                         "\nuser_gso_sends:" + std::to_string(m_user->c.gso_sends) +
                         "\nuser_sends:" + std::to_string(m_user->c.sends) +
                         "\nuser_send_failed:" + std::to_string(m_user->c.send_failed) +
                         "\nuser_no_peer:" + std::to_string(m_user->c.no_peer) +
                         "\nuser_joined:" + std::to_string(m_user->joined().joined) +
                         "\nuser_tun_writes:" + std::to_string(m_user->joined().written) +
                         "\nuser_ms_tun:" + std::to_string(m_user->c.ns_tun / 1'000'000) +
                         "\nuser_ms_send:" + std::to_string(m_user->c.ns_send / 1'000'000) +
                         "\nuser_ms_udp:" + std::to_string(m_user->c.ns_udp / 1'000'000) +
                         "\nuser_ms_write:" + std::to_string(m_user->c.ns_write / 1'000'000) +
                         (m_user->device() ? "\nuser_handshakes:" + std::to_string(m_user->device()->c.handshakes_done) +
                                                 "\nuser_bad_mac:" + std::to_string(m_user->device()->c.bad_mac) +
                                                 "\nuser_undecryptable:" + std::to_string(m_user->device()->c.undecryptable) +
                                                 "\nuser_not_allowed:" + std::to_string(m_user->device()->c.not_allowed) +
                                                 "\nuser_dishonest:" + std::to_string(m_user->device()->c.dishonest)
                                           : std::string())
                   : std::string("\ndatapath:kernel")) +
           "\nhome_relay:" + home_text() + "\nudp_ways:" + std::to_string(m_udp_ways.size()) + "\nrelays:" +
           std::to_string(m_map.relays.size()) +
           "\nfilter:" + (m_filter_set ? "policy" : m_have_map && m_map.filtered ? "failed" : "open") +
           "\nfilter_rules:" + std::to_string(m_filter_rules) + "\nfilter_changes:" + std::to_string(m_c.filter_changes) +
           "\nfilter_errors:" + std::to_string(m_c.filter_errors) +
           "\nfirewall:" + (m_firewall.empty() ? std::string("none") : m_firewall) + "\nlinked:" + (m_link ? "1" : "0") +
           "\ndisco:" + (m_disco_ok ? "1" : "0") + "\ndisco_pings:" + std::to_string(m_c.disco_pings) +
           "\ndisco_pongs:" + std::to_string(m_c.disco_pongs) + "\ndirects_found:" + std::to_string(m_c.directs_found) +
           "\nreflexive_pings:" + std::to_string(m_c.reflexive_pings) +
           "\ndirects_lost:" + std::to_string(m_c.directs_lost) + "\nstun_asked:" + std::to_string(m_c.stun_asked) +
           "\nstun_answered:" + std::to_string(m_c.stun_answered) +
           "\nreflexive:" + (m_reflexive.empty() ? std::string("none") : m_reflexive) +
           "\ndns:" + (m_dns.is_open() ? m_dns_on : std::string("off")) + "\ndns_answered:" +
           std::to_string(m_dns.c.answered) + "\ndns_nxdomain:" + std::to_string(m_dns.c.nxdomain) + "\ndns_forwarded:" +
           std::to_string(m_dns.c.forwarded) + "\ndns_forward_failed:" + std::to_string(m_dns.c.forward_failed) +
           "\ndns_tcp:" + std::to_string(m_dns.c.tcp) + "\ndns_forward:" +
           (m_dns.rules_text().empty() ? std::string("-") : m_dns.rules_text()) +
           "\nresolved:" + m_resolved + "\nnat:" + nat_text() + "\nroutes_offered:" +
           std::to_string(m_advertised.size() - (m_owner.get_advertise_exit_node() ? 2 : 0)) + "\nexit_node:" + exit_text() +
           "\nanycast:" + [&] {
               std::string a;
               for (const ip_block& b : m_anycast_up)
                   a += (a.empty() ? "" : ",") + block_text(b);
               return a.empty() ? std::string("-") : a;
           }() + "\nanycast_changes:" + std::to_string(m_c.anycast_changes) +
           "\nexit_changes:" + std::to_string(m_c.exit_changes) +
           "\ncert:" + (m_cert_state.empty() ? std::string("-") : m_cert_state) + "\ncerts:" + std::to_string(m_c.certs) +
           "\nbirthdays:" + std::to_string(m_c.birthdays) + "\nbirthday_found:" + std::to_string(m_c.birthday_found) +
           "\nprobes_refused:" + std::to_string(m_c.probes_refused) +
           "\nprobes_heard:" + std::to_string(m_c.probes_heard) +
           "\npins:" + std::to_string(m_pins.size()) +
           "\nroutes_taken:" + std::to_string(m_routes_now.size()) + "\n" + peer_lines();
}

void node_run::call(uint64_t ticket, std::string_view verb_and_args)
{
    std::string out;
    bool ok = true;
    const std::string_view v = verb_and_args.substr(0, verb_and_args.find('\n'));
    const std::string_view arg = verb_and_args.find('\n') == std::string_view::npos
                                     ? std::string_view{}
                                     : verb_and_args.substr(verb_and_args.find('\n') + 1);
    if (v == "ping")
    {
        std::string why;
        if (start_verb_ping(ticket, arg, why))
            return;
        ok = false;
        out = why + "\n";
    }
    else if (v == "netcheck")
    {
        // What this node's network lets it do, from what it has measured already: STUN's answer, the pongs of its
        // peers, its sockets and its link.
        size_t direct = 0, relayed = 0;
        for (const wg::peer_state& p : m_device.peers)
        {
            const bool loop = p.endpoint.ss_family == AF_INET &&
                              reinterpret_cast<const sockaddr_in&>(p.endpoint).sin_addr.s_addr == htonl(INADDR_LOOPBACK);
            direct += p.endpoint.ss_family && !loop;
            relayed += loop;
        }
        std::string local;
        for (const std::string& e : m_local)
            local += (local.empty() ? "" : ", ") + e;
        out = "coordination: " + m_pin.to + (m_link ? ", linked" : ", not linked") + "\n" +
              "udp: " + (!m_disco_ok ? std::string("no raw socket, so no direct ways are looked for (CAP_NET_RAW)")
                         : !m_self.stun ? std::string("the coordination answers no STUN (--stun 0), so only what peers see is known")
                         : m_c.stun_answered ? std::string("yes, STUN answered")
                                             : std::string("no STUN answer yet: UDP to the coordination may be blocked")) +
              "\nipv6: " + (wg_has_v6() ? "yes" : "no") + "\naddresses: " + (local.empty() ? "none" : local) +
              "\nas the internet sees it: " + (m_reflexive.empty() ? std::string("unknown") : m_reflexive) + "\nnat: " +
              nat_text() + "\npeers: " + std::to_string(direct) + " direct, " + std::to_string(relayed) +
              " through the relay\nportmap: " + m_portmap.text() + "\nfirewall: " +
              (m_firewall.empty() ? std::string("none in the way") : m_firewall) + "\n";
        // Each relay of its own: how long a link to it took to stand, and which this node listens at.
        for (const relay_info& y : m_map.relays)
        {
            const auto it = m_relays.find(y.id);
            const relay_link* r = it == m_relays.end() ? nullptr : it->second.get();
            out += "relay " + y.name + (y.region.empty() ? std::string() : " (" + y.region + ")") + " " + y.url + ": " +
                   (r && r->took_us >= 0 ? "linked in " + std::to_string(r->took_us / 1000) + " ms" : std::string("not linked")) +
                   (r && r->took_us < 0 && !r->why.empty() ? ", " + r->why : std::string()) +
                   (y.id == m_home ? ", this node's home" : "") + "\n";
        }
    }
    else if (v == "whois")
    {
        // A member of the network by its address or its name: itself, a peer, or a static member.
        ip_block want;
        const bool by_address = ip_block::parse(arg, want);
        const auto is = [&](const std::string& name, const ip_block& a4, const ip_block& a6) {
            const auto same = [&](const ip_block& a) {
                return a.family && a.family == want.family && std::memcmp(a.addr, want.addr, a.family == AF_INET ? 4 : 16) == 0;
            };
            return by_address ? same(a4) || same(a6) : name == arg;
        };
        const auto line = [](const std::string& name, const ip_block& a4, const ip_block& a6, const std::string& user,
                             const std::string& tags, const char* what) {
            return name + "\t" + block_text(a4, false) + "\t" + block_text(a6, false) + "\t" +
                   (user.empty() ? "-" : user) + "\t" + (tags.empty() ? "-" : tags) + "\t" + what + "\n";
        };
        if (arg.empty())
        {
            ok = false;
            out = "whois <address or name>\n";
        }
        else if (is(m_self.name, m_self.v4, m_self.v6))
            out = line(m_self.name, m_self.v4, m_self.v6, {}, std::string(m_owner.get_tags()), "this node");
        else
        {
            for (const peer_info& p : m_map.peers)
                if (is(p.name, p.v4, p.v6))
                    out = line(p.name, p.v4, p.v6, p.user, p.tags, p.member ? "member" : "node");
            if (out.empty())
            {
                ok = false;
                out = "no member of the network this node sees is " + std::string(arg) + "\n";
            }
        }
    }
    else if (v == "wireguard")
    {
        // The interface as `wg show <interface> dump` gives it, whichever WireGuard carries it: the device's line, then a
        // line a peer, tab-separated; the private key never.
        if (m_user)
            m_device = m_user->snapshot();
        out = "(hidden)\t" + base64::encode(std::string_view(reinterpret_cast<const char*>(m_node.pub.data()), 32)) + "\t" +
              std::to_string(m_port) + "\t" + (m_table ? std::to_string(m_table) : std::string("off")) + "\n";
        const int64_t now = wall::now_sec();
        for (const wg::peer_state& k : m_device.peers)
        {
            std::string allowed;
            for (const ip_block& b : k.allowed)
                allowed += (allowed.empty() ? "" : ",") + block_text(b);
            out += base64::encode(std::string_view(reinterpret_cast<const char*>(k.pub.data()), 32)) + "\t(none)\t" +
                   (k.endpoint.ss_family ? endpoint_text(k.endpoint) : std::string("(none)")) + "\t" +
                   (allowed.empty() ? std::string("(none)") : allowed) + "\t" +
                   std::to_string(k.last_handshake_s > 0 && k.last_handshake_s <= now ? k.last_handshake_s : 0) + "\t" +
                   std::to_string(k.rx) + "\t" + std::to_string(k.tx) + "\t" +
                   (k.keepalive ? std::to_string(k.keepalive) : std::string("off")) + "\n";
        }
    }
    else if (v == "peers" || v == "status")
    {
        const int64_t now = wall::now_sec();
        const char* st = m_state == state::running      ? "running"
                         : m_state == state::pending    ? "pending"
                         : m_state == state::needs_login ? "needs-login"
                         : m_state == state::refused    ? "refused"
                                                        : "connecting";
        // A field not known yet is "-", so a reader splitting on blanks finds the address where it always is.
        const auto known = [](std::string s) { return s.empty() ? std::string("-") : s; };
        // A device in the process is read now, as the wireguard verb reads it, not at the last periodic read.
        if (m_user)
            m_device = m_user->snapshot();
        out = "# " + std::string(m_owner.get_name()) + " " + st + " as " + known(m_self.name) + " " +
              known(block_text(m_self.v4, false)) + " on " + known(m_ifname) + (m_why.empty() ? "" : ": " + m_why) + "\n";
        if (v == "status")
        {
            out += "# linked " + std::string(m_link ? "yes" : "no") + ", policy " +
                   (m_filter_set ? "held (" + std::to_string(m_filter_rules) + " rules in nftables)"
                    : m_have_map && m_map.filtered ? "NOT held: " + m_filter_error
                                                   : std::string("none, every peer let in")) +
                   "\n# firewall " + (m_firewall.empty() ? std::string("none in the way") : m_firewall) + "\n# dns " +
                   (m_dns.is_open() ? "*." + m_dns.suffix_text() + " answered on " + m_dns_on : std::string("not yet answered")) +
                   ", systemd-resolved " + m_resolved + "\n# nat " + nat_text() + "\n";
        }
        out += "NAME\tADDRESS\tPATH\tENDPOINT\tHANDSHAKE\tRX\tTX\n";
        for (const peer_info& p : m_map.peers)
        {
            const wg::peer_state* k = nullptr;
            for (const wg::peer_state& x : m_device.peers)
                if (x.pub == p.key)
                    k = &x;
            std::string path = "-";
            const auto way = m_udp_ways.find(p.id);
            if (k && k->endpoint.ss_family)
                path = (k->endpoint.ss_family == AF_INET &&
                        reinterpret_cast<const sockaddr_in&>(k->endpoint).sin_addr.s_addr == htonl(INADDR_LOOPBACK))
                           ? "relay"
                           : way != m_udp_ways.end() && endpoint_text(way->second.at) == endpoint_text(k->endpoint) ? "udp-relay"
                                                                                                                   : "direct";
            else if (p.member)
                path = "member";
            out += known(p.name) + "\t" + known(block_text(p.v4, false)) + "\t" + path + "\t" +
                   (k ? endpoint_text(k->endpoint) : std::string("-")) + "\t" +
                   (k && k->last_handshake_s ? std::to_string(now - k->last_handshake_s) + "s" : std::string("-")) +
                   "\t" + std::to_string(k ? k->rx : 0) + "\t" + std::to_string(k ? k->tx : 0) + "\n";
        }
    }
    else if (v == "cert")
    {
        // The coordination proves the name to a CA over DNS-01 and sends what it issued; a runtime of this machine
        // serves it with --cert and --key on the paths said here.
        if (!m_link || m_state != state::running)
        {
            ok = false;
            out = "the node is not linked to its coordination: " + (m_why.empty() ? std::string("not yet") : m_why) + "\n";
        }
        else
        {
            m_link->send(kind::cert_ask, {});
            flush();
            out = "asked for " + m_self.name + "." + m_map.domain + "; it lands in " + m_dir + "/cert.pem with its key in " +
                  m_dir + "/key.pem, and is renewed there\n";
        }
    }
    else
    {
        ok = false;
        out = "no such verb for a node: " + std::string(v) + "\n";
    }
    answer(ticket, ok, out);
}

void node_run::answer(uint64_t ticket, bool ok, const std::string& text)
{
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(ticket, request_status::ok, (ok ? "0\n" : "1\n") + text);
}

bool node_run::start_verb_ping(uint64_t ticket, std::string_view peer, std::string& why)
{
    ip_block want;
    const bool by_address = ip_block::parse(peer, want);
    const peer_info* p = nullptr;
    for (const peer_info& x : m_map.peers)
        if (by_address ? (x.v4.family == want.family && std::memcmp(x.v4.addr, want.addr, 4) == 0) : x.name == peer)
            p = &x;
    if (peer.empty())
    {
        why = "ping <peer>, by its name or address";
        return false;
    }
    if (!p || p->member)
    {
        why = p ? std::string(peer) + " is a static member, which speaks no disco; ping its address with ping(8)"
                : "no peer of this node is " + std::string(peer);
        return false;
    }
    const auto k = m_box_keys.find(p->id);
    if (k == m_box_keys.end())
    {
        why = p->name + " has sent no disco key yet";
        return false;
    }
    verb_ping vp;
    vp.ticket = ticket;
    vp.peer = p->id;
    vp.sent_us = mono_us();
    path_state& ps = m_paths[p->id];
    disco::message ping;
    ping.t = disco::type::ping;
    ping.node_key = m_node.pub;
    const auto send = [&](const sockaddr_storage* to) {
        if (!random_bytes(ping.tx.data(), ping.tx.size()))
            return;
        vp.tx.push_back(ping.tx);
        ps.pending.push_back({ping.tx, to ? *to : sockaddr_storage{}, mono_us()});
        if (ps.pending.size() > 32)
            ps.pending.erase(ps.pending.begin());
        send_disco(p->id, to, ping);
        ++m_c.disco_pings;
    };
    if (m_disco_ok)
    {
        if (ps.confirmed)
            send(&ps.way);
        for (const sockaddr_storage& c : ps.candidates)
            send(&c);
    }
    send(nullptr);
    m_verb_pings.push_back(std::move(vp));
    return true;
}

}   // namespace socketley::mesh

namespace socketley::mesh
{

// ─── disco ──────────────────────────────────────────────────────────────────

const peer_info* node_run::peer_by_disco(const noise::key& k) const
{
    for (const peer_info& p : m_map.peers)
        if (p.disco == k)
            return &p;
    return nullptr;
}

void node_run::send_disco(uint32_t peer, const sockaddr_storage* to, const disco::message& m)
{
    const peer_info* p = nullptr;
    for (const peer_info& x : m_map.peers)
        if (x.id == peer)
            p = &x;
    const auto k = m_box_keys.find(peer);
    if (!p || k == m_box_keys.end() || k->second.first != p->disco)
        return;
    std::string packet;
    if (!disco::seal_with(m_disco.pub, k->second.second, m, packet))
        return;
    if (to)
        wg_send(*to, packet);
    else if (relay_send(peer, packet)) {}
}

void node_run::disco_tick()
{
    const int64_t now = wall::now_sec();
    bool changed = false;
    for (auto& [id, ps] : m_paths)
    {
        // Pings that went unanswered for ten seconds go, also for a peer that names no endpoint of its own.
        std::erase_if(ps.pending, [&](const path_state::sent& s) { return mono_us() - s.at_us > 10'000'000; });
        if (ps.candidates.empty() || now - ps.last_ping < 5)
            continue;
        ps.last_ping = now;
        if (ps.confirmed)
            ps.tried_since = 0;
        else if (!ps.tried_since)
            ps.tried_since = now;
        // Three pings in a row unanswered on a way found, and the peer goes back to the relay.
        if (ps.confirmed && ++ps.unanswered > 3)
        {
            ps.confirmed = false;
            ps.unanswered = 0;
            ++m_c.directs_lost;
            changed = true;
            for (const peer_info& x : m_map.peers)
                if (x.id == id)
                    hook_event(m_owner, "on_mesh_peer", x.name, "relayed");
        }
        disco::message ping;
        ping.t = disco::type::ping;
        ping.node_key = m_node.pub;
        for (const sockaddr_storage& c : ps.candidates)
        {
            if (!random_bytes(ping.tx.data(), ping.tx.size()))
                continue;
            ps.pending.push_back({ping.tx, c, mono_us()});
            if (ps.pending.size() > 32)
                ps.pending.erase(ps.pending.begin());
            send_disco(id, &c, ping);
            ++m_c.disco_pings;
        }
        // Until a way is found, the far side is asked through the relay to ping back at once, which opens both NATs.
        if (!ps.confirmed && now - ps.last_call >= 10 && !m_reported.empty())
        {
            ps.last_call = now;
            disco::message call;
            call.t = disco::type::call_me_maybe;
            for (const std::string& e : m_reported)
            {
                sockaddr_storage a{};
                if (literal(e, a))
                    call.endpoints.push_back(a);
            }
            send_disco(id, nullptr, call);
        }
        // Fifteen seconds of pings and calls with no way found: one side's NAT may map each destination its own way,
        // which the birthday method gets through where the other side's does not; once a minute at most.
        if (!ps.confirmed && ps.tried_since && now - ps.tried_since >= 15 && now - ps.birthday_last >= 60)
            birthday(id, ps, now);
    }
    if (!m_birthday_queue.empty())
        send_probes(now);
    std::erase_if(m_birthday_tx, [&](const auto& kv) { return now - kv.second.at > 30; });
    if (changed)
        reconcile();
}

namespace
{

// An address a NAT's outside may have: none of the private, shared, loopback or link-local ranges.
bool beyond_lan(const sockaddr_storage& a)
{
    if (a.ss_family != AF_INET)
        return false;
    const uint32_t v = ntohl(reinterpret_cast<const sockaddr_in&>(a).sin_addr.s_addr);
    return !((v >> 24) == 10 || (v >> 20) == (172u << 4 | 1) || (v >> 16) == (192u << 8 | 168) || (v >> 24) == 127 ||
             (v >> 16) == (169u << 8 | 254) || (v >> 22) == (100u << 2 | 1));
}

}   // namespace

bool node_run::open_probes()
{
    if (m_probe_open)
        return true;
    // Ports of their own for each node of the machine, high and seldom taken: an ephemeral range's last stretch.
    m_probe_lo = static_cast<uint16_t>(61000 + (m_port % 16) * probe_ports);
    m_probe_mark = 0x00530000u | m_table;
    if (const auto t = settings::number<int>("SOCKETLEY_MESH_PROBE_TTL"))
        m_probe_ttl = *t;
    m_probe.set_mark(m_probe_mark);
    std::string why;
    if (!m_probe.open_range(m_probe_lo, static_cast<uint16_t>(m_probe_lo + probe_ports - 1), disco::magic, why))
    {
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": no birthday probes: " + why).c_str());
        return false;
    }
    m_probe.got_at = [this](uint16_t port, const sockaddr_storage& from, std::string_view packet) {
        on_probe(port, from, packet);
    };
    m_probe_open = true;
    install_pins();
    return true;
}

void node_run::install_pins()
{
    if (!m_netfilter.is_open() || !m_probe_open)
        return;
    size_t ack = 0;
    m_netfilter.ask_batch(nft::replace_pins(m_table_name + "_pins", m_probe_mark, m_pins, ack), ack,
                          [this](int err, const std::string& why) {
                              if (err)
                                  LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the pins were refused: " + why).c_str());
                          });
}

void node_run::birthday(uint32_t peer, path_state& ps, int64_t now)
{
    std::vector<sockaddr_storage> outside;
    for (const sockaddr_storage& c : ps.candidates)
        if (beyond_lan(c) && outside.size() < 2)
            outside.push_back(c);
    if (outside.empty() || !open_probes())
        return;
    ps.birthday_last = now;
    ++m_c.birthdays;
    const auto send_one = [&](uint16_t from_port, const sockaddr_storage& to) {
        if (m_birthday_queue.size() < 4 * (probe_ports + probes_sent))
            m_birthday_queue.push_back({peer, to, from_port, now});
    };
    // This side's NAT, if it is the one that maps each destination its own way: a mapping toward the peer's
    // endpoint from each probe port, one of which the peer's probes may hit.
    for (const sockaddr_storage& to : outside)
        for (uint16_t i = 0; i < probe_ports; ++i)
            send_one(static_cast<uint16_t>(m_probe_lo + i), to);
    // The peer's NAT, if it is that one: probes from WireGuard's own port to random ports of its outside address.
    uint16_t rnd[probes_sent];
    if (!random_bytes(rnd, sizeof rnd))
        return;
    for (uint16_t i = 0; i < probes_sent; ++i)
    {
        sockaddr_storage to = outside[i % outside.size()];
        reinterpret_cast<sockaddr_in&>(to).sin_port = htons(static_cast<uint16_t>(1024 + rnd[i] % (65536 - 1024)));
        send_one(0, to);
    }
    for (const peer_info& p : m_map.peers)
        if (p.id == peer)
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": no direct way to " + p.name + " in 15 s; " +
                      std::to_string(probe_ports * outside.size()) + " mappings opened toward it and " +
                      std::to_string(probes_sent) + " probes sent at its NAT").c_str());
}

void node_run::send_probes(int64_t now)
{
    disco::message ping;
    ping.t = disco::type::ping;
    ping.node_key = m_node.pub;
    for (size_t n = 0; n < probes_a_second && !m_birthday_queue.empty(); ++n)
    {
        const birthday_tx b = m_birthday_queue.front();
        m_birthday_queue.pop_front();
        const auto k = m_box_keys.find(b.peer);
        std::string packet;
        if (k == m_box_keys.end() || !random_bytes(ping.tx.data(), ping.tx.size()) ||
            !disco::seal_with(m_disco.pub, k->second.second, ping, packet))
            continue;
        // A mapping's ping goes only as far as this side's NAT, so the far NAT never sees it: one that did would hold
        // a flow for the very address a probe of the peer's has to leave from, and send that probe from another port.
        if (b.from_port ? m_probe.send_from(b.from_port, b.to, packet, m_probe_ttl) : wg_send(b.to, packet))
            m_birthday_tx[std::string(reinterpret_cast<const char*>(ping.tx.data()), ping.tx.size())] = {b.peer, b.to, b.from_port, now};
        else
            ++m_c.probes_refused;
    }
}

void node_run::found_way(uint32_t peer, const sockaddr_storage& way, uint16_t port)
{
    // The first way a round finds is the one both sides keep: a later hit of the same round would move this side's
    // pin while the far side stays on the first mapping.
    if (const auto it = m_paths.find(peer); it != m_paths.end() && it->second.confirmed)
        return;
    if (port)
    {
        nft::pin p;
        std::memcpy(&p.peer, &way, sizeof p.peer);
        p.local_port = port;
        p.wg_port = m_port;
        if (const auto at = m_pinned.find(peer); at != m_pinned.end())
            m_pins[at->second] = p;
        else if (m_pins.size() < 32)
        {
            m_pinned[peer] = m_pins.size();
            m_pins.push_back(p);
        }
        install_pins();
        // Two connections the kernel tracks without NAT would hold WireGuard's datagrams off the pin: the disco
        // pings from WireGuard's port to the peer, and the probe of the peer's that came in on the pinned port.
        // Forgotten, the next datagram each way is new and the pin's rules take it. They are tracked at the
        // machine's own address, one of those it reports; one they are not at is answered ENOENT.
        if (m_netfilter.is_open())
            for (const std::string& e : m_reported)
                if (sockaddr_storage a{}; literal(e, a) && a.ss_family == AF_INET)
                {
                    const in_addr self = reinterpret_cast<const sockaddr_in&>(a).sin_addr;
                    m_netfilter.ask(ct::forget_udp4(self, m_port, p.peer.sin_addr, ntohs(p.peer.sin_port)), nullptr, nullptr);
                    m_netfilter.ask(ct::forget_udp4(p.peer.sin_addr, ntohs(p.peer.sin_port), self, port), nullptr, nullptr);
                }
    }
    path_state& ps = m_paths[peer];
    if (ps.confirmed && std::memcmp(&ps.way, &way, sizeof way) == 0)
        return;
    const bool was = ps.confirmed;
    ps.confirmed = true;
    ps.unanswered = 0;
    ps.way = way;
    ps.tried_since = 0;
    for (const peer_info& x : m_map.peers)
        if (x.id == peer)
        {
            if (!was)
            {
                ++m_c.directs_found;
                hook_event(m_owner, "on_mesh_peer", x.name, "direct");
            }
            ++m_c.birthday_found;
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a direct way to " + x.name + " through its NAT at " +
                      endpoint_text(way) + (port ? ", pinned to port " + std::to_string(port) : std::string()) +
                      " (birthday method)").c_str());
        }
    reconcile();
}

void node_run::on_probe(uint16_t port, const sockaddr_storage& from, std::string_view packet)
{
    ++m_c.probes_heard;
    noise::key sender{};
    disco::message m;
    if (!disco::sender_of(packet, sender))
        return;
    const peer_info* p = peer_by_disco(sender);
    const auto k = p ? m_box_keys.find(p->id) : m_box_keys.end();
    if (!p || k == m_box_keys.end() || k->second.first != sender || !disco::open_with(k->second.second, packet, m))
        return;
    const uint32_t id = p->id;
    if (m.t == disco::type::ping)
    {
        // The peer's probe met a mapping this side opened: answered from the same port, which is the way.
        disco::message pong;
        pong.t = disco::type::pong;
        pong.tx = m.tx;
        std::memcpy(&pong.src, &from, sizeof from);
        std::string out;
        if (disco::seal_with(m_disco.pub, k->second.second, pong, out))
            m_probe.send_from(port, from, out);
        found_way(id, from, port);
        return;
    }
    if (m.t == disco::type::pong)
    {
        const auto it = m_birthday_tx.find(std::string(reinterpret_cast<const char*>(m.tx.data()), m.tx.size()));
        if (it == m_birthday_tx.end() || it->second.peer != id || it->second.from_port != port)
            return;
        m_birthday_tx.erase(it);
        found_way(id, from, port);
    }
}

void node_run::on_disco(const sockaddr_storage* from, std::string_view packet)
{
    noise::key sender{};
    disco::message m;
    if (!disco::sender_of(packet, sender))
        return;
    const peer_info* p = peer_by_disco(sender);
    const auto k = p ? m_box_keys.find(p->id) : m_box_keys.end();
    if (!p || k == m_box_keys.end() || k->second.first != sender || !disco::open_with(k->second.second, packet, m))
        return;
    const uint32_t id = p->id;
    switch (m.t)
    {
        case disco::type::ping:
        {
            // Answered the way it came, with the address it came from.
            disco::message pong;
            pong.t = disco::type::pong;
            pong.tx = m.tx;
            if (from)
                std::memcpy(&pong.src, from, sizeof *from);
            send_disco(id, from, pong);
            // The address a ping came from is a way to its peer whether or not the peer knows it (Tailscale's
            // peer-reflexive candidate): behind a NAT that maps each destination its own way, the peer's own mapping
            // toward this node is the one way in, so it is pinged back at once, at most once a second a peer.
            if (path_state& ps = m_paths[id]; from && (!ps.confirmed || std::memcmp(from, &ps.way, sizeof *from) != 0))
            {
                const int64_t now_ms = wall::now_ms();
                if (now_ms - ps.last_reflexive_ms >= 1000)
                {
                    ps.last_reflexive_ms = now_ms;
                    disco::message back;
                    back.t = disco::type::ping;
                    back.node_key = m_node.pub;
                    if (random_bytes(back.tx.data(), back.tx.size()))
                    {
                        ps.pending.push_back({back.tx, *from, mono_us()});
                        if (ps.pending.size() > 32)
                            ps.pending.erase(ps.pending.begin());
                        send_disco(id, from, back);
                        ++m_c.disco_pings;
                        ++m_c.reflexive_pings;
                    }
                }
            }
            break;
        }
        case disco::type::pong:
        {
            const auto it = m_paths.find(id);
            if (it == m_paths.end())
                break;
            path_state& ps = it->second;
            // A probe of the birthday method that met the peer's mapping: the address it answered from is the way.
            if (const auto b = m_birthday_tx.find(std::string(reinterpret_cast<const char*>(m.tx.data()), m.tx.size()));
                from && b != m_birthday_tx.end() && b->second.peer == id && b->second.from_port == 0)
            {
                m_birthday_tx.erase(b);
                found_way(id, *from, 0);
                break;
            }
            const auto sent = std::find_if(ps.pending.begin(), ps.pending.end(),
                                           [&](const path_state::sent& s) { return s.tx == m.tx; });
            // A `ping` verb's answer, the first pong of any way it went.
            for (auto vp = m_verb_pings.begin(); vp != m_verb_pings.end(); ++vp)
                if (std::find(vp->tx.begin(), vp->tx.end(), m.tx) != vp->tx.end())
                {
                    const double ms = static_cast<double>(mono_us() - vp->sent_us) / 1000.0;
                    char took[32];
                    std::snprintf(took, sizeof took, "%.1f", ms);
                    answer(vp->ticket, true, "pong from " + p->name + " (" + block_text(p->v4, false) + ") via " +
                                                 (from ? "direct " + endpoint_text(*from)
                                                       : std::string("the relay")) +
                                                 " in " + took + " ms\n");
                    m_verb_pings.erase(vp);
                    break;
                }
            if (sent == ps.pending.end() || !from)
                break;
            ++m_c.disco_pongs;
            const sockaddr_storage way = sent->to;
            if (m.src.ss_family == way.ss_family)
                observed(way, m.src);
            const uint32_t rtt = static_cast<uint32_t>(std::max<int64_t>(0, mono_us() - sent->at_us));
            ps.pending.erase(sent);
            const bool same = std::memcmp(&way, &ps.way, sizeof way) == 0;
            // Only the way in use answering keeps it; another way's pongs do not hide that it went quiet.
            if (same || !ps.confirmed)
                ps.unanswered = 0;
            // The first way that answers is taken, and a later one when it answers faster by a margin or the one in
            // use has missed two rounds.
            const bool better = !ps.confirmed || (!same && (rtt + 1000 < ps.rtt_us || ps.unanswered >= 2));
            if (better)
            {
                ps.unanswered = 0;
                if (!ps.confirmed)
                {
                    ++m_c.directs_found;
                    hook_event(m_owner, "on_mesh_peer", p->name, "direct");
                }
                ps.confirmed = true;
                ps.way = way;
                ps.rtt_us = rtt;
                reconcile();
            }
            break;
        }
        case disco::type::call_me_maybe:
        {
            // Pinged at once, so this side's NAT opens for the far side's pings as they come: once a second a peer,
            // its first eight endpoints, so no peer makes this node a reflector or fills its table of pings.
            path_state& ps = m_paths[id];
            const int64_t now_ms = wall::now_ms();
            if (now_ms - ps.last_called_ms < 1000)
                break;
            ps.last_called_ms = now_ms;
            ps.last_ping = 0;
            disco::message ping;
            ping.t = disco::type::ping;
            ping.node_key = m_node.pub;
            size_t sent = 0;
            for (const sockaddr_storage& e : m.endpoints)
            {
                if (sent >= 8)
                    break;
                if ((e.ss_family != AF_INET && !(e.ss_family == AF_INET6 && wg_has_v6())) ||
                    !random_bytes(ping.tx.data(), ping.tx.size()))
                    continue;
                const sockaddr_storage& to = e;
                ps.pending.push_back({ping.tx, to, mono_us()});
                if (ps.pending.size() > 32)
                    ps.pending.erase(ps.pending.begin());
                send_disco(id, &to, ping);
                ++m_c.disco_pings;
                ++sent;
            }
            break;
        }
    }
}

}   // namespace socketley::mesh
