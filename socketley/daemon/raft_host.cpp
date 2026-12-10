#include "raft_host.h"
#include "runtime_schema.h"

#include "../shared/util/ascii.h"
#include "../shared/util/byte_codec.h"
#include "../shared/net/dial_address.h"
#include "../shared/net/endpoint.h"
#include "../shared/net/ip_block.h"
#include "../shared/net/mesh_whois.h"
#include "../shared/loop/event_loop.h"
#include "../shared/ipc/ipc_framing.h"
#include "../shared/util/logging.h"
#include "../shared/cluster/raft_codec.h"
#include "../shared/util/random_id.h"
#include "../shared/net/socket_tuning.h"
#include "../shared/persist/replaced_file.h"
#include "../shared/runtime/cgroup.h"
#include "../shared/util/version.h"
#include "../shared/json/json_escape.h"
#include "../shared/crypto/file_digest.h"
#include <csignal>
#include <fcntl.h>
#include <spawn.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace raft = socketley::raft;
namespace wire = socketley::raft::wire;
namespace st   = socketley::raft::storage;

namespace {

// A line names members by what they called themselves, so each is written as a terminal may show it.
void info(const std::string& s)  { LOG_INFO(("raft: " + socketley::ascii::printable(s)).c_str()); }
void warn(const std::string& s)  { LOG_WARN(("raft: " + socketley::ascii::printable(s)).c_str()); }
void debug(const std::string& s) { LOG_DEBUG(("raft: " + socketley::ascii::printable(s)).c_str()); }

std::string hex_id(raft::node_id id)
{
    char buf[20];
    std::snprintf(buf, sizeof buf, "%016" PRIx64, id);
    return buf;
}

const char* role_name(raft::role r)
{
    switch (r)
    {
    case raft::role::follower:      return "follower";
    case raft::role::pre_candidate: return "pre-candidate";
    case raft::role::candidate:     return "candidate";
    case raft::role::leader:        return "leader";
    }
    return "?";
}

using socketley::random_u64;

// A numeric host:port, because a peer's address arrives through the log and resolving a name would block the loop.
bool parse_numeric(const std::string& addr, sockaddr_storage& out, socklen_t& len, std::string* host_out = nullptr)
{
    std::string host;
    uint16_t port = 0;
    if (!socketley::dial_addr::refusal(addr, host, port, true).empty())
        return false;
    if (host.size() > 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    socketley::endpoint e;
    if (!socketley::literal_endpoint(host, port, e))
        return false;
    out = e.addr;
    len = e.len;
    if (host_out)
        *host_out = host;
    return true;
}

bool wildcard(const std::string& addr)
{
    sockaddr_storage sa{};
    socklen_t len = 0;
    std::string host;
    return parse_numeric(addr, sa, len, &host) && (host == "0.0.0.0" || host == "::");
}

// Frames this far over a peer's unsent bytes are dropped, because Raft survives loss and a slow peer must not grow memory.
constexpr size_t outbound_cap = 8u * 1024u * 1024u;

// The longest a hello's frame is, its name and address each at most 255 bytes, with room to spare.
constexpr uint32_t max_hello_frame = 1024;
// Joins a joiner sends to the node it dialled before it takes that node for an older version that names no leader.
constexpr uint32_t legacy_after = 3;

bool get_u64(std::string_view in, size_t& off, uint64_t& v)
{
    if (in.size() - off < 8)
        return false;
    v = 0;
    for (int b = 0; b < 8; ++b)
        v |= static_cast<uint64_t>(static_cast<unsigned char>(in[off + b])) << (8 * b);
    off += 8;
    return true;
}

bool get_label(std::string_view in, size_t& off, std::string& s)
{
    if (in.size() - off < 1)
        return false;
    const size_t n = static_cast<unsigned char>(in[off++]);
    if (in.size() - off < n)
        return false;
    s.assign(in.substr(off, n));
    off += n;
    return true;
}

}   // namespace

// ─── configuration ───

static socketley::cluster::timing cluster_timing(const raft_host_config& c)
{
    socketley::cluster::timing t;
    t.election_ms   = static_cast<uint64_t>(c.election_ticks) * c.tick_ms;
    t.down_after_ms = c.down_after_ms ? c.down_after_ms : 4 * t.election_ms;
    t.gate_ms       = c.gate_ms ? c.gate_ms : 60000;
    if (c.scale_up_ms)
        t.scale_up_ms = c.scale_up_ms;
    if (c.scale_down_ms)
        t.scale_down_ms = c.scale_down_ms;
    return t;
}

std::string raft_timing_refusal(const raft_host_config& c)
{
    const std::string why = socketley::cluster::timing_refusal(cluster_timing(c));
    return why.empty() ? why : "--raft-down-after: " + why + "\n";
}

bool parse_raft_down_after(std::string_view text, uint64_t& ms)
{
    uint64_t unit = 1000;
    if (text.ends_with("ms"))
    {
        unit = 1;
        text.remove_suffix(2);
    }
    else if (text.ends_with('s'))
    {
        text.remove_suffix(1);
    }
    uint64_t n = 0;
    if (text.empty() || text.size() > 9)
        return false;
    for (char c : text)
    {
        if (c < '0' || c > '9')
            return false;
        n = n * 10 + static_cast<uint64_t>(c - '0');
    }
    if (n == 0 || n * unit > 86400000ull)
        return false;
    ms = n * unit;
    return true;
}

bool parse_raft_capacity(std::string_view text, uint64_t& ram, uint32_t& cpu, std::string& err)
{
    const size_t comma = text.find(',');
    if (comma == std::string_view::npos)
    {
        err = "--raft-capacity takes <memory>,<cores>, such as 6G,3.5";
        return false;
    }
    std::string e;
    if (!socketley::cgroup::parse_memory(text.substr(0, comma), ram, e) || !socketley::cgroup::parse_cpu(text.substr(comma + 1), cpu, e))
    {
        err = "--raft-capacity " + std::string(text) + ": " + e;
        return false;
    }
    return true;
}

// What the machine gives the fleet: its RAM less a tenth (at least 256M) and its cores less a half, and never more than
// the cgroup the daemon was delegated may hold.
static void machine_capacity(uint64_t& ram, uint32_t& cpu)
{
    uint64_t total = 0;
    if (FILE* f = std::fopen("/proc/meminfo", "r"))
    {
        unsigned long long kb = 0;
        if (std::fscanf(f, "MemTotal: %llu kB", &kb) == 1)
            total = static_cast<uint64_t>(kb) * 1024;
        std::fclose(f);
    }
    const uint64_t reserve = std::max<uint64_t>(total / 10, 256ull << 20);
    ram = total > reserve ? total - reserve : 0;
    const long online = ::sysconf(_SC_NPROCESSORS_ONLN);
    cpu = online > 0 ? static_cast<uint32_t>(online) * 1000 - 500 : 500;
    if (const auto& cg = socketley::cgroup::host(); cg.active())
    {
        const socketley::cgroup::usage u = cg.read_root();
        if (u.memory_limit && u.memory_limit < ram)
            ram = u.memory_limit;
        if (u.cpu_limit_milli && u.cpu_limit_milli < cpu)
            cpu = u.cpu_limit_milli;
    }
}

std::string raft_config_refusal(const raft_host_config& c)
{
    if (!c.enabled())
    {
        if (c.init || c.insecure || !c.join.empty() || !c.advertise.empty() || !c.name.empty()
            || !c.cert.empty() || !c.key.empty() || !c.ca.empty() || c.down_after_ms || c.capacity_ram || c.capacity_cpu
            || c.gate_ms || !c.zone.empty())
            return "--raft-* flags need --raft-listen <ip:port>, the address this daemon's Raft peers dial\n";
        return {};
    }

    sockaddr_storage sa{};
    socklen_t len = 0;
    if (c.listen.starts_with("mesh:"))
    {
        // The node's address is known once the state directory is, so only the form is judged here.
        const std::string_view rest = std::string_view(c.listen).substr(5);
        const size_t colon = rest.rfind(':');
        uint16_t port = 0;
        if (colon == std::string_view::npos || colon == 0 ||
            std::from_chars(rest.data() + colon + 1, rest.data() + rest.size(), port).ptr != rest.data() + rest.size() ||
            port == 0)
            return "--raft-listen mesh:<node>:<port> names a mesh node of this daemon and the port Raft takes on its "
                   "address\n";
        if (!c.advertise.empty())
            return "--raft-listen mesh: advertises the node's own address; --raft-advertise has nothing to add\n";
        if (c.insecure)
            return "--raft-listen mesh: runs Raft inside the network, which WireGuard encrypts; --raft-insecure has "
                   "nothing to turn off\n";
        if (!c.join.empty() && c.join.starts_with("mesh:") && c.join.rfind(':') <= 5)
            return "--raft-join mesh:<peer>:<port> names a peer of the network and its Raft port\n";
        if (!c.join.empty() && !c.join.starts_with("mesh:") && !parse_numeric(c.join, sa, len))
            return "--raft-join " + c.join + ": not a numeric ip:port, nor mesh:<peer>:<port>\n";
        if (c.init && !c.join.empty())
            return "--raft-init founds a new cluster and --raft-join joins an existing one: give one of them\n";
        if (c.name.size() > wire::max_label || !wire::plain_label(c.name))
            return "--raft-name: at most 255 bytes, and no control character\n";
        if (c.zone.size() > 64 || c.zone != socketley::cluster::node_label(c.zone))
            return "--raft-zone takes a name of letters, digits, '-', '_' and '.', at most 64\n";
        if (c.cert.empty() != c.key.empty() || c.cert.empty() != c.ca.empty())
            return "--raft-cert, --raft-key and --raft-ca go together, for mutual TLS inside the network as well\n";
        return {};
    }
    if (c.join.starts_with("mesh:"))
        return "--raft-join mesh: names a peer of a mesh network, which Raft runs over with --raft-listen "
               "mesh:<node>:<port>\n";
    if (!parse_numeric(c.listen, sa, len))
        return "--raft-listen " + c.listen + ": not a numeric ip:port (a peer address travels through the log "
               "and is dialled without a DNS lookup)\n";
    const std::string adv = c.advertise.empty() ? c.listen : c.advertise;
    if (!parse_numeric(adv, sa, len))
        return "--raft-advertise " + adv + ": not a numeric ip:port\n";
    if (wildcard(adv))
        return "--raft-listen " + c.listen + " is a wildcard, which no peer can dial: give --raft-advertise <ip:port>\n";
    if (c.init && !c.join.empty())
        return "--raft-init founds a new cluster and --raft-join joins an existing one: give one of them\n";
    if (!c.join.empty() && !parse_numeric(c.join, sa, len))
        return "--raft-join " + c.join + ": not a numeric ip:port\n";
    if (c.name.size() > wire::max_label || adv.size() > wire::max_label)
        return "--raft-name: at most 255 bytes\n";
    if (!wire::plain_label(c.name))
        return "--raft-name: a name holds no control character\n";
    if (c.zone.size() > 64 || c.zone != socketley::cluster::node_label(c.zone))
        return "--raft-zone takes a name of letters, digits, '-', '_' and '.', at most 64\n";
    if (c.insecure && (!c.cert.empty() || !c.key.empty() || !c.ca.empty()))
        return "--raft-insecure turns mutual TLS off, and --raft-cert/--raft-key/--raft-ca configure it: give one "
               "or the other\n";
    if (!c.insecure && (c.cert.empty() || c.key.empty() || c.ca.empty()))
        return "Raft between daemons is mutual TLS: give --raft-cert, --raft-key and --raft-ca (the CA every "
               "member's certificate is signed by), or --raft-insecure to run it in cleartext on a network you trust\n";
    return {};
}

// ─── one TCP stream to or from a peer: shared/cluster/peer_link.h ───

event_loop& raft_host::link_loop() { return *m_loop; }

bool raft_host::on_link_frame(link& l, std::string_view payload) { return on_frame(l, payload); }

void raft_host::on_link_dead(link* l)
{
    debug((l->outbound ? "link to " : "link from ") + (l->peer ? hex_id(l->peer) : l->addr) + " closed: " + l->last_error);
    retire(l);
}

// ─── lifecycle ───

raft_host::raft_host(raft_host_config cfg) : m_cfg(std::move(cfg))
{
    if (m_cfg.listen.starts_with("mesh:"))
        return;
    if (m_cfg.advertise.empty())
        m_cfg.advertise = m_cfg.listen;
    if (m_cfg.name.empty())
        m_cfg.name = m_cfg.advertise;
}

bool raft_host::resolve_mesh(std::string& err)
{
    const std::string_view rest = std::string_view(m_cfg.listen).substr(5);
    const size_t colon = rest.rfind(':');
    m_cfg.mesh = std::string(rest.substr(0, colon));
    socketley::ip_block v4, v6;
    if (!socketley::net::node_addresses(m_cfg.mesh, v4, v6) || !v4.family)
    {
        err = "--raft-listen mesh:" + m_cfg.mesh + ": no mesh node of that name has joined a network on this machine; "
              "create it, let it join, then start the daemon with Raft on it\n";
        return false;
    }
    m_cfg.listen = block_text(v4, false) + ":" + std::string(rest.substr(colon + 1));
    m_cfg.advertise = m_cfg.listen;
    if (m_cfg.name.empty())
        m_cfg.name = m_cfg.mesh;
    m_whois = std::make_unique<socketley::net::mesh_whois>(m_cfg.mesh);
    return true;
}

bool raft_host::mesh_peer(const sockaddr* a)
{
    if (!m_whois)
        return true;
    std::string why;
    if (!m_whois->refresh(why) && !why.empty())
        warn("the mesh node's whois does not read: " + why);
    const socketley::net::mesh_identity* who = m_whois->lookup(a);
    // A static member is a phone or a router behind its hub, never another daemon.
    return who && !who->member;
}

std::string raft_host::join_target()
{
    if (!m_cfg.join.starts_with("mesh:"))
        return m_cfg.join;
    const std::string_view rest = std::string_view(m_cfg.join).substr(5);
    const size_t colon = rest.rfind(':');
    const std::string_view peer = rest.substr(0, colon);
    std::string why;
    if (m_whois)
        m_whois->refresh(why);
    if (m_whois)
        for (const auto& [bytes, who] : m_whois->table().by_address)
            if (who.name == peer && !who.member && bytes.size() == 4)
            {
                char buf[INET_ADDRSTRLEN];
                if (::inet_ntop(AF_INET, bytes.data(), buf, sizeof buf))
                    return std::string(buf) + ":" + std::string(rest.substr(colon + 1));
            }
    if (!m_join_unknown_said)
    {
        m_join_unknown_said = true;
        info("--raft-join " + m_cfg.join + ": the mesh node does not know a peer " + std::string(peer) +
             " yet; asked again each tick");
    }
    return {};
}

raft_host::~raft_host()
{
    // m_whois is freed here, where its type is whole.
    if (m_listen_fd >= 0)
        ::close(m_listen_fd);
}

bool raft_host::load_identity(std::string& err)
{
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(m_cfg.dir).parent_path(), ec);
    if (::mkdir(m_cfg.dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        err = "cannot create " + m_cfg.dir + ": " + std::strerror(errno);
        return false;
    }
    const std::string path = m_cfg.dir + "/node-id";
    if (FILE* f = std::fopen(path.c_str(), "r"))
    {
        unsigned long long v = 0;
        const bool ok = std::fscanf(f, "%16llx", &v) == 1 && v != 0;
        std::fclose(f);
        if (!ok)
        {
            err = path + " does not hold a node id";
            return false;
        }
        m_id = v;
        return true;
    }

    m_id = random_u64();
    if (!socketley::replace_file(path, hex_id(m_id) + "\n", socketley::durability::data, &err))
        return false;
    return true;
}

bool raft_host::start(event_loop& loop, std::string& err)
{
    m_loop = &loop;

    if (m_cfg.listen.starts_with("mesh:") && !resolve_mesh(err))
        return false;
    // Inside a mesh network the links are cleartext to Raft, WireGuard's to the network, unless TLS is asked as well.
    if (!m_cfg.mesh.empty() && m_cfg.cert.empty())
        m_cfg.insecure = true;
    if (!m_cfg.insecure)
    {
        if (!m_server_tls.init_server(m_cfg.cert, m_cfg.key, m_cfg.ca)
            || !m_client_tls.init_client(m_cfg.ca, m_cfg.cert, m_cfg.key))
        {
            err = "the certificates given to --raft-cert/--raft-key/--raft-ca could not be loaded\n";
            return false;
        }
        m_tls = true;
    }

    if (!load_identity(err))
        return false;

    st::recovery rec;
    if (!st::recover(m_cfg.dir, rec, err))
        return false;
    for (const std::string& n : rec.notes)
        warn("recovery " + n);

    if (rec.segment.empty())
    {
        raft::persisted fresh;
        if (!m_cfg.init && m_cfg.join.empty())
        {
            err = "no Raft state in " + m_cfg.dir + ": start with --raft-init to found a cluster, or --raft-join "
                  "<ip:port> to join one\n";
            return false;
        }
        // The founder's own record goes through the log like everyone's, since a joiner replays the log and never sees this snapshot.
        if (m_cfg.init)
            fresh.snap.voters = {m_id};
        fresh.snap.data = encode_snapshot({}, {});
        if (!st::initialize(m_cfg.dir, fresh, err) || !st::recover(m_cfg.dir, rec, err))
            return false;
        info(std::string(m_cfg.init ? "founded a new cluster" : "joining through " + m_cfg.join) + " as node "
             + hex_id(m_id));
    }
    else if (m_cfg.init || !m_cfg.join.empty())
    {
        info("state found in " + m_cfg.dir + ", so " + (m_cfg.init ? "--raft-init" : "--raft-join")
             + " is ignored: this node is " + hex_id(m_id));
    }

    raft::options o;
    o.id             = m_id;
    o.election_ticks = m_cfg.election_ticks;
    o.seed           = random_u64();
    const raft::index_t first = rec.state.snap.index;
    const size_t logged = rec.state.log.size();
    socketley::cluster::state restored;
    if (!decode_snapshot(rec.state.snap.data, m_applied_book, restored))
    {
        err = "the snapshot in " + m_cfg.dir + " does not hold a membership book and a cluster state";
        return false;
    }
    if (const std::string why = raft_timing_refusal(m_cfg); !why.empty())
    {
        err = why;
        return false;
    }
    m_brain = std::make_unique<socketley::cluster::brain>(m_id, m_cfg.name, cluster_timing(m_cfg));
    machine_capacity(m_cap_ram, m_cap_cpu);
    if (m_cfg.capacity_ram)
        m_cap_ram = m_cfg.capacity_ram;
    if (m_cfg.capacity_cpu)
        m_cap_cpu = m_cfg.capacity_cpu;
    m_brain->restore(std::move(restored));
    m_node = std::make_unique<raft::node>(o, std::move(rec.state));
    m_applied = m_snap_index = first;
    m_recovered_to = m_node->last_index();
    m_was_learner  = m_node->is_learner(m_id);
    refresh_book();

    if (!m_wal.open(loop, m_cfg.dir, rec, err))
        return false;
    if (!bind_listener(err))
        return false;

    m_owner_token = loop.register_owner(this);
    m_last_tick   = clock::now();
    m_soft        = raft::soft_state{m_node->current_role(), m_node->leader(), m_node->term()};
    arm_accept();
    arm_tick();
    arm_pump();

    info("node " + hex_id(m_id) + " (" + m_cfg.name + ") on " + m_cfg.listen + (m_tls ? " with mutual TLS" : " in cleartext")
         + ", term " + std::to_string(m_node->term()) + ", snapshot " + std::to_string(first) + " and "
         + std::to_string(logged) + " entries recovered");
    return true;
}

bool raft_host::bind_listener(std::string& err)
{
    sockaddr_storage sa{};
    socklen_t len = 0;
    parse_numeric(m_cfg.listen, sa, len);
    m_listen_fd = ::socket(sa.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int on = 1;
    if (m_listen_fd < 0 || ::setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) != 0)
    {
        err = "cannot listen on " + m_cfg.listen + ": " + std::strerror(errno) + "\n";
        return false;
    }
    // The mesh node may bring its interface up after the daemon starts Raft; its address is bound before it is there.
    if (!m_cfg.mesh.empty() && ::setsockopt(m_listen_fd, IPPROTO_IP, IP_FREEBIND, &on, sizeof on) != 0)
    {
        err = "cannot listen on " + m_cfg.listen + " before the mesh node is up: " + std::strerror(errno) + "\n";
        return false;
    }
    // A node killed and started again at once finds its port still held by the old process's ring, which the kernel
    // tears down after the process is gone, so a port in use is tried again for a few seconds.
    int rc = -1;
    for (int waited_ms = 0; (rc = ::bind(m_listen_fd, reinterpret_cast<sockaddr*>(&sa), len)) != 0 && errno == EADDRINUSE
                            && waited_ms < 3000; waited_ms += 50)
        ::usleep(50000);
    if (rc != 0 || ::listen(m_listen_fd, 64) != 0)
    {
        err = "cannot listen on " + m_cfg.listen + ": " + std::strerror(errno) + "\n";
        return false;
    }
    return true;
}

void raft_host::arm_accept()
{
    if (m_accept_armed || m_stopped)
        return;
    m_accept_len = sizeof m_accept_addr;
    m_accept_req = io_request{this, nullptr, m_listen_fd, 0, op_accept};
    m_accept_armed = m_loop->submit_accept(m_listen_fd, reinterpret_cast<sockaddr_in*>(&m_accept_addr),
                                           &m_accept_len, &m_accept_req);
}

void raft_host::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_ts.tv_sec  = m_cfg.tick_ms / 1000;
    m_tick_ts.tv_nsec = static_cast<long long>(m_cfg.tick_ms % 1000) * 1000000;
    m_tick_req = io_request{this, nullptr, -1, 0, op_timeout};
    m_tick_armed = m_loop->submit_timeout(&m_tick_ts, &m_tick_req);
    if (!m_tick_armed)
        warn("the tick timer could not be armed; elections and heartbeats stop until the next completion");
}

void raft_host::arm_pump()
{
    if (m_pump_armed || m_stopped || !m_node || m_wal.busy() || (!m_deferred && !m_node->has_ready()))
        return;
    // A no-op completion lands after everything already in the ring, so one ready gathers the whole turn: the group commit.
    m_pump_req = io_request{this, nullptr, -1, 0, op_nop};
    m_pump_armed = m_loop->submit_nop(&m_pump_req);
}

void raft_host::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (req == &m_accept_req)
        on_accept(cqe->res);
    else if (req == &m_tick_req)
        on_tick();
    else if (req == &m_pump_req)
        pump();
    // A tick the ring once refused is asked for again by the next completion that comes, as the warning says.
    if (!m_tick_armed)
        arm_tick();
}

void raft_host::on_accept(int res)
{
    m_accept_armed = false;
    if (m_stopped)
    {
        if (res >= 0)
            ::close(res);
        return;
    }
    if (res >= 0 && m_in.size() >= max_inbound)
    {
        // A full table makes room by closing its oldest link that has not said who it is, so strangers cannot hold it.
        link* oldest = nullptr;
        for (const auto& l : m_in)
            if (!l->hello_seen && (!oldest || l->born < oldest->born))
                oldest = l.get();
        if (oldest)
            oldest->fail("closed to make room, before its hello");
    }
    if (res >= 0 && m_in.size() >= max_inbound)
    {
        // Peers are a handful of nodes, so this many that have said who they are is somebody else holding the port.
        ::close(res);
    }
    else if (res >= 0 && !m_cfg.mesh.empty() &&
             [&] {
                 sockaddr_storage from{};
                 socklen_t flen = sizeof from;
                 return ::getpeername(res, reinterpret_cast<sockaddr*>(&from), &flen) != 0 ||
                        !mesh_peer(reinterpret_cast<const sockaddr*>(&from));
             }())
    {
        // Over a mesh network a peer is a node of it: anyone else reaching the port is turned away before a byte.
        ++m_mesh_strangers;
        ::close(res);
    }
    else if (res >= 0)
    {
        int on = 1;
        if (::setsockopt(res, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
        socket_tuning::keepalive_dead_peer(res);
        auto l = std::make_unique<link>();
        l->owner = this;
        l->fd    = res;
        l->token = m_loop->register_owner(l.get());
        l->addr  = "inbound";
        link* raw = l.get();
        m_in.push_back(std::move(l));
        raw->begin();
    }
    else if (res != -ECANCELED)
    {
        warn(std::string("accept failed: ") + std::strerror(-res));
        // Asked again at the next tick, since an accept refused for want of descriptors is refused again at once.
        return;
    }
    arm_accept();
}

void raft_host::on_tick()
{
    m_tick_armed = false;
    if (m_stopped)
        return;
    // Elapsed monotonic time decides how many ticks passed, so a loop that stalled cannot hide the ticks it missed.
    const auto now  = clock::now();
    const auto step = std::chrono::milliseconds(m_cfg.tick_ms);
    uint64_t n = static_cast<uint64_t>((now - m_last_tick) / step);
    const uint64_t cap = 4ull * m_cfg.election_ticks;
    if (n > cap)
    {
        n = cap;
        m_last_tick = now;
    }
    else
    {
        m_last_tick += n * step;
    }
    for (uint64_t i = 0; i < n; ++i)
        m_node->tick();
    m_ticks += n;
    maintain();
    drive_cluster();
    arm_pump();
    arm_tick();
    arm_accept();
    // Last, because the daemon's reconciliation may block on a worker starting and the next tick is already armed.
    if (m_on_tick && !m_stopped)
        m_on_tick();
}

uint64_t raft_host::now_ms() const
{
    // One past zero, so a lease that was never granted is never mistaken for one that expires at the origin.
    return 1 + static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - m_epoch).count());
}

socketley::cluster::view raft_host::make_view()
{
    if (m_node->current_role() != raft::role::leader)
        m_last_proposed = 0;
    return socketley::cluster::view_of(*m_node, m_applied, m_last_proposed);
}

void raft_host::drive_cluster()
{
    if (m_stopped)
        return;
    socketley::cluster::output out;
    m_brain->tick(now_ms(), make_view(), out);
    flush_cluster(out);
}

void raft_host::flush_cluster(socketley::cluster::output& out)
{
    for (const std::string& data : out.proposals)
    {
        const raft::proposal p = m_node->propose(data);
        if (p.status != raft::propose_status::ok)
            break;
        m_last_proposed = p.index;
    }
    namespace cl = socketley::cluster;
    for (const cl::frame& f : out.frames)
    {
        link* l = outbound(f.to);
        if (!l)
            continue;
        const wire::kind k = f.type == cl::frame::kind::lease_req ? wire::kind::lease_req : wire::kind::lease_grant;
        enqueue(l, wire::encode(k, wire::lease{f.nonce, f.index, f.reports, f.status}));
    }
    if (!out.proposals.empty())
        arm_pump();
}

void raft_host::maintain()
{
    reap();
    const auto now = clock::now();
    // A link not up within 3 s is stale, and so is an inbound one that has not said who it is by then.
    auto stale = [&](const std::unique_ptr<link>& l)
    {
        return l && l->state != link::phase::dead && now - l->born > std::chrono::seconds(3)
            && (l->state != link::phase::ready || (!l->outbound && !l->hello_seen));
    };
    std::vector<link*> timed_out;
    for (auto& [id, l] : m_out)
        if (stale(l))
            timed_out.push_back(l.get());
    for (auto& l : m_in)
        if (stale(l))
            timed_out.push_back(l.get());
    if (stale(m_join_link))
        timed_out.push_back(m_join_link.get());
    for (link* l : timed_out)
        l->fail("did not come up, or say who it is, within 3 s");

    announce();
    report_ready();
    take_update();
    if (m_ticks - m_join_tried >= 10)
    {
        m_join_tried = m_ticks;
        try_join();
    }
    if (m_node->current_role() == raft::role::leader)
    {
        ensure_own_record();
        promote_learners();
    }
}

// ─── the ready ───

void raft_host::pump()
{
    m_pump_armed = false;
    if (m_stopped || m_wal.busy() || (!m_deferred && !m_node->has_ready()))
        return;

    // A ready the ring had no room for is asked again as it was: nothing of it was written, nothing sent.
    if (!m_deferred)
    {
        m_pending = m_node->take_ready();
        if (m_pending.soft)
        {
            const raft::soft_state& s = *m_pending.soft;
            if (s.role != m_soft.role || s.leader != m_soft.leader)
                info("term " + std::to_string(s.term) + ": this node is " + role_name(s.role)
                     + (s.leader ? ", leader " + describe(s.leader) : ", no leader known"));
            if (s.leader && s.leader != m_soft.leader && m_events.size() < max_events + 1)
                m_events.push_back(event{static_cast<int64_t>(std::time(nullptr)), "term " + std::to_string(s.term) + ": "
                                                                                     + node_name(s.leader) + " leads"});
            if (m_events.size() > max_events)
                m_events.erase(m_events.begin());
            m_soft = s;
        }
        if (!m_pending.append.empty() || m_pending.truncate_from || m_pending.snap)
            refresh_book();
    }

    if (m_wal.persist(m_pending, *m_node, [this](bool ok) { after_persist(ok); }))
    {
        m_deferred = false;
        return;
    }
    // The ring full this moment: the same ready at the next tick (on_tick arms the pump again).
    if (m_wal.deferred())
    {
        m_deferred = true;
        return;
    }
    m_deferred = false;
    if (m_wal.failed())
        return fail_stop(m_wal.error());
    after_persist(true);
}

void raft_host::after_persist(bool ok)
{
    if (!ok)
        return fail_stop(m_wal.error());
    if (m_stopped)
        return;
    for (const raft::message& m : m_pending.messages)
        send(m);
    apply(m_pending);
    m_pending = raft::ready{};
    if (m_stopped)
        return;

    if (m_applied >= m_snap_index + m_cfg.compact_every && m_node->compact(m_applied, encode_snapshot(m_applied_book, m_brain->current())))
        m_snap_index = m_applied;
    arm_pump();
}

void raft_host::apply(const raft::ready& r)
{
    if (r.restore)
    {
        book b;
        socketley::cluster::state c;
        if (decode_snapshot(r.restore->data, b, c))
        {
            m_applied_book = std::move(b);
            m_brain->restore(std::move(c));
        }
        else
        {
            // Entries applied over the book and state from before it would be a state no other node holds.
            return fail_stop("a snapshot at " + std::to_string(r.restore->index) +
                             " holds no readable membership book and cluster state");
        }
        m_applied = r.restore->index;
        info("installed a snapshot at " + std::to_string(r.restore->index) + " from the leader");
        note_place(m_node->is_voter(m_id), m_node->is_learner(m_id), r.restore->index);
    }
    if (r.snap)
        m_snap_index = r.snap->index;
    for (const raft::entry& e : r.committed)
    {
        m_applied = e.index;
        if (e.type == raft::entry_type::config)
        {
            const raft::membership m = raft::decode_config(e.data);
            std::string v, l;
            for (raft::node_id id : m.voters)
                v += " " + describe(id);
            for (raft::node_id id : m.learners)
                l += " " + describe(id);
            info("membership at " + std::to_string(e.index) + ": voters" + v + (l.empty() ? "" : "; learners" + l));
            note_place(std::binary_search(m.voters.begin(), m.voters.end(), m_id),
                       std::binary_search(m.learners.begin(), m.learners.end(), m_id), e.index);
            continue;
        }
        if (e.type != raft::entry_type::normal)
            continue;
        if (socketley::cluster::is_command(e.data))
        {
            apply_command(e.data, e.index);
            continue;
        }
        raft::node_id id = raft::no_node;
        member mb;
        if (decode_record(e.data, id, mb))
            m_applied_book[id] = mb;
    }
    m_brain->note_applied(m_applied);
    if (r.restore || !r.committed.empty())
        refresh_book();
}

void raft_host::apply_command(const std::string& data, raft::index_t index)
{
    namespace cl = socketley::cluster;
    cl::command c;
    if (!cl::decode(data, c))
    {
        warn("entry " + std::to_string(index) + " is a cluster command this node cannot read; every node skips it alike");
        return;
    }
    if (!m_brain->apply(c))
        return;
    switch (c.op)
    {
    case cl::op::create:
        info("cluster runtime " + c.name + " declared: " + c.sp.type + ", " + std::to_string(c.sp.replicas) + " replicas");
        break;
    case cl::op::remove:
        info("cluster runtime " + c.name + " removed");
        break;
    case cl::op::scale:
        info("cluster runtime " + c.name + " scaled to " + std::to_string(c.sp.replicas) + " replicas");
        break;
    case cl::op::assign:
        info("cluster runtime " + c.name + " assigned to " + describe(c.node));
        note_event(c.name + " placed on " + node_name(c.node));
        break;
    case cl::op::unassign:
        info("cluster runtime " + c.name + " taken from " + describe(c.node));
        note_event(c.name + " taken from " + node_name(c.node));
        break;
    case cl::op::promote:
        info("cache " + c.name + ": " + describe(c.node) + " leads epoch " + std::to_string(c.epoch));
        note_event(c.name + ": " + node_name(c.node) + " is the primary");
        break;
    case cl::op::node_info:
        info(describe(c.node) + " runs " + c.rec.version + " and gives the fleet " + socketley::cgroup::format_memory(c.rec.ram)
             + " and " + socketley::cgroup::format_cpu(c.rec.cpu) + " cores");
        break;
    case cl::op::drain:
        info(describe(c.node) + " is drained" + (c.rec.force ? ", forced: what cannot go elsewhere stops" : ""));
        note_event(node_name(c.node) + " drained" + (c.rec.force ? " (forced)" : ""));
        break;
    case cl::op::undrain:
        info(describe(c.node) + " takes replicas again");
        note_event(node_name(c.node) + " undrained");
        break;
    case cl::op::ready:
        debug("cluster runtime " + c.name + " on " + describe(c.node) + (c.up ? " is ready" : " no longer serves"));
        break;
    case cl::op::edit:
        info("cluster runtime " + c.name + " edited");
        note_event(c.name + ": flags changed" + (m_brain->current().stale.count(c.name) ? ", its replicas are replaced one at a time" : ""));
        break;
    case cl::op::refresh:
        info("cluster runtime " + c.name + " on " + describe(c.node) + " is made again with its new flags");
        note_event(c.name + " on " + node_name(c.node) + " takes the new flags");
        break;
    case cl::op::move:
        info("cluster runtime " + c.name + " moves off " + describe(c.node));
        note_event(c.name + " moves off " + node_name(c.node));
        break;
    case cl::op::rollout:
        info("update to " + c.roll.version + ": " + cl::step_name(c.roll.now)
             + (c.roll.active() && c.roll.at < c.roll.order.size() ? " at " + describe(c.roll.order[c.roll.at]) : std::string())
             + (c.roll.why.empty() ? std::string() : ", " + c.roll.why));
        note_event("update to " + c.roll.version + ": " + cl::step_name(c.roll.now)
                   + (c.roll.active() && c.roll.at < c.roll.order.size() ? " at " + node_name(c.roll.order[c.roll.at]) : std::string()));
        break;
    }
}

void raft_host::note_event(std::string text)
{
    // A restart applies its log again, and what it said then is not news.
    if (m_applied <= m_recovered_to)
        return;
    if (m_events.size() >= max_events)
        m_events.erase(m_events.begin());
    m_events.push_back(event{static_cast<int64_t>(std::time(nullptr)), std::move(text)});
}

void raft_host::fail_stop(const std::string& why)
{
    if (!m_fatal.empty())
        return;
    m_fatal = why.empty() ? "refused by the cluster" : why;
    LOG_ERROR(("raft: " + why + "; this node stops taking part in the cluster until the daemon restarts").c_str());
    m_stopped = true;
    std::vector<link*> all;
    for (auto& [id, l] : m_out)
        all.push_back(l.get());
    for (auto& l : m_in)
        all.push_back(l.get());
    if (m_join_link)
        all.push_back(m_join_link.get());
    for (link* l : all)
        l->fail("the node stopped");
}

// ─── transport ───

void raft_host::send(const raft::message& m)
{
    if (m.to == m_id)
        return;
    link* l = outbound(m.to);
    if (!l)
    {
        ++m_dropped;
        return;
    }
    enqueue(l, wire::encode(m));
}

raft_host::link* raft_host::outbound(raft::node_id id)
{
    auto it = m_out.find(id);
    if (it != m_out.end() && it->second->state != link::phase::dead)
        return it->second.get();
    const auto now = clock::now();
    auto after = m_dial_after.find(id);
    if (after != m_dial_after.end() && now < after->second)
        return nullptr;
    const member* mb = lookup(id);
    if (!mb)
        return nullptr;

    auto l = std::make_unique<link>();
    l->owner    = this;
    l->outbound = true;
    l->peer     = id;
    l->addr     = mb->addr;
    l->name     = mb->name;
    if (!parse_numeric(mb->addr, l->sa, l->salen))
        return nullptr;
    // Over a mesh network a member is dialled only where the network says a node is.
    if (!m_cfg.mesh.empty() && !mesh_peer(reinterpret_cast<const sockaddr*>(&l->sa)))
        return nullptr;
    l->fd = ::socket(l->sa.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (l->fd < 0)
        return nullptr;
    int on = 1;
    if (::setsockopt(l->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
    socket_tuning::keepalive_dead_peer(l->fd);
    l->token = m_loop->register_owner(l.get());
    l->queue = ipc_frame::encode(wire::encode(wire::hello{m_id, m_cfg.name, m_cfg.advertise}));
    l->conn_req = io_request{l.get(), nullptr, l->fd, 0, op_connect};
    link* raw = l.get();
    m_dial_after[id] = now + std::chrono::milliseconds(500);
    if (!m_loop->submit_connect(l->fd, reinterpret_cast<sockaddr*>(&l->sa), l->salen, &l->conn_req))
    {
        m_loop->deregister_owner(raw);
        ::close(l->fd);
        return nullptr;
    }
    m_out[id] = std::move(l);
    return raw;
}

void raft_host::enqueue(link* l, const std::string& payload)
{
    if (payload.size() > ipc_frame::max_payload || l->queue.size() + payload.size() + ipc_frame::header_size > outbound_cap)
    {
        ++m_dropped;
        return;
    }
    l->queue += ipc_frame::encode(payload);
    ++m_sent;
    l->flush();
}

bool raft_host::on_frame(link& l, std::string_view payload)
{
    wire::frame f;
    std::string why;
    if (!wire::decode(payload, f, &why))
    {
        warn("refused a frame from " + (l.peer ? describe(l.peer) : std::string("an unidentified peer")) + ": " + why);
        return false;
    }
    if (l.answered)
        return on_seed_frame(l, f);

    if (!l.hello_seen)
    {
        if (f.kind != wire::kind::hello || f.hi.id == m_id)
            return false;
        const member* known = lookup(f.hi.id);
        const bool listed = known && m_book.count(f.hi.id);
        if (listed && known->name != f.hi.name)
        {
            warn("node " + hex_id(f.hi.id) + " introduced itself as " + f.hi.name + " but membership names it "
                 + known->name);
            return false;
        }
        // The certificate must name whom membership records for this id, or whom a newcomer claims to be.
        if (m_tls && !tls_context::peer_name_matches(l.ssl, f.hi.name))
        {
            warn("refused node " + hex_id(f.hi.id) + ": its certificate does not name " + f.hi.name);
            return false;
        }
        l.peer       = f.hi.id;
        l.name       = f.hi.name;
        l.hello_seen = true;
        if (!listed)
            m_heard_book[f.hi.id] = member{f.hi.name, f.hi.addr, true};
        m_heard[f.hi.id] = clock::now();
        // The ids a peer gives are its own to choose, so what is kept of nodes nobody listed is bounded: past it the
        // one heard from longest ago goes, which a node still talking soon replaces.
        while (m_heard_book.size() > max_heard)
        {
            auto oldest = m_heard_book.end();
            for (auto it = m_heard_book.begin(); it != m_heard_book.end(); ++it)
            {
                const auto h = m_heard.find(it->first);
                if (oldest == m_heard_book.end() ||
                    (h != m_heard.end() && m_heard.count(oldest->first) && h->second < m_heard[oldest->first]))
                    oldest = it;
            }
            m_heard.erase(oldest->first);
            m_heard_book.erase(oldest);
        }
        return true;
    }

    switch (f.kind)
    {
    case wire::kind::message:
        if (f.msg.from != l.peer || f.msg.to != m_id)
            return false;
        // Not yet admitted: the leader the node it asked named, and nobody else, may move its log and term.
        if (!may_speak_for_cluster(l))
            return true;
        // A stranger's vote request could still move this node's term, so only members and recorded nodes are heard,
        // or anyone before this node has a membership.
        if (!m_node->is_member(l.peer) && !m_book.count(l.peer) && !m_node->voters().empty())
            return true;
        m_heard[l.peer] = clock::now();
        ++m_received;
        m_node->step(f.msg);
        arm_pump();
        return true;

    case wire::kind::join:
        // A newcomer asks for itself; a member may pass on a newcomer's request to the leader.
        if (f.req.id != l.peer && !m_node->is_member(l.peer))
            return false;
        // A newcomer's name is the one its hello was checked against, never a second one.
        if (f.req.id == l.peer && f.req.name != l.name)
            return false;
        // Answered on the newcomer's own connection, which it dialled to this node's address: whose word it is to take
        // until it is admitted. A newcomer of an older version reads nothing there and is not changed by it.
        if (f.req.id == l.peer && !l.outbound)
        {
            wire::hello lead;
            const raft::node_id who =
                m_node->current_role() == raft::role::leader ? m_id : m_node->leader();
            if (who == m_id)
                lead = wire::hello{m_id, m_cfg.name, m_cfg.advertise};
            else if (const member* mb = who != raft::no_node ? lookup(who) : nullptr)
                lead = wire::hello{who, mb->name, mb->addr};
            enqueue(&l, wire::encode_leader(lead));
        }
        handle_join(std::string(payload), f.req.id, f.req.name, f.req.addr, f.req.voter);
        return true;

    case wire::kind::command:
        // Only a member may hand the leader a command, and a leader that has since moved drops it, since the sender hears nothing either way.
        if (!m_node->is_member(l.peer))
            return false;
        handle_command(f.cmd.data);
        return true;

    case wire::kind::lease_req:
    case wire::kind::lease_grant:
    {
        if (!m_node->is_member(l.peer))
            return false;
        socketley::cluster::output out;
        const socketley::cluster::view v = make_view();
        if (f.kind == wire::kind::lease_req)
            m_brain->on_lease_req(l.peer, f.lease.nonce, now_ms(), v, out, f.lease.reports, f.lease.status);
        else
            m_brain->on_lease_grant(l.peer, f.lease.nonce, f.lease.index, now_ms(), v);
        flush_cluster(out);
        return true;
    }

    case wire::kind::refuse:
        // Only a node still waiting to be admitted takes it to heart, and a member never stops on another's word.
        if (m_cfg.join.empty() || m_node->is_member(m_id) || l.peer == m_id)
            return false;
        // Nor a joiner on the word of a node the one it asked did not name as the leader.
        if (!may_speak_for_cluster(l))
        {
            warn("ignored a refusal from " + hex_id(l.peer) + " (" + l.name + "), which " + m_cfg.join +
                 " did not name as the leader: " + f.no.why);
            return false;
        }
        fail_stop(f.no.why);
        return false;

    case wire::kind::hello:
    case wire::kind::leader:
        return false;
    }
    return false;
}

bool raft_host::on_seed_frame(link& l, const wire::frame& f)
{
    // The node this one dialled writes back one thing, and only while this node waits to be admitted.
    if (f.kind != wire::kind::leader || &l != m_join_link.get())
        return false;
    m_seed_spoke = true;
    if (f.hi.id != m_vouched || f.hi.name != m_vouched_name)
        debug(f.hi.id == raft::no_node ? m_cfg.join + " knows of no leader yet"
                                       : m_cfg.join + " names " + hex_id(f.hi.id) + " (" + f.hi.name + ") as the leader");
    // Itself it may not name: this node's word is not the cluster's.
    m_vouched      = f.hi.id == m_id ? raft::no_node : f.hi.id;
    m_vouched_name = m_vouched == raft::no_node ? std::string() : f.hi.name;
    return true;
}

bool raft_host::may_speak_for_cluster(const link& l)
{
    if (m_cfg.join.empty() || m_node->is_member(m_id))
        return true;
    // A node of an older version answers no join; it is let be what it was, everyone's word taken, as before.
    if (!m_seed_spoke && m_join_unanswered >= legacy_after)
        return true;
    // The id as the node dialled named it, and the name the peer's hello gave -- under TLS the one its certificate
    // names -- as that node knows the leader by: a peer that only claims the leader's id is not the leader.
    return m_vouched != raft::no_node && l.peer == m_vouched && l.name == m_vouched_name;
}

void raft_host::handle_command(const std::string& data)
{
    socketley::cluster::command c;
    if (m_node->current_role() != raft::role::leader || !socketley::cluster::decode(data, c))
        return;
    if (m_node->propose(data).status == raft::propose_status::ok)
        arm_pump();
}

bool raft_host::submit(const std::string& data, std::string& err)
{
    socketley::cluster::command c;
    if (m_stopped)
    {
        err = "this node has stopped taking part in the cluster\n";
        return false;
    }
    if (!socketley::cluster::decode(data, c))
    {
        err = "the cluster command is malformed\n";
        return false;
    }
    if (m_node->current_role() == raft::role::leader)
    {
        switch (m_node->propose(data).status)
        {
        case raft::propose_status::ok:
            arm_pump();
            return true;
        case raft::propose_status::busy:
            err = "the leader has too many uncommitted entries" + std::string(socketley::cluster::try_again_reply) + "\n";
            return false;
        default:
            err = "leadership is moving" + std::string(socketley::cluster::try_again_reply) + "\n";
            return false;
        }
    }
    const raft::node_id leader = m_node->leader();
    if (leader == raft::no_node)
    {
        err = "no leader is known: the cluster has no quorum or an election is running" +
              std::string(socketley::cluster::try_again_reply) + "\n";
        return false;
    }
    link* l = outbound(leader);
    if (!l)
    {
        err = "the leader " + describe(leader) + " cannot be reached from this node\n";
        return false;
    }
    enqueue(l, wire::encode(wire::command{data}));
    return true;
}

void raft_host::handle_join(const std::string& payload, raft::node_id id, const std::string& name,
                            const std::string& addr, bool voter)
{
    if (m_node->current_role() != raft::role::leader)
    {
        const raft::node_id leader = m_node->leader();
        if (leader != raft::no_node && leader != m_id)
            if (link* l = outbound(leader))
                enqueue(l, payload);
        return;
    }

    if (const std::string why = name_conflict(id, name); !why.empty())
    {
        warn("refused " + hex_id(id) + " (" + name + "): " + why);
        if (link* l = outbound(id))
            enqueue(l, wire::encode(wire::refusal{why}));
        return;
    }

    auto it = m_book.find(id);
    if (it == m_book.end() || it->second.name != name || it->second.addr != addr || it->second.voter != voter)
    {
        const raft::proposal p = m_node->propose(encode_record(id, member{name, addr, voter}));
        if (p.status == raft::propose_status::ok)
        {
            info("recording node " + hex_id(id) + " as " + name + " at " + addr);
            m_book[id] = member{name, addr, voter};
        }
    }
    if (!m_node->is_member(id))
    {
        const raft::proposal p = m_node->propose_add_learner(id);
        if (p.status == raft::propose_status::ok)
            info("adding " + describe(id) + " as a learner");
    }
    arm_pump();
}

void raft_host::try_join()
{
    if (m_cfg.join.empty() || m_stopped)
        return;
    if (m_node->is_member(m_id))
    {
        if (m_join_link)
        {
            info("joined the cluster as a " + std::string(m_node->is_voter(m_id) ? "voter" : "learner"));
            m_join_link->fail("joined");
        }
        return;
    }
    if (!m_join_link || m_join_link->state == link::phase::dead)
    {
        if (m_join_link)
            return;
        auto l = std::make_unique<link>();
        l->owner    = this;
        l->outbound = true;
        const std::string target = join_target();
        l->addr     = target;
        std::string host;
        if (target.empty() || !parse_numeric(target, l->sa, l->salen, &host))
            return;
        // The target's id is not known yet, so its certificate is held to the address that was dialled.
        l->name = host;
        l->answered = true;
        l->fd   = ::socket(l->sa.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (l->fd < 0)
            return;
        l->token = m_loop->register_owner(l.get());
        l->queue = ipc_frame::encode(wire::encode(wire::hello{m_id, m_cfg.name, m_cfg.advertise}));
        l->conn_req = io_request{l.get(), nullptr, l->fd, 0, op_connect};
        if (!m_loop->submit_connect(l->fd, reinterpret_cast<sockaddr*>(&l->sa), l->salen, &l->conn_req))
        {
            m_loop->deregister_owner(l.get());
            ::close(l->fd);
            return;
        }
        m_join_link = std::move(l);
    }
    // Counted only over a connection that is up, so a node that cannot be reached is not taken for an older one.
    if (!m_seed_spoke && m_join_link->state == link::phase::ready && m_join_unanswered < legacy_after &&
        ++m_join_unanswered == legacy_after)
        warn(m_cfg.join + " answered " + std::to_string(legacy_after) + " joins without naming the leader, as a node "
             "of an older version does: until admitted, this node takes the cluster's word from any node");
    enqueue(m_join_link.get(), wire::encode(wire::join{m_id, m_cfg.name, m_cfg.advertise, true}));
}

void raft_host::note_place(bool voter, bool learner, raft::index_t at)
{
    if (voter && m_was_learner && at > m_recovered_to)
        info("promoted to voter at " + std::to_string(at) + ", as " + describe(m_id));
    m_was_learner = learner;
}

void raft_host::promote_learners()
{
    const raft::index_t commit = m_node->commit_index();
    for (raft::node_id l : m_node->learners())
    {
        const member* mb = lookup(l);
        if (!mb || !mb->voter || m_node->match_index(l) < commit)
            continue;
        if (m_node->propose_add(l).status == raft::propose_status::ok)
        {
            info("promoting " + describe(l) + " to voter, its log caught up at " + std::to_string(commit));
            arm_pump();
        }
        return;
    }
}

std::string raft_host::name_conflict(raft::node_id id, const std::string& name) const
{
    std::map<raft::node_id, std::string> names;
    for (const auto& [other, mb] : m_book)
        names[other] = mb.name;
    const raft::node_id other = socketley::cluster::label_holder(names, id, name);
    if (other == 0)
        return {};
    const member& mb = m_book.at(other);
    return "--raft-name " + name + (mb.name == name ? "" : " (as {node}, like " + mb.name + ")") + " is already node "
         + hex_id(other) + " at " + mb.addr + ", and {node} in a cluster runtime's flags would name both alike: give this node "
           "another --raft-name";
}

void raft_host::ensure_own_record()
{
    auto it = m_book.find(m_id);
    if (it != m_book.end() && it->second.name == m_cfg.name && it->second.addr == m_cfg.advertise)
        return;
    if (const std::string why = name_conflict(m_id, m_cfg.name); !why.empty())
        return fail_stop(why);
    const member me{m_cfg.name, m_cfg.advertise, true};
    if (m_node->propose(encode_record(m_id, me)).status == raft::propose_status::ok)
    {
        m_book[m_id] = me;
        arm_pump();
    }
}

void raft_host::announce()
{
    namespace cl = socketley::cluster;
    if (m_stopped || !m_node->is_member(m_id) || m_ticks - m_announced_at < 10)
        return;
    const auto& nodes = m_brain->current().nodes;
    const auto it = nodes.find(m_id);
    if (it != nodes.end() && it->second.name == m_cfg.name && it->second.version == SOCKETLEY_VERSION
        && it->second.ram == m_cap_ram && it->second.cpu == m_cap_cpu && it->second.zone == m_cfg.zone)
        return;
    m_announced_at = m_ticks;
    cl::command c;
    c.op          = cl::op::node_info;
    c.node        = m_id;
    c.rec.name    = m_cfg.name;
    c.rec.version = SOCKETLEY_VERSION;
    c.rec.ram     = m_cap_ram;
    c.rec.cpu     = m_cap_cpu;
    c.rec.zone    = m_cfg.zone;
    std::string err;
    // Said again ten ticks on if it did not take, which a leaderless moment is.
    if (!submit(cl::encode(c), err))
        debug("node_info not proposed yet: " + err);
}

void raft_host::report_ready()
{
    namespace cl = socketley::cluster;
    if (m_stopped || !m_node->is_member(m_id))
        return;
    const cl::state& st = m_brain->current();
    for (const auto& [name, held] : st.owners)
    {
        if (!held.count(m_id))
            continue;
        const auto r = st.ready.find(name);
        const bool logged = r != st.ready.end() && r->second.count(m_id);
        const bool now = m_local_ready.count(name) > 0;
        if (logged == now)
        {
            m_ready_said.erase(name);
            continue;
        }
        // Said once and again only after ten ticks, since the leader may have been moving when it was first said.
        auto said = m_ready_said.find(name);
        if (said != m_ready_said.end() && m_ticks - said->second < 10)
            continue;
        cl::command c;
        c.op   = cl::op::ready;
        c.name = name;
        c.node = m_id;
        c.up   = now;
        std::string err;
        if (submit(cl::encode(c), err))
            m_ready_said[name] = m_ticks;
    }
    for (auto it = m_ready_said.begin(); it != m_ready_said.end();)
        it = st.owners.count(it->first) ? std::next(it) : m_ready_said.erase(it);
}

void raft_host::take_update()
{
    namespace cl = socketley::cluster;
    const cl::rollout_record& r = m_brain->current().rollout;
    if (m_stopped || r.now != cl::rollout_record::step::updating || r.at >= r.order.size() || r.order[r.at] != m_id
        || r.version == SOCKETLEY_VERSION || m_update_taken == std::pair{r.version, r.at})
        return;
    m_update_taken = {r.version, r.at};
    auto halt = [&](const std::string& why) {
        warn("update to " + r.version + " halted: " + why);
        cl::command c;
        c.op              = cl::op::rollout;
        c.roll            = r;
        c.roll.why        = node_name(m_id) + ": " + why;
        c.roll.stopped_at = r.now;
        c.roll.now        = cl::rollout_record::step::halted;
        std::string err;
        if (!submit(cl::encode(c), err)) {}
    };
    if (r.source.starts_with("binary:"))
    {
        const std::string path = r.source.substr(7);
        // Checked and later run through one descriptor, so a file changed after the check is not the one that runs.
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        const std::string sum = fd >= 0 ? socketley::crypto::sha256_fd(fd) : std::string();
        if (sum.empty())
        {
            if (fd >= 0)
                ::close(fd);
            return halt(path + " cannot be read here");
        }
        if (sum != r.sha256 || ::access(path.c_str(), X_OK) != 0)
        {
            ::close(fd);
            return halt(sum != r.sha256 ? path + " has SHA-256 " + sum + " here, not the " + r.sha256 + " the update was started with"
                                        : path + " is not executable here");
        }
        info("updating to " + r.version + ": stopping, to start again as " + path);
        m_reexec    = path;
        m_reexec_fd = fd;
        // The daemon's own stop, the leadership handed over first, then the new binary in the same process.
        ::kill(::getpid(), SIGTERM);
        return;
    }
    // A package goes through socketley update, which only root may run and which restarts the service.
    std::vector<std::string> argv = {"socketley", "update"};
    if (r.source.starts_with("deb:"))
    {
        const std::string path = r.source.substr(4);
        if (socketley::crypto::sha256_file(path) != r.sha256)
            return halt(path + " is not the package the update was started with (its SHA-256 differs, or it is missing)");
        argv.insert(argv.end(), {"--deb", path});
    }
    else
        argv.insert(argv.end(), {"--to", r.version});
    if (::geteuid() != 0)
        return halt("installing a package takes root, and this daemon runs as uid " + std::to_string(::geteuid()));
    info("updating to " + r.version + " through socketley update");
    std::vector<char*> av;
    for (std::string& a : argv)
        av.push_back(a.data());
    av.push_back(nullptr);
    pid_t pid = 0;
    if (::posix_spawnp(&pid, "socketley", nullptr, nullptr, av.data(), environ) != 0)
        halt("socketley update could not be started");
}

std::string raft_host::rollout_status() const
{
    namespace cl = socketley::cluster;
    const cl::rollout_record& r = m_brain->current().rollout;
    if (r.now == cl::rollout_record::step::none)
        return "no update has been started\n";
    std::string out = "update to " + r.version + " (" + r.source + "), " + cl::step_name(r.now);
    if (r.active() && r.at < r.order.size())
        out += " at " + node_name(r.order[r.at]) + ", " + std::to_string(r.at + 1) + " of " + std::to_string(r.order.size());
    out += "\n";
    if (r.now == cl::rollout_record::step::halted)
        out += "halted while " + std::string(cl::step_name(r.stopped_at)) + ": " + r.why
             + "\n  socketley cluster update --resume  goes on; --rollback installs " + r.previous + " again\n";
    for (size_t i = 0; i < r.order.size(); ++i)
    {
        const auto rec = m_brain->current().nodes.find(r.order[i]);
        out += "  " + node_name(r.order[i]) + "  " + (rec != m_brain->current().nodes.end() ? rec->second.version : std::string("?"))
             + (i < r.at || r.now == cl::rollout_record::step::done ? "  updated" : i == r.at && r.active() ? "  <- now" : "") + "\n";
    }
    return out;
}

socketley::raft::node_id raft_host::find_node(const std::string& name) const
{
    for (const auto& [id, mb] : m_applied_book)
        if (mb.name == name || socketley::cluster::node_label(mb.name) == name || hex_id(id) == name)
            return id;
    return raft::no_node;
}

void raft_host::retire(link* l)
{
    std::unique_ptr<link> owned;
    for (auto it = m_out.begin(); it != m_out.end(); ++it)
        if (it->second.get() == l)
        {
            owned = std::move(it->second);
            m_out.erase(it);
            break;
        }
    if (!owned)
        for (auto it = m_in.begin(); it != m_in.end(); ++it)
            if (it->get() == l)
            {
                owned = std::move(*it);
                m_in.erase(it);
                break;
            }
    if (!owned && m_join_link.get() == l)
        owned = std::move(m_join_link);
    if (!owned)
        return;

    // Closing through the loop cancels what is still queued on the descriptor, and the storage waits in the graveyard for those completions.
    if (l->fd >= 0)
        m_loop->close_fd(l->fd);
    l->fd = -1;
    m_loop->deregister_owner(l);
    m_graveyard.push_back(grave{std::move(owned), l->token});
}

void raft_host::reap()
{
    std::erase_if(m_graveyard, [this](const grave& g) { return m_loop->token_inflight(g.token) == 0; });
}

// ─── membership book ───

const raft_host::member* raft_host::lookup(raft::node_id id) const
{
    auto it = m_book.find(id);
    if (it != m_book.end())
        return &it->second;
    auto h = m_heard_book.find(id);
    return h == m_heard_book.end() ? nullptr : &h->second;
}

void raft_host::refresh_book()
{
    m_book = m_applied_book;
    for (raft::index_t i = std::max(m_applied, m_node->first_index() - 1) + 1; i <= m_node->last_index(); ++i)
    {
        const raft::entry* e = m_node->entry_at(i);
        raft::node_id id = raft::no_node;
        member mb;
        if (e && e->type == raft::entry_type::normal && decode_record(e->data, id, mb))
            m_book[id] = mb;
    }
}

std::string raft_host::describe(raft::node_id id) const
{
    const member* mb = lookup(id);
    return hex_id(id) + (mb ? "(" + mb->name + ")" : "");
}

std::string raft_host::encode_record(raft::node_id id, const member& m)
{
    std::string out = "M";
    socketley::bytes::append64(out, id);
    out += static_cast<char>(m.voter ? 1 : 0);
    out += static_cast<char>(std::min<size_t>(m.name.size(), 255));
    out.append(m.name, 0, 255);
    out += static_cast<char>(std::min<size_t>(m.addr.size(), 255));
    out.append(m.addr, 0, 255);
    return out;
}

bool raft_host::decode_record(std::string_view data, raft::node_id& id, member& m)
{
    size_t off = 1;
    if (data.empty() || data[0] != 'M' || !get_u64(data, off, id) || off >= data.size())
        return false;
    m.voter = data[off++] != 0;
    return get_label(data, off, m.name) && get_label(data, off, m.addr) && off == data.size();
}

std::string raft_host::encode_book(const book& b)
{
    std::string out = "B";
    for (const auto& [id, m] : b)
        out += encode_record(id, m).substr(1);
    return out;
}

bool raft_host::decode_book(std::string_view data, book& b)
{
    b.clear();
    if (data.empty() || data[0] != 'B')
        return false;
    size_t off = 1;
    while (off < data.size())
    {
        raft::node_id id = 0;
        member m;
        if (!get_u64(data, off, id) || off >= data.size())
            return false;
        m.voter = data[off++] != 0;
        if (!get_label(data, off, m.name) || !get_label(data, off, m.addr))
            return false;
        b[id] = std::move(m);
    }
    return true;
}

std::string raft_host::node_name(raft::node_id id) const
{
    // Its own name is known before the log holds its record, and a spec's flags are dry-run with it.
    if (id == m_id)
        return m_cfg.name;
    const member* mb = lookup(id);
    return mb ? mb->name : hex_id(id);
}

// A snapshot is the membership book and the cluster state, each length-prefixed; an older one is the bare book.
std::string raft_host::encode_snapshot(const book& b, const socketley::cluster::state& c)
{
    socketley::bytes::writer w;
    w.u8('N');
    w.bytes(encode_book(b));
    w.bytes(socketley::cluster::encode(c));
    return w.take();
}

bool raft_host::decode_snapshot(std::string_view data, book& b, socketley::cluster::state& c)
{
    c = socketley::cluster::state{};
    if (!data.empty() && data[0] == 'B')
        return decode_book(data, b);
    socketley::bytes::reader r(data);
    uint8_t tag = 0;
    std::string book_bytes, cluster_bytes;
    if (!r.u8(tag) || tag != 'N' || !r.bytes(book_bytes, ipc_frame::max_payload)
        || !r.bytes(cluster_bytes, ipc_frame::max_payload) || r.left() != 0)
        return false;
    return decode_book(book_bytes, b) && socketley::cluster::decode(cluster_bytes, c);
}

// ─── cache primaries ───

std::string raft_host::primary_address(const std::string& name) const
{
    namespace cl = socketley::cluster;
    const cl::state& st = m_brain->current();
    auto lead = st.primaries.find(name);
    auto sp   = st.specs.find(name);
    if (lead == st.primaries.end() || sp == st.specs.end() || lead->second.node == 0)
        return {};
    const member* mb = lookup(lead->second.node);
    if (!mb)
        return {};
    const size_t colon = mb->addr.rfind(':');
    if (colon == std::string::npos)
        return {};
    return cl::replica_address(cl::expand_args(st.args_on(name, lead->second.node), mb->name), mb->addr.substr(0, colon));
}

socketley::cluster::want raft_host::desired() const
{
    socketley::cluster::want w = m_brain->desired(now_ms());
    for (auto& it : w.owned)
    {
        it.args = expand_addr(std::move(it.args));
        if (it.cache && it.role == socketley::cluster::replica_mode::follower)
            it.target = primary_address(it.name);
    }
    return w;
}

std::vector<std::string> raft_host::expand_addr(std::vector<std::string> args) const
{
    // The host this node advertises to its peers, which is where a replica's clients on the network reach it.
    const std::string& adv = m_cfg.advertise.empty() ? m_cfg.listen : m_cfg.advertise;
    const std::string host = adv.substr(0, adv.rfind(':'));
    const std::string bare = host.size() > 2 && host.front() == '[' && host.back() == ']' ? host.substr(1, host.size() - 2) : host;
    for (std::string& a : args)
        for (size_t at = a.find("{node.addr}"); at != std::string::npos; at = a.find("{node.addr}", at + bare.size()))
            a.replace(at, 11, bare);
    return args;
}

std::map<std::string, std::vector<std::pair<std::string, uint16_t>>> raft_host::primary_endpoints() const
{
    namespace cl = socketley::cluster;
    std::map<std::string, std::vector<std::pair<std::string, uint16_t>>> out;
    auto add = [&](const std::string& name, const std::string& addr) {
        const size_t colon = addr.rfind(':');
        if (colon == std::string::npos)
            return;
        uint16_t port = 0;
        const std::string_view digits = std::string_view(addr).substr(colon + 1);
        const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
        if (ec == std::errc{} && end == digits.data() + digits.size() && port != 0)
            out[name].emplace_back(addr.substr(0, colon), port);
    };
    const cl::state& st = m_brain->current();
    for (const auto& entry : st.primaries)
        add(entry.first, primary_address(entry.first));
    // Any other type at each replica that has said it serves, on the host its node advertises.
    for (const auto& [name, held] : st.ready)
    {
        const auto sp = st.specs.find(name);
        if (sp == st.specs.end() || st.primaries.count(name))
            continue;
        for (raft::node_id n : held)
            if (const member* mb = lookup(n))
                if (const size_t colon = mb->addr.rfind(':'); colon != std::string::npos)
                    add(name, cl::replica_address(cl::expand_args(st.args_on(name, n), mb->name), mb->addr.substr(0, colon)));
    }
    return out;
}

// ─── shutdown and status ───

std::string raft_host::placement() const
{
    namespace cl = socketley::cluster;
    const cl::state& st = m_brain->current();
    std::string out;

    if (st.specs.empty())
    {
        out += "no cluster runtimes declared\n";
    }
    else
    {
        struct line { std::string name, type, want, placed, demand, nodes, note; };
        std::vector<line> rows;
        size_t w[3] = {7, 4, 6};
        // What the leader's last plan could not place, which only the leader knows.
        std::map<std::string, std::string> short_of;
        for (const cl::shortfall& f : m_brain->shortfalls())
            short_of[f.name] += (short_of[f.name].empty() ? "" : "; ") + f.why;
        // A replica its node says runs at its limit.
        std::map<std::string, std::string> tight;
        for (const auto& [id, mb] : m_applied_book)
            if (auto stat = m_brain->status_of(id))
                for (const std::string& n : stat->tight)
                    tight[n] += (tight[n].empty() ? "" : ", ") + mb.name;
        for (const auto& [name, sp] : st.specs)
        {
            line l;
            l.name   = name;
            l.type   = sp.type;
            l.want   = sp.every ? "all"
                     : sp.replicas_max ? std::to_string(sp.replicas) + "/" + std::to_string(sp.replicas_min) + ".."
                                             + std::to_string(sp.replicas_max)
                                       : std::to_string(sp.replicas);
            l.placed = std::to_string(st.placed(name));
            const cl::demand d = cl::demand_of(sp);
            l.demand = socketley::cgroup::format_memory(d.ram) + "/" + socketley::cgroup::format_cpu(d.cpu);
            auto it = st.owners.find(name);
            if (it != st.owners.end())
                for (raft::node_id n : it->second)
                {
                    if (!l.nodes.empty()) l.nodes += ' ';
                    l.nodes += node_name(n);
                }
            if (l.nodes.empty())
                l.nodes = "-";
            // The count on every node, the leader's reason where it is the leader asked.
            const auto f = short_of.find(name);
            if (const size_t m = st.missing(name))
                l.note = std::to_string(m) + (m == 1 ? " replica" : " replicas") + " unplaced: "
                         + (f != short_of.end() ? f->second : std::string("no more live nodes to hold ") + (m == 1 ? "it" : "them"));
            else if (f != short_of.end())
                l.note = f->second;
            if (auto sl = st.stale.find(name); sl != st.stale.end())
            {
                std::string on;
                for (const auto& entry : sl->second)
                    on += (on.empty() ? "" : ", ") + node_name(entry.first);
                l.note += (l.note.empty() ? "" : "; ") + std::string("old flags on ") + on + ", made again one at a time";
            }
            if (auto t = tight.find(name); t != tight.end())
                l.note += (l.note.empty() ? "" : "; ") + std::string("too tight on ") + t->second
                        + ": it runs at its --memory or --cpu";
            w[0] = std::max(w[0], l.name.size());
            w[1] = std::max(w[1], l.type.size());
            w[2] = std::max(w[2], l.demand.size());
            rows.push_back(std::move(l));
        }
        auto pad = [](const std::string& s, size_t n) { return s + std::string(n > s.size() ? n - s.size() : 0, ' ') + "  "; };
        out += pad("RUNTIME", w[0]) + pad("TYPE", w[1]) + pad("REPLICAS", 8) + pad("PLACED", 6) + pad("DEMAND", w[2]) + "NODES\n";
        for (const line& l : rows)
            out += pad(l.name, w[0]) + pad(l.type, w[1]) + pad(l.want, 8) + pad(l.placed, 6) + pad(l.demand, w[2]) + l.nodes
                 + (l.note.empty() ? "" : "  (" + l.note + ")") + "\n";
    }

    const uint64_t at = now_ms();
    const bool leader = m_node->current_role() == raft::role::leader;

    // A cache is led by one replica, and what each copy has reached is only known where the lease requests arrive.
    bool titled = false;
    for (const auto& [name, lead] : st.primaries)
    {
        if (!titled)
            out += "\nCACHE PRIMARIES\n";
        titled = true;
        out += name + "  " + (lead.node ? "primary " + node_name(lead.node) + " (epoch " + std::to_string(lead.epoch) + ")"
                                        : "no primary yet (epoch " + std::to_string(lead.epoch) + ")") + "\n";
        auto held = st.owners.find(name);
        if (held == st.owners.end())
            continue;
        for (raft::node_id n : held->second)
        {
            out += "  " + node_name(n) + "  " + (n == lead.node ? "primary " : "follower");
            if (auto rep = m_brain->report_of(n, name))
            {
                out += "  copy at epoch " + std::to_string(rep->epoch) + " offset " + std::to_string(rep->offset);
                if (n != m_id)
                    if (auto age = m_brain->report_age_ms(n, name, at))
                        out += "  (heard " + std::to_string(*age) + " ms ago)";
            }
            else
            {
                out += "  no report from it";
                if (!leader && n != m_id)
                    out += " here: only the leader hears the other nodes";
            }
            out += "\n";
        }
    }

    out += "\n" + nodes();
    out += "\nthis node: " + node_name(m_id) + ", " + role_name(m_node->current_role()) + ", "
         + (m_brain->serving(at) ? "serving (lease " + std::to_string(m_brain->lease_left_ms(at)) + " ms left)"
                                 : std::string("NOT serving: no lease, or its log has not caught up to the leader's")) + "\n";
    // A name an older log recorded is shown as a terminal may show it.
    return socketley::ascii::printable(out);
}

std::vector<raft::node_id> raft_host::live_nodes() const
{
    if (m_node->current_role() != raft::role::leader)
        return m_node->voters();
    return m_brain->live(now_ms(), socketley::cluster::view_of(*m_node, m_applied, m_last_proposed));
}

std::string raft_host::fleet_json() const
{
    namespace cl = socketley::cluster;
    using socketley::json::quote;
    const cl::state& st = m_brain->current();
    const uint64_t at = now_ms();
    const bool leader = m_node->current_role() == raft::role::leader;
    const std::vector<raft::node_id> alive = m_brain->live(at, cl::view_of(*m_node, m_applied, m_last_proposed));
    auto num = [](uint64_t v) { return std::to_string(v); };
    std::string out = "{\"enabled\":true,\"self\":" + quote(node_name(m_id)) + ",\"role\":" + quote(role_name(m_node->current_role()))
                    + ",\"leader\":" + quote(m_node->leader() ? node_name(m_node->leader()) : std::string()) + ",\"nodes\":[";
    bool first = true;
    for (raft::node_id id : m_node->voters())
    {
        const auto rec = st.nodes.find(id);
        const cl::demand planned = st.used(id);
        const auto stat = m_brain->status_of(id);
        std::string state = !leader ? (id == m_id ? "this node" : "unknown") :
                            std::find(alive.begin(), alive.end(), id) != alive.end() ? "up" : "down";
        out += std::string(first ? "" : ",") + "{\"name\":" + quote(node_name(id)) + ",\"self\":" + (id == m_id ? "true" : "false")
             + ",\"leader\":" + (id == m_node->leader() ? "true" : "false") + ",\"state\":" + quote(state)
             + ",\"version\":" + quote(rec != st.nodes.end() ? rec->second.version : std::string())
             + ",\"ram\":" + num(rec != st.nodes.end() ? rec->second.ram : 0) + ",\"cpu\":" + num(rec != st.nodes.end() ? rec->second.cpu : 0)
             + ",\"planned_ram\":" + num(planned.ram) + ",\"planned_cpu\":" + num(planned.cpu)
             + ",\"used_ram\":" + num(stat ? stat->memory_used : 0) + ",\"used_cpu\":" + num(stat ? stat->cpu_used : 0)
             + ",\"replicas\":" + num(st.load(id)) + ",\"drain\":" + (rec != st.nodes.end() && rec->second.drain ? "true" : "false")
             + ",\"force\":" + (rec != st.nodes.end() && rec->second.force ? "true" : "false")
             + ",\"zone\":" + quote(rec != st.nodes.end() ? rec->second.zone : std::string());
        // Where its peers reach it, which a new machine's --raft-join names.
        if (const member* mb = lookup(id))
            out += ",\"addr\":" + quote(mb->addr);
        if (leader && id != m_id)
            if (auto age = m_brain->heard_ms_ago(id, at))
                out += ",\"heard_ms\":" + num(*age);
        out += "}";
        first = false;
    }
    out += "],\"runtimes\":[";
    std::map<std::string, std::string> short_of;
    for (const cl::shortfall& f : m_brain->shortfalls())
        short_of[f.name] += (short_of[f.name].empty() ? "" : "; ") + f.why;
    // The replicas their nodes say run at their --memory or --cpu.
    std::map<std::string, std::vector<std::string>> tight;
    for (raft::node_id id : m_node->voters())
        if (auto stat = m_brain->status_of(id))
            for (const std::string& n : stat->tight)
                tight[n].push_back(node_name(id));
    first = true;
    for (const auto& [name, sp] : st.specs)
    {
        const cl::demand d = cl::demand_of(sp);
        out += std::string(first ? "" : ",") + "{\"name\":" + quote(name) + ",\"type\":" + quote(sp.type) + ",\"replicas\":"
             + num(st.wanted(name)) + ",\"every\":" + (sp.every ? "true" : "false") + ",\"class\":"
             + quote(cl::class_name(cl::class_of(sp.type, sp.args))) + ",\"ram\":" + num(d.ram) + ",\"cpu\":" + num(d.cpu) + ",\"on\":[";
        for (size_t i = 0; i < sp.on.size(); ++i)
            out += (i ? "," : "") + quote(sp.on[i]);
        // The flags as the dashboard may show them, which it also reads its edges from.
        out += "],\"args\":[";
        const std::vector<std::string> shown = runtime_schema::redacted(sp.args);
        for (size_t i = 0; i < shown.size(); ++i)
            out += (i ? "," : "") + quote(shown[i]);
        out += "],\"spread\":" + std::string(sp.spread ? "true" : "false") + ",\"near\":" + quote(sp.near);
        if (sp.replicas_max)
            out += ",\"range\":[" + num(sp.replicas_min) + "," + num(sp.replicas_max) + "]";
        out += ",\"nodes\":[";
        bool f2 = true;
        const auto held = st.owners.find(name);
        const auto ready = st.ready.find(name);
        if (held != st.owners.end())
            for (raft::node_id n : held->second)
            {
                out += std::string(f2 ? "" : ",") + "{\"name\":" + quote(node_name(n)) + ",\"ready\":"
                     + (ready != st.ready.end() && ready->second.count(n) ? "true" : "false") + "}";
                f2 = false;
            }
        out += "]";
        if (auto p = st.primaries.find(name); p != st.primaries.end() && p->second.node)
            out += ",\"primary\":" + quote(node_name(p->second.node));
        if (auto t = tight.find(name); t != tight.end())
        {
            out += ",\"tight\":[";
            for (size_t i = 0; i < t->second.size(); ++i)
                out += (i ? "," : "") + quote(t->second[i]);
            out += "]";
        }
        // The replicas an edit has not replaced yet.
        if (auto sl = st.stale.find(name); sl != st.stale.end())
        {
            out += ",\"stale\":[";
            bool f3 = true;
            for (const auto& entry : sl->second)
            {
                out += std::string(f3 ? "" : ",") + quote(node_name(entry.first));
                f3 = false;
            }
            out += "]";
        }
        if (auto s = short_of.find(name); s != short_of.end())
            out += ",\"note\":" + quote(s->second);
        out += "}";
        first = false;
    }
    out += "],\"events\":[";
    for (size_t i = m_events.size(); i-- > 0;)
        out += std::string(i + 1 == m_events.size() ? "" : ",") + "{\"at\":" + std::to_string(m_events[i].at) + ",\"text\":"
             + quote(m_events[i].text) + "}";
    out += "]}";
    return out;
}

std::string raft_host::nodes() const
{
    namespace cl = socketley::cluster;
    using socketley::cgroup::format_cpu;
    using socketley::cgroup::format_memory;
    const cl::state& st = m_brain->current();
    const uint64_t at = now_ms();
    const bool leader = m_node->current_role() == raft::role::leader;
    const std::vector<raft::node_id> alive = m_brain->live(at, cl::view_of(*m_node, m_applied, m_last_proposed));

    struct line { std::string name, version, mem, cpu, used, load, state; };
    std::vector<line> rows;
    for (raft::node_id id : m_node->voters())
    {
        line l;
        l.name = node_name(id);
        const auto rec = st.nodes.find(id);
        const cl::demand planned = st.used(id);
        if (rec != st.nodes.end())
        {
            l.version = rec->second.version;
            l.mem = format_memory(planned.ram) + "/" + format_memory(rec->second.ram);
            l.cpu = format_cpu(planned.cpu) + "/" + format_cpu(rec->second.cpu);
        }
        else
        {
            l.version = "?";
            l.mem = format_memory(planned.ram) + "/?";
            l.cpu = format_cpu(planned.cpu) + "/?";
        }
        if (auto s = m_brain->status_of(id); s && (s->memory_used || s->cpu_used))
            l.used = format_memory(s->memory_used) + " " + format_cpu(s->cpu_used);
        else
            l.used = "-";
        l.load = std::to_string(st.load(id));
        if (!leader)
            l.state = id == m_id ? "this node" : "liveness is judged by the leader";
        else if (std::find(alive.begin(), alive.end(), id) != alive.end())
            l.state = id == m_id ? "up (leader)" : "up";
        else
            l.state = "DOWN, its replicas are being moved";
        if (leader && id != m_id)
            if (auto age = m_brain->heard_ms_ago(id, at))
                l.state += ", last lease request " + std::to_string(*age) + " ms ago";
        if (rec != st.nodes.end() && rec->second.drain)
        {
            size_t left = st.load(id);
            l.state += left ? ", DRAINING: " + std::to_string(left) + (left == 1 ? " replica" : " replicas") + " left"
                            : ", drained: empty";
            if (rec->second.force)
                l.state += " (forced)";
        }
        rows.push_back(std::move(l));
    }
    size_t w[5] = {4, 7, 6, 3, 4};
    for (const line& l : rows)
    {
        w[0] = std::max(w[0], l.name.size());
        w[1] = std::max(w[1], l.version.size());
        w[2] = std::max(w[2], l.mem.size());
        w[3] = std::max(w[3], l.cpu.size());
        w[4] = std::max(w[4], l.used.size());
    }
    auto pad = [](const std::string& s, size_t n) { return s + std::string(n > s.size() ? n - s.size() : 0, ' ') + "  "; };
    std::string out = pad("NODE", w[0]) + pad("VERSION", w[1]) + pad("MEMORY", w[2]) + pad("CPU", w[3]) + pad("USED", w[4])
                    + "REPLICAS  STATE\n";
    for (const line& l : rows)
        out += pad(l.name, w[0]) + pad(l.version, w[1]) + pad(l.mem, w[2]) + pad(l.cpu, w[3]) + pad(l.used, w[4])
             + pad(l.load, 8) + l.state + "\n";
    return out;
}

void raft_host::hand_over(event_loop& loop)
{
    if (!m_node || m_stopped || m_node->current_role() != raft::role::leader)
        return;
    raft::node_id best = raft::no_node;
    raft::index_t best_match = 0;
    for (raft::node_id v : m_node->voters())
        if (v != m_id && m_node->match_index(v) >= best_match)
        {
            best = v;
            best_match = m_node->match_index(v);
        }
    if (best == raft::no_node || !m_node->transfer_leadership(best))
        return;
    info("handing leadership to " + describe(best) + " before shutting down");
    arm_pump();
    const auto deadline = clock::now() + std::chrono::milliseconds(2ull * m_cfg.election_ticks * m_cfg.tick_ms);
    // Until the successor is heard from, so the report below names it rather than guessing.
    while (clock::now() < deadline && !m_stopped
           && (m_node->current_role() == raft::role::leader || m_node->leader() == raft::no_node))
        loop.poll_completions(static_cast<int>(m_cfg.tick_ms));
    // The follower this node became has a vote durable or in flight, so the ready it produced is written before exit.
    for (int i = 0; i < 200 && (m_wal.busy() || m_node->has_ready()) && !m_stopped; ++i)
    {
        arm_pump();
        loop.poll_completions(10);
    }
    if (m_node->current_role() == raft::role::leader)
        info("leadership did not move; stopping as leader");
    else if (m_node->leader() != raft::no_node && m_node->leader() != m_id)
        info("leadership handed over to " + describe(m_node->leader()));
    else
        info("stepped down; no new leader heard from yet");
}

void raft_host::stop()
{
    if (!m_loop)
        return;
    const bool was_stopped = m_stopped;
    m_stopped = true;
    if (m_tick_armed)
        if (!m_loop->submit_timeout_remove(&m_tick_req)) {}
    if (m_listen_fd >= 0)
    {
        m_loop->close_fd(m_listen_fd);
        m_listen_fd = -1;
    }
    if (!was_stopped)
    {
        std::vector<link*> all;
        for (auto& [id, l] : m_out)
            all.push_back(l.get());
        for (auto& l : m_in)
            all.push_back(l.get());
        if (m_join_link)
            all.push_back(m_join_link.get());
        for (link* l : all)
            l->fail("the daemon is stopping");
    }
    for (int i = 0; i < 300; ++i)
    {
        reap();
        if (m_graveyard.empty() && !m_wal.busy() && m_loop->owner_inflight(this) == 0)
            break;
        m_loop->poll_completions(10);
    }
    m_wal.retire();
    m_loop->deregister_owner(this);
}

std::string raft_host::status(int& exit_code) const
{
    std::string out;
    auto line = [&out](const char* k, const std::string& v)
    {
        char key[16];
        std::snprintf(key, sizeof key, "%-11s", (std::string(k) + ":").c_str());
        out += key;
        out += v;
        out += '\n';
    };

    const raft::node& n = *m_node;
    line("node", describe(m_id));
    line("role", m_fatal.empty() ? role_name(n.current_role()) : "stopped");
    line("term", std::to_string(n.term()));
    line("leader", n.leader() ? describe(n.leader()) : "none known");
    line("commit", std::to_string(n.commit_index()));
    line("applied", std::to_string(m_applied));
    line("log", std::to_string(n.first_index()) + ".." + std::to_string(n.last_index()) + " (snapshot at "
                + std::to_string(n.current_snapshot().index) + ")");

    std::string v, l;
    for (raft::node_id id : n.voters())
    {
        if (!v.empty()) v += ' ';
        v += describe(id);
    }
    for (raft::node_id id : n.learners())
    {
        if (!l.empty()) l += ' ';
        l += describe(id);
    }
    line("voters", v.empty() ? "none" : v);
    line("learners", l.empty() ? "none" : l);
    if (!m_cfg.mesh.empty())
        line("mesh", m_cfg.mesh + (m_tls ? ", with mutual TLS inside it" : "") + "; " + std::to_string(m_mesh_strangers) +
                         " connection(s) from outside the network turned away");

    const auto now = clock::now();
    const auto window = std::chrono::milliseconds(static_cast<uint64_t>(m_cfg.election_ticks) * m_cfg.tick_ms);
    size_t heard = 0;
    for (raft::node_id id : n.voters())
    {
        if (id == m_id)
        {
            ++heard;
            continue;
        }
        auto it = m_heard.find(id);
        if (it != m_heard.end() && now - it->second <= window)
            ++heard;
    }
    const size_t quorum = n.voters().size() / 2 + 1;
    const bool reachable = !n.voters().empty() && heard >= quorum;
    line("quorum", std::string(reachable ? "reachable" : "NOT reachable") + " (" + std::to_string(heard) + " of "
                   + std::to_string(n.voters().size()) + " voters heard within "
                   + std::to_string(window.count()) + " ms)");
    const uint64_t at = now_ms();
    line("cluster", std::to_string(m_brain->current().specs.size()) + " runtime(s) declared, this node "
                    + (m_brain->serving(at) ? "may serve its replicas (lease " + std::to_string(m_brain->lease_left_ms(at)) + " ms left)"
                                            : std::string("holds no lease and serves none")));
    line("transport", std::string(m_tls ? "mutual TLS" : "cleartext (--raft-insecure)") + ", " + std::to_string(m_sent)
                      + " frames sent, " + std::to_string(m_received) + " received, " + std::to_string(m_dropped)
                      + " dropped");
    line("wal", m_cfg.dir + ", " + std::to_string(m_wal.fsyncs()) + " fsyncs, "
                + std::to_string(m_wal.bytes_written()) + " bytes");
    if (!m_fatal.empty())
        line("error", m_fatal);

    const bool leader_known = n.leader() != raft::no_node;
    if (!m_fatal.empty() || !leader_known || !reachable)
    {
        out += "no leader with a reachable quorum; cluster writes are refused\n";
        exit_code = 2;
    }
    else
    {
        exit_code = 0;
    }
    return socketley::ascii::printable(out);
}
