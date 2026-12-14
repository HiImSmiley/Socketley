#include "shield_run.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstring>

#include "shield_instance.h"
#include "shield_lua.h"
#include "../../shared/cluster/node_links.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/net/list_fetch.h"
#include "../../shared/net/unix_listener.h"
#include "../../shared/persist/private_dir.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/duration_parse.h"
#include "../../shared/util/capabilities.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::shield
{

namespace
{

// The ports scanners knock on and no service of a socketley host answers: telnet, MSSQL, RDP, VNC, adb, TR-069,
// an open Redis, Winbox, and the IoT exploits' favourite.
constexpr uint16_t default_traps[] = {23, 2323, 1433, 3389, 5900, 5555, 6379, 7547, 8291, 37215};
// How long a trapped connection is held, and how many at most: a quarter of the worker's descriptors, up to 1024.
constexpr int64_t tarpit_hold_ms = 10 * 60 * 1000;
constexpr size_t tarpit_cap = 1024;
// What one node may send in a minute before the rest of the minute is dropped.
constexpr uint32_t node_frames_per_minute = 10000;
constexpr int64_t flush_after_ms = 50;

std::string left_text(int64_t ms)
{
    if (ms == INT64_MAX)
        return "forever";
    int64_t s = std::max<int64_t>(0, (ms + 999) / 1000);
    const int64_t d = s / 86400;
    s %= 86400;
    const int64_t h = s / 3600;
    s %= 3600;
    const int64_t m = s / 60;
    s %= 60;
    std::string out;
    if (d)
        out += std::to_string(d) + "d";
    if (d || h)
        out += std::to_string(h) + "h";
    if (!d && (h || m))
        out += std::to_string(m) + "m";
    if (!d && !h)
        out += std::to_string(s) + "s";
    return out;
}

bool parse_i64(std::string_view s, int64_t& v)
{
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc{} && p == s.data() + s.size();
}

std::vector<uint16_t> trap_candidates()
{
    std::vector<uint16_t> out;
    if (const char* t = settings::text("SOCKETLEY_SHIELD_TRAPS"))
    {
        for (const std::string& w : net::lists::split(t))
        {
            int64_t v = 0;
            if (parse_i64(w, v) && v > 0 && v < 65536)
                out.push_back(static_cast<uint16_t>(v));
        }
        return out;
    }
    return {std::begin(default_traps), std::end(default_traps)};
}

// The addresses of this machine's own interfaces, which no ban may name: the entrance and every hop on this machine
// speak from them.
std::vector<ip_block> own_addresses()
{
    std::vector<ip_block> out;
    ifaddrs* all = nullptr;
    if (::getifaddrs(&all) != 0)
        return out;
    for (ifaddrs* i = all; i; i = i->ifa_next)
    {
        if (!i->ifa_addr)
            continue;
        sockaddr_storage ss{};
        if (i->ifa_addr->sa_family == AF_INET)
            std::memcpy(&ss, i->ifa_addr, sizeof(sockaddr_in));
        else if (i->ifa_addr->sa_family == AF_INET6)
            std::memcpy(&ss, i->ifa_addr, sizeof(sockaddr_in6));
        else
            continue;
        ip_block b;
        if (prefix_of(ss, b))
            out.push_back(b);
    }
    ::freeifaddrs(all);
    return out;
}

std::vector<ip_block> resolve_host(const std::string& host)
{
    std::vector<ip_block> out;
    ip_block b;
    if (ip_block::parse(host, b))
        return {b};
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0)
        return out;
    for (addrinfo* r = res; r; r = r->ai_next)
    {
        sockaddr_storage ss{};
        std::memcpy(&ss, r->ai_addr, std::min<size_t>(r->ai_addrlen, sizeof ss));
        if (prefix_of(ss, b))
            out.push_back(b);
    }
    ::freeaddrinfo(res);
    return out;
}

std::string exe_path()
{
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, size_t(n)) : std::string("/usr/bin/socketley");
}

}   // namespace

shield_run::shield_run(shield_instance& owner, event_loop& loop) : m_owner(owner), m_loop(loop) {}

shield_run::~shield_run()
{
    stop();
    m_loop.deregister_owner(this);
}

bool shield_run::start(std::string& why)
{
    m_loop.register_owner(this);
    m_dir = m_owner.state_dir();
    const std::string parent = m_dir.substr(0, m_dir.rfind('/'));
    if (!socketley::private_dir(parent, true) || !socketley::private_dir(m_dir, true))
    {
        why = "its directory " + m_dir + " could not be made, or is not this user's alone";
        return false;
    }
    configure_lists();
    read_lists(true);
    if (!start_nodes(why))
        return false;
    build_never();
    {
        std::string text;
        if (socketley::read_file(m_dir + "/state", text, {.missing_ok = true, .max_bytes = 512u << 20}))
            m_table.load(text, wall::now_ms());
    }
    // The lists' prefixes into the table, now that what is never banned is known.
    {
        std::vector<ban_table::change> ignored;
        for (const list_source& l : m_lists)
            if (!l.allow && l.index >= 0)
                m_table.set_list(static_cast<size_t>(l.index), l.prefixes, ignored);
    }

    // XDP on the interfaces asked for, or the runtimes' accept alone.
    const std::vector<std::string> ifaces = net::lists::split(m_owner.get_interfaces());
    // CAP_BPF and CAP_NET_ADMIN, which the daemon kept for this worker, into effect.
    if (!ifaces.empty())
        caps::shield_caps_into_effect();
    if (ifaces.empty())
        m_xdp_off = "no --interface";
    else if (std::string w; !m_xdp.load(w))
        m_xdp_off = w + "; banned addresses are refused at accept. `sudo setcap cap_net_admin,cap_net_raw,cap_bpf,cap_setpcap+p " +
                    exe_path() + "` (or the packaged service) gives a shield XDP";
    else
    {
        build_never();
        size_t on = 0;
        for (const std::string& i : ifaces)
        {
            if (m_xdp.attach(i))
                ++on;
            const auto& f = m_xdp.interfaces().back();
            if (!f.why.empty())
                LOG_WARN(("shield " + std::string(m_owner.get_name()) + ": XDP on " + i + ": " + f.why).c_str());
        }
        if (on == 0)
            m_xdp_off = "attached to no interface (" + m_xdp.interfaces().front().why + ")";
        m_table.each([&](const ip_block& p, const ban_table::entry& e) {
            m_xdp.put_ban(p, e.b.why != reason::none ? e.b.why : reason::list);
        });
        syn_watch(true);
    }
    if (!m_xdp_off.empty())
        LOG_INFO(("shield " + std::string(m_owner.get_name()) + ": XDP off: " + m_xdp_off).c_str());

    if (!open_reports(why))
        return false;
    open_traps();
    write_bans();
    arm_tick();
    fetch_due();
    return true;
}

void shield_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_report_fd >= 0)
    {
        m_loop.close_fd(m_report_fd);
        m_report_fd = -1;
        ::unlink(m_report_path.c_str());
    }
    for (auto& l : m_traps)
        if (l->fd >= 0)
        {
            m_loop.close_fd(l->fd);
            l->fd = -1;
        }
    release_tarpit(true);
    if (m_links)
        m_links->stop();
    // The programs come off with their links: a shield that stops leaves no filter behind.
    m_xdp.detach_all();
    // Nor a ban file the runtimes would go on refusing by, as `ls` says of a shield that is not running.
    ::unlink((m_dir + "/bans").c_str());
    if (m_state_dirty)
        persist();
    if (m_fetcher.joinable())
        m_fetcher.detach();
}

bool shield_run::drained() const
{
    return m_loop.owner_drained(this) && (!m_links || m_links->drained());
}

void shield_run::on_loop_turn() {}

// ── Reports ─────────────────────────────────────────────────────────────────

bool shield_run::open_reports(std::string& why)
{
    m_report_path = report_path(m_owner.get_name());
    if (const std::string r = unix_sock::path_refusal(m_report_path); !r.empty())
    {
        why = "its report socket " + m_report_path + ": " + r;
        return false;
    }
    if (!unix_sock::secure_node_dir(unix_sock::node_dir_of(m_report_path)))
    {
        why = "the directory of its report socket " + m_report_path + " is not this user's alone";
        return false;
    }
    m_report_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_report_fd < 0)
    {
        why = std::string("its report socket: ") + std::strerror(errno);
        return false;
    }
    ::unlink(m_report_path.c_str());
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, m_report_path.c_str(), m_report_path.size() + 1);
    if (::bind(m_report_fd, reinterpret_cast<sockaddr*>(&a),
               static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + m_report_path.size() + 1)) != 0)
    {
        why = "its report socket " + m_report_path + ": " + std::strerror(errno);
        ::close(m_report_fd);
        m_report_fd = -1;
        return false;
    }
    // A burst of reports waits in the socket rather than being dropped while the loop is busy.
    const int rcv = 4 << 20;
    if (::setsockopt(m_report_fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv) != 0) {}
    arm_reports();
    return true;
}

void shield_run::arm_reports()
{
    if (m_stopped || m_report_fd < 0 || m_report_armed)
        return;
    m_report_req = io_request{};
    m_report_req.owner = this;
    m_report_req.fd = m_report_fd;
    m_report_req.type = op_poll;
    m_report_armed = m_loop.submit_poll_add(m_report_fd, POLLIN, &m_report_req);
}

void shield_run::drain_reports()
{
    char buf[512];
    // A turn's worth, so a flood of reports cannot hold the loop.
    for (int i = 0; i < 4096 && m_report_fd >= 0; ++i)
    {
        const ssize_t n = ::recv(m_report_fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0)
            break;
        report r;
        if (!decode_report(std::string_view(buf, size_t(n)), r))
        {
            ++m_c.bad_reports;
            continue;
        }
        ++m_c.reports;
        take(r);
    }
}

void shield_run::take(const report& r)
{
    // What a runtime may say: the rest are a shield's own to decide.
    if (r.why != reason::auth && r.why != reason::tls_name && r.why != reason::challenge && r.why != reason::scan)
    {
        ++m_c.bad_reports;
        return;
    }
    if (r.why == reason::tls_name)
    {
        const std::string key = prefix_text(normal_prefix(r.who));
        const auto now = failure_bar::clock::now();
        m_tls_bar.missed(key, now);
        if (m_tls_bar.barred_for(key, now) == 0)
            return;
    }
    ban_event(r.who, r.why, r.runtime, -1, r.ja4);
}

bool shield_run::ban_event(const ip_block& who, reason why, std::string_view source, int64_t duration_ms,
                           std::string_view ja4)
{
    // The script decides first: nil the history's length, false none, a number of seconds or a duration.
    bool spare = false;
    const int64_t said = hook_report(m_owner, who, why, source, ja4, spare);
    if (spare)
    {
        ++m_c.script_spared;
        return false;
    }
    if (said >= 0 && duration_ms < 0)
        duration_ms = said;
    std::vector<ban_table::change> ch;
    int64_t until = 0;
    if (!m_table.add_event(who, why, source, wall::now_ms(), duration_ms, ch, &until))
        return false;
    if (!ch.empty())
    {
        ++m_c.banned;
        ++m_c.by_reason[static_cast<size_t>(why)];
        LOG_INFO(("shield " + std::string(m_owner.get_name()) + ": banned " + prefix_text(normal_prefix(who)) + " (" +
                  reason_name(why) + " from " + std::string(source) + (ja4.empty() ? "" : ", ja4 " + std::string(ja4)) +
                  ") for " + left_text(until - wall::now_ms()))
                     .c_str());
    }
    apply(ch, true);
    return true;
}

void shield_run::apply(const std::vector<ban_table::change>& changes, bool tell, std::string_view)
{
    if (changes.empty())
        return;
    const int64_t now = wall::now_ms();
    for (const ban_table::change& c : changes)
    {
        const ip_block p = c.key.block();
        if (c.present)
            m_xdp.put_ban(p, c.why);
        else
            m_xdp.erase_ban(p);
        // A ban of this shield's own goes to the nodes; one a node sent, and a list's, does not.
        if (tell && c.present && c.why != reason::list && c.why != reason::node && m_links)
        {
            // The prefix's own entry: why() would answer with a list or a narrower ban at its first address.
            if (const ban_table::entry* e = m_table.exact(c.key); e && e->b.why != reason::none)
                tell_nodes('B', ban_line(p, *e, now));
        }
    }
    mark_dirty();
}

void shield_run::mark_dirty()
{
    m_dirty = true;
    m_state_dirty = true;
    arm_flush();
}

void shield_run::arm_flush()
{
    if (m_flush_armed || m_stopped)
        return;
    m_flush_req = io_request{};
    m_flush_req.owner = this;
    m_flush_req.type = op_timeout;
    // Written at once when the last write is old, else once the burst it is part of has passed.
    const int64_t since = wall::now_ms() - m_written_ms;
    const int64_t wait = since >= flush_after_ms ? 1 : flush_after_ms;
    m_flush_ts = {0, static_cast<long long>(wait) * 1000000};
    m_flush_armed = m_loop.submit_timeout(&m_flush_ts, &m_flush_req);
}

void shield_run::write_bans()
{
    std::vector<range4> v4;
    std::vector<range6> v6;
    m_table.ranges(v4, v6);
    const int64_t now = wall::now_ms();
    std::string why;
    if (!socketley::replace_file(m_dir + "/bans", render_bans(v4, v6, static_cast<uint64_t>(now)),
                                 socketley::durability::none, &why))
        LOG_WARN(("shield " + std::string(m_owner.get_name()) + ": its ban file: " + why).c_str());
    m_written_ms = now;
    m_dirty = false;
}

void shield_run::persist()
{
    std::string why;
    if (!socketley::replace_file(m_dir + "/state", m_table.save(), socketley::durability::data, &why))
        LOG_WARN(("shield " + std::string(m_owner.get_name()) + ": its state: " + why).c_str());
    m_state_dirty = false;
}

// ── The tick ────────────────────────────────────────────────────────────────

void shield_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void shield_run::tick()
{
    if (m_stopped)
        return;
    release_tarpit(false);
    m_xdp.renew_lease();
    syn_watch(++m_syn_ticks % 5 == 0);
    std::vector<ban_table::change> ch;
    m_table.expire(wall::now_ms(), ch);
    if (!ch.empty())
    {
        m_c.unbanned += ch.size();
        apply(ch, false);
    }
    finish_fetch();
    fetch_due();
    read_lists(false);
    if (m_links)
    {
        m_links->tick();
        sync_nodes();
    }
    if (m_dirty)
        write_bans();
    if (m_state_dirty)
        persist();
}

void shield_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_report_req)
    {
        m_report_armed = false;
        if (!m_stopped)
        {
            drain_reports();
            arm_reports();
        }
        return;
    }
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        tick();
        arm_tick();
        return;
    }
    if (req == &m_flush_req)
    {
        m_flush_armed = false;
        if (m_dirty && !m_stopped)
            write_bans();
        return;
    }
    for (auto& l : m_traps)
        if (req == &l->req)
        {
            trap_done(*l, cqe);
            return;
        }
}

// ── Traps ───────────────────────────────────────────────────────────────────

void shield_run::open_traps()
{
    rlimit nofile{};
    m_tarpit_max = ::getrlimit(RLIMIT_NOFILE, &nofile) == 0 && nofile.rlim_cur != RLIM_INFINITY
                       ? std::min<size_t>(tarpit_cap, nofile.rlim_cur / 4)
                       : tarpit_cap;
    const std::vector<uint16_t> busy_tcp = listening_ports(false);
    const std::vector<uint16_t> busy_udp = listening_ports(true);
    std::vector<uint16_t> udp;
    for (const uint16_t port : trap_candidates())
    {
        const bool daemon_has = std::find(m_daemon_ports.begin(), m_daemon_ports.end(), port) != m_daemon_ports.end();
        if (daemon_has)
            continue;
        if (!std::binary_search(busy_udp.begin(), busy_udp.end(), port))
            udp.push_back(port);
        if (std::binary_search(busy_tcp.begin(), busy_tcp.end(), port))
            continue;
        // One socket for both families where the machine has IPv6; never SO_REUSEPORT, which would share a port a
        // service takes later with the trap and ban its clients.
        int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        bool v6 = fd >= 0;
        if (!v6)
            fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        const int one = 1, zero = 0;
        if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) {}
        int rc;
        if (v6)
        {
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0) {}
            sockaddr_in6 a{};
            a.sin6_family = AF_INET6;
            a.sin6_port = htons(port);
            a.sin6_addr = in6addr_any;
            rc = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        }
        else
        {
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(port);
            rc = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        }
        if (rc != 0 || ::listen(fd, 64) != 0)
        {
            ::close(fd);
            continue;
        }
        auto l = std::make_unique<listener>();
        l->port = port;
        l->fd = fd;
        m_trap_ports.push_back(port);
        m_traps.push_back(std::move(l));
        arm_trap(*m_traps.back());
    }
    m_xdp.set_udp_traps(udp);
}

void shield_run::arm_trap(listener& l)
{
    if (m_stopped || l.fd < 0 || l.pending)
        return;
    l.req = io_request{};
    l.req.owner = this;
    l.req.fd = l.fd;
    l.req.type = event_loop::supports_multishot_accept() ? op_multishot_accept : op_accept;
    l.pending = l.req.type == op_multishot_accept ? m_loop.submit_multishot_accept(l.fd, &l.req)
                                                  : m_loop.submit_accept(l.fd, nullptr, nullptr, &l.req);
}

void shield_run::trap_done(listener& l, struct io_uring_cqe* cqe)
{
    if (!(cqe->flags & IORING_CQE_F_MORE))
        l.pending = false;
    const int fd = cqe->res;
    if (fd >= 0)
    {
        // The handshake is done: the address is the scanner's own, not one a forged SYN named.
        sockaddr_storage peer{};
        socklen_t len = sizeof peer;
        ip_block who;
        bool banned = false;
        if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) == 0 && prefix_of(peer, who))
        {
            ++m_c.trapped;
            banned = ban_event(who, reason::trap, "trap " + std::to_string(l.port));
        }
        // Held only where a ban came of it: an address never banned (loopback, the allowlist) is let go at once.
        if (banned)
            tarpit(fd);
        else
            ::close(fd);
    }
    if (!m_stopped && fd != -ECANCELED)
        arm_trap(l);
}

void shield_run::tarpit(int fd)
{
    if (m_stopped || m_tarpit_max == 0)
    {
        ::close(fd);
        return;
    }
    if (m_tarpit.size() >= m_tarpit_max)
    {
        m_tarpit.front().second = 0;
        release_tarpit(false);
    }
    // Nothing is ever read, and the window the scanner sees stays as small as the kernel allows.
    const int small = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small) != 0) {}
    if (::setsockopt(fd, IPPROTO_TCP, TCP_WINDOW_CLAMP, &small, sizeof small) != 0) {}
    m_tarpit.emplace_back(fd, wall::now_ms() + tarpit_hold_ms);
    ++m_c.tarpitted;
}

void shield_run::release_tarpit(bool all)
{
    // Let go with a reset: no FIN handshake and no TIME_WAIT on this side for a banned address.
    const linger rst{1, 0};
    const int64_t now = wall::now_ms();
    while (!m_tarpit.empty() && (all || m_tarpit.front().second <= now))
    {
        const int fd = m_tarpit.front().first;
        if (::setsockopt(fd, SOL_SOCKET, SO_LINGER, &rst, sizeof rst) != 0) {}
        ::close(fd);
        m_tarpit.pop_front();
    }
}

void shield_run::daemon_ports(const std::vector<uint16_t>& ports)
{
    m_daemon_ports = ports;
    // A trap on a port a runtime of this daemon is given now goes, so the runtime can take it.
    for (auto& l : m_traps)
        if (l->fd >= 0 && std::find(ports.begin(), ports.end(), l->port) != ports.end())
        {
            m_loop.close_fd(l->fd);
            l->fd = -1;
            m_trap_ports.erase(std::remove(m_trap_ports.begin(), m_trap_ports.end(), l->port), m_trap_ports.end());
        }
    syn_watch(true);
}

void shield_run::syn_watch(bool ports)
{
    if (!m_xdp.has_syn_stage())
        return;
    // The kernel takes a cookie it did not send only while it sends every one itself (2), which also keeps each
    // listener's mark of a recent overflow fresh, as its check of a cookie asks.
    char buf[8] = {};
    const int fd = ::open("/proc/sys/net/ipv4/tcp_syncookies", O_RDONLY | O_CLOEXEC);
    const ssize_t n = fd >= 0 ? ::read(fd, buf, sizeof buf - 1) : -1;
    if (fd >= 0)
        ::close(fd);
    uint32_t mtu = 0;
    for (const auto& f : m_xdp.interfaces())
        if (f.link >= 0 || f.joined)
        {
            ifreq r{};
            std::strncpy(r.ifr_name, f.name.c_str(), IFNAMSIZ - 1);
            const int s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (s >= 0 && ::ioctl(s, SIOCGIFMTU, &r) == 0 && r.ifr_mtu > 0 &&
                (mtu == 0 || static_cast<uint32_t>(r.ifr_mtu) < mtu))
                mtu = static_cast<uint32_t>(r.ifr_mtu);
            if (s >= 0)
                ::close(s);
        }
    m_xdp.set_syn_cookies_valid(n > 0 && buf[0] == '2', mtu);
    if (!ports)
        return;
    // A port a runtime of this daemon listens on with TCP, and no other: a SYN to any other is the kernel's.
    const std::vector<uint16_t> listening = listening_ports(false);
    std::vector<uint16_t> ours;
    for (uint16_t p : m_daemon_ports)
        if (std::binary_search(listening.begin(), listening.end(), p))
            ours.push_back(p);
    m_xdp.set_syn_ports(ours);
}

// ── What is never banned ────────────────────────────────────────────────────

void shield_run::build_never()
{
    std::vector<std::pair<ip_block, std::string>> never;
    ip_block b;
    ip_block::parse("127.0.0.0/8", b);
    never.emplace_back(b, "loopback");
    ip_block::parse("::1", b);
    never.emplace_back(b, "loopback");
    for (const ip_block& a : own_addresses())
        never.emplace_back(a, "this machine's own address");
    for (const ip_block& a : m_node_addresses)
        never.emplace_back(a, "a node of --nodes");
    for (const list_source& l : m_lists)
        if (l.allow)
            for (const ip_block& p : l.prefixes)
                never.emplace_back(p, "--allowlist " + l.source);
    // The kernel's allow tries hold the same, so the program passes them before it looks at a ban.
    if (m_xdp.loaded())
    {
        for (const ip_block& p : m_allow_in_kernel)
            m_xdp.erase_allow(p);
        m_allow_in_kernel.clear();
        for (const auto& [p, rule] : never)
        {
            const ip_block n = normal_prefix(p, false);
            m_xdp.put_allow(n);
            m_allow_in_kernel.push_back(n);
        }
    }
    m_table.set_never(std::move(never));
}

// ── Lists ───────────────────────────────────────────────────────────────────

void shield_run::configure_lists()
{
    const int64_t period = settings::number<int64_t>("SOCKETLEY_SHIELD_LIST_REFRESH").value_or(86400) * 1000;
    int index = 0;
    for (const bool allow : {false, true})
        for (const std::string& src : net::lists::split(allow ? m_owner.get_allowlist() : m_owner.get_blocklist()))
        {
            list_source l;
            l.source = src;
            l.allow = allow;
            l.path = net::lists::fetched(src) ? net::lists::copy_path(m_dir, src) : src;
            l.next_ms = net::lists::fetched(src) ? net::lists::next_fetch_ms(l.path, period) : 0;
            if (!allow)
                l.index = index++;
            m_lists.push_back(std::move(l));
        }
}

void shield_run::read_lists(bool force)
{
    bool allow_changed = false;
    std::vector<ban_table::change> ch;
    for (list_source& l : m_lists)
    {
        const socketley::file_stamp st = socketley::file_stamp::of(l.path);
        if (!force && st == l.stamp)
            continue;
        l.stamp = st;
        if (!st.exists())
        {
            if (!net::lists::fetched(l.source))
                l.status = "error: no file " + l.path;
            continue;
        }
        std::string text, why;
        if (!socketley::read_file(l.path, text, {.missing_ok = false, .max_bytes = 256u << 20}, &why))
        {
            // A list that does not read keeps what it named before.
            l.status = "error: " + why;
            continue;
        }
        std::vector<ip_block> next;
        size_t skipped = 0;
        net::lists::parse_prefixes(text, next, skipped);
        if (next.empty() && skipped > 0)
        {
            l.status = "error: no address in " + std::to_string(skipped) + " lines; the last good copy is kept";
            continue;
        }
        l.prefixes = std::move(next);
        l.skipped = skipped;
        if (!net::lists::fetched(l.source) || l.status.empty() || l.status.starts_with("error"))
            l.status = "read";
        if (l.allow)
            allow_changed = true;
        else if (!force)
            m_table.set_list(static_cast<size_t>(l.index), l.prefixes, ch);
    }
    if (allow_changed && !force)
    {
        build_never();
        mark_dirty();
    }
    apply(ch, false);
}

void shield_run::fetch_due()
{
    if (m_fetching || m_stopped)
        return;
    const int64_t now = wall::now_ms();
    m_fetch_out.clear();
    for (size_t i = 0; i < m_lists.size(); ++i)
        if (net::lists::fetched(m_lists[i].source) && m_lists[i].next_ms <= now)
            m_fetch_out.push_back({i, m_lists[i].source, {}, false});
    if (m_fetch_out.empty())
        return;
    if (m_fetcher.joinable())
        m_fetcher.join();
    m_fetching = true;
    const char* ca = settings::text("SOCKETLEY_SHIELD_LIST_CA");
    // Off the loop: a list is megabytes from another machine, which no report should wait for.
    auto work = std::make_shared<std::vector<fetched>>(m_fetch_out);
    auto paths = std::make_shared<std::vector<std::string>>();
    for (const fetched& f : m_fetch_out)
        paths->push_back(m_lists[f.at].path);
    auto done = std::make_shared<std::atomic<bool>>(false);
    m_fetch_job = {work, done};
    m_fetcher = std::thread([work, paths, done, ca = std::string(ca ? ca : "")] {
        for (size_t i = 0; i < work->size(); ++i)
            (*work)[i].ok = net::lists::fetch((*work)[i].source, (*paths)[i], ca, (*work)[i].status, true);
        done->store(true, std::memory_order_release);
    });
}

void shield_run::finish_fetch()
{
    if (!m_fetching || !m_fetch_job.second || !m_fetch_job.second->load(std::memory_order_acquire))
        return;
    m_fetcher.join();
    m_fetching = false;
    const int64_t period = settings::number<int64_t>("SOCKETLEY_SHIELD_LIST_REFRESH").value_or(86400) * 1000;
    const int64_t now = wall::now_ms();
    for (const fetched& f : *m_fetch_job.first)
    {
        if (f.at >= m_lists.size() || m_lists[f.at].source != f.source)
            continue;
        list_source& l = m_lists[f.at];
        l.status = f.status;
        // A source that failed is asked again within the hour, sooner if the period is shorter.
        l.next_ms = now + (f.ok ? period : std::min<int64_t>(period, 3600 * 1000));
        if (!f.ok)
            LOG_WARN(("shield " + std::string(m_owner.get_name()) + ": " + f.source + ": " + f.status).c_str());
    }
    m_fetch_job = {};
}

// ── Nodes ───────────────────────────────────────────────────────────────────

bool shield_run::start_nodes(std::string& why)
{
    const std::string path(m_owner.get_nodes());
    if (path.empty())
        return true;
    if (!cluster::load_nodes(path, m_nodes, why))
    {
        why = "--nodes " + path + ": " + why;
        return false;
    }
    for (const auto& n : m_nodes.nodes)
        for (const ip_block& a : resolve_host(n.node_host))
            m_node_addresses.push_back(a);
    m_links = std::make_unique<cluster::node_links>(m_loop, "socketley-shield-node",
                                                    "shield " + std::string(m_owner.get_name()));
    cluster::node_links::hooks h;
    h.on_frame = [this](uint32_t from, char tag, std::string_view body) { return node_frame(from, tag, body); };
    if (!m_links->start(m_nodes, std::string(m_owner.get_cert_path()), std::string(m_owner.get_key_path()),
                        std::string(m_owner.get_bind_address()), std::move(h), why))
    {
        why = "--nodes: " + why;
        return false;
    }
    m_node_up.assign(m_nodes.nodes.size(), false);
    m_node_frames.assign(m_nodes.nodes.size(), 0);
    m_links->dial_all();
    return true;
}

std::string shield_run::ban_line(const ip_block& p, const ban_table::entry& e, int64_t now_ms) const
{
    const int64_t left = e.b.until_ms == ban_table::forever ? -1 : e.b.until_ms - now_ms;
    return prefix_text(p) + " " + reason_name(e.b.why) + " " + std::to_string(left) + " " +
           m_table.source_name(e.b.source);
}

void shield_run::tell_nodes(char tag, const std::string& body)
{
    if (!m_links)
        return;
    const cluster::cluster_node* self = m_nodes.self_node();
    for (const auto& n : m_nodes.nodes)
        if (!self || n.number != self->number)
        {
            if (m_links->send(n.number, tag, body))
                ++m_c.to_nodes;
        }
}

void shield_run::sync_nodes()
{
    const cluster::cluster_node* self = m_nodes.self_node();
    const int64_t now = wall::now_ms();
    for (const auto& n : m_nodes.nodes)
    {
        if (self && n.number == self->number)
            continue;
        const bool up = m_links->up(n.number);
        if (up && !m_node_up[n.number])
        {
            // Back after a break: every ban of this shield's own still running, at once.
            std::string all;
            m_table.each([&](const ip_block& p, const ban_table::entry& e) {
                if (e.b.why != reason::none && e.b.why != reason::node)
                    all += ban_line(p, e, now) + "\n";
            });
            if (!all.empty() && m_links->send(n.number, 'S', all))
                ++m_c.to_nodes;
        }
        m_node_up[n.number] = up;
    }
}

bool shield_run::node_frame(uint32_t from, char tag, std::string_view body)
{
    const int64_t now = wall::now_ms();
    if (now / 60000 != m_node_minute)
    {
        m_node_minute = now / 60000;
        std::fill(m_node_frames.begin(), m_node_frames.end(), 0);
    }
    if (from >= m_node_frames.size())
        return false;
    if (++m_node_frames[from] > node_frames_per_minute)
    {
        ++m_c.node_dropped;
        return true;
    }
    ++m_c.from_nodes;
    const std::string node = from < m_nodes.nodes.size() ? m_nodes.nodes[from].name : std::to_string(from);
    std::vector<ban_table::change> ch;
    const auto take_ban = [&](std::string_view line) {
        // <prefix> <reason> <ms left, -1 for none> <source>
        std::string_view w[4];
        for (int i = 0; i < 4; ++i)
        {
            const size_t sp = i == 3 ? std::string_view::npos : line.find(' ');
            w[i] = line.substr(0, sp);
            line = sp == std::string_view::npos ? std::string_view{} : line.substr(sp + 1);
        }
        ip_block p;
        reason why;
        int64_t left = 0;
        if (!ip_block::parse(w[0], p) || !reason_of(w[1], why) || !parse_i64(w[2], left))
            return;
        const int64_t until = left < 0 ? ban_table::forever : now + std::min<int64_t>(left, ban_table::longest_ms * 4);
        m_table.add_until(p, reason::node, node + " " + std::string(w[1]) + " " + std::string(w[3]), now, until, ch);
    };
    if (tag == 'B')
        take_ban(body);
    else if (tag == 'S')
    {
        while (!body.empty())
        {
            const size_t nl = body.find('\n');
            take_ban(body.substr(0, nl));
            body = nl == std::string_view::npos ? std::string_view{} : body.substr(nl + 1);
        }
    }
    else if (tag == 'U')
    {
        ip_block p;
        if (ip_block::parse(body, p))
            m_table.lift(p, ch);
    }
    apply(ch, false);
    return true;
}

// ── Verbs ───────────────────────────────────────────────────────────────────

std::string shield_run::answer_bans(bool json) const
{
    struct row
    {
        ip_block p;
        ban_table::entry e;
    };
    std::vector<row> rows;
    m_table.each([&](const ip_block& p, const ban_table::entry& e) {
        if (e.b.why != reason::none)
            rows.push_back({p, e});
    });
    std::sort(rows.begin(), rows.end(), [](const row& a, const row& b) { return a.e.b.at_ms > b.e.b.at_ms; });
    const int64_t now = wall::now_ms();
    std::string out;
    if (json)
    {
        out = "[";
        for (size_t i = 0; i < rows.size(); ++i)
        {
            const auto& r = rows[i];
            out += i ? "," : "";
            out += "{\"prefix\":\"" + prefix_text(r.p) + "\",\"reason\":\"" + reason_name(r.e.b.why) +
                   "\",\"source\":\"" + json::escape(m_table.source_name(r.e.b.source)) +
                   "\",\"since\":" + std::to_string(r.e.b.at_ms / 1000) + ",\"left\":" +
                   (r.e.b.until_ms == ban_table::forever ? std::string("null")
                                                         : std::to_string((r.e.b.until_ms - now + 999) / 1000)) +
                   "}";
        }
        out += "]\n";
        return out;
    }
    size_t w = 6;
    for (const auto& r : rows)
        w = std::max(w, prefix_text(r.p).size());
    const auto pad = [](std::string s, size_t n) {
        s.resize(std::max(s.size() + 1, n + 2), ' ');
        return s;
    };
    out = pad("PREFIX", w) + pad("REASON", 9) + pad("LEFT", 10) + "SOURCE\n";
    for (const auto& r : rows)
        out += pad(prefix_text(r.p), w) + pad(reason_name(r.e.b.why), 9) + pad(left_text(r.e.b.until_ms - now), 10) +
               m_table.source_name(r.e.b.source) + "\n";
    for (const list_source& l : m_lists)
        if (!l.allow)
            out += "list " + l.source + ": " + std::to_string(l.prefixes.size()) + " prefixes\n";
    return out;
}

std::string shield_run::answer_why(std::string_view text) const
{
    ip_block a;
    if (!ip_block::parse(text, a))
        return "error: why takes an address, such as 203.0.113.7 or 2001:db8::7\n";
    const ban_table::verdict v = m_table.why(a);
    const std::string addr(text);
    switch (v.k)
    {
        case ban_table::verdict::kind::never:
            return addr + ": never banned (" + v.rule + ")\n";
        case ban_table::verdict::kind::banned:
            return addr + ": banned as " + prefix_text(v.prefix) + ", " + reason_name(v.e.b.why) + " from " +
                   m_table.source_name(v.e.b.source) + ", " + left_text(v.e.b.until_ms - wall::now_ms()) + " left" +
                   (m_xdp_off.empty() ? ", dropped by XDP" : ", refused at accept") + "\n";
        case ban_table::verdict::kind::listed:
        {
            std::string lists;
            for (const list_source& l : m_lists)
                if (!l.allow && l.index >= 0 && (v.e.lists & (uint64_t{1} << l.index)))
                    lists += (lists.empty() ? "" : ", ") + l.source;
            return addr + ": banned as " + prefix_text(v.prefix) + " by --blocklist " + lists +
                   (m_xdp_off.empty() ? ", dropped by XDP" : ", refused at accept") + "\n";
        }
        case ban_table::verdict::kind::free:
            break;
    }
    return addr + ": not banned\n";
}

std::string shield_run::verb(const std::vector<std::string>& words)
{
    const std::string_view v = words.empty() ? std::string_view{} : std::string_view(words[0]);
    if (v == "bans")
    {
        const bool json = words.size() == 2 && words[1] == "--json";
        if (words.size() > 2 || (words.size() == 2 && !json))
            return "error: bans [--json]\n";
        return answer_bans(json);
    }
    if (v == "why")
    {
        if (words.size() != 2)
            return "error: why <address>\n";
        return answer_why(words[1]);
    }
    if (v == "ban")
    {
        ip_block p;
        if (words.size() < 2 || words.size() > 3 || !ip_block::parse(words[1], p))
            return "error: ban <address or network> [<duration>], such as ban 198.51.100.0/24 1d\n";
        int64_t until = ban_table::forever;
        const int64_t now = wall::now_ms();
        if (words.size() == 3)
        {
            uint64_t s = 0;
            if (parse_duration_seconds(words[2], 10ull * 365 * 86400, s) != duration_parse::ok || s == 0)
                return "error: a ban's duration is a number with s, m, h, d or w, such as 30m or 1d\n";
            until = now + static_cast<int64_t>(s) * 1000;
        }
        std::string rule;
        if (m_table.never(normal_prefix(p), &rule))
            return "error: " + std::string(words[1]) + " is never banned (" + rule + ")\n";
        std::vector<ban_table::change> ch;
        if (!m_table.add_until(p, reason::manual, "hand", now, until, ch))
            return "error: " + std::string(words[1]) + " could not be banned\n";
        ++m_c.banned;
        ++m_c.by_reason[static_cast<size_t>(reason::manual)];
        apply(ch, true);
        write_bans();
        return {};
    }
    if (v == "unban")
    {
        ip_block p;
        if (words.size() != 2 || !ip_block::parse(words[1], p))
            return "error: unban <address or network>\n";
        std::vector<ban_table::change> ch;
        if (!m_table.lift(p, ch))
        {
            const ban_table::verdict w = m_table.why(p);
            if (w.k == ban_table::verdict::kind::listed)
                return "error: " + std::string(words[1]) + " is banned by a --blocklist, which holds it until the list "
                       "changes\n";
            if (w.k == ban_table::verdict::kind::banned)
                return "error: " + std::string(words[1]) + " is banned as " + prefix_text(w.prefix) +
                       "; unban that\n";
            return "error: " + std::string(words[1]) + " is not banned\n";
        }
        ++m_c.unbanned;
        apply(ch, false);
        tell_nodes('U', prefix_text(normal_prefix(p)));
        write_bans();
        return {};
    }
    return "error: a shield's verbs are bans [--json], ban <prefix> [<duration>], unban <prefix> and why <address>\n";
}

bool shield_run::script_ban(std::string_view prefix, int64_t seconds, std::string& why)
{
    ip_block p;
    if (!ip_block::parse(prefix, p))
    {
        why = "not an address or network: " + std::string(prefix);
        return false;
    }
    std::vector<ban_table::change> ch;
    const int64_t now = wall::now_ms();
    const int64_t until = seconds <= 0 ? ban_table::forever : now + seconds * 1000;
    if (!m_table.add_until(p, reason::scan, "script", now, until, ch))
    {
        why = "never banned";
        return false;
    }
    apply(ch, true);
    return true;
}

bool shield_run::script_unban(std::string_view prefix)
{
    ip_block p;
    std::vector<ban_table::change> ch;
    if (!ip_block::parse(prefix, p) || !m_table.lift(p, ch))
        return false;
    apply(ch, false);
    tell_nodes('U', prefix_text(normal_prefix(p)));
    return true;
}

void shield_run::script_rate(uint64_t per_second)
{
    m_xdp.set_rate(per_second);
}

std::string shield_run::stats() const
{
    std::string out;
    const auto line = [&](std::string_view k, uint64_t v) { out += std::string(k) + ":" + std::to_string(v) + "\n"; };
    std::string mode = "off";
    std::string ifs;
    for (const auto& f : m_xdp.interfaces())
    {
        if (!f.mode.empty() && mode == "off")
            mode = f.mode;
        ifs += (ifs.empty() ? "" : ",") + f.name + "=" + (f.mode.empty() ? "off" : f.mode);
    }
    out += "xdp:" + mode + "\n";
    if (!ifs.empty())
        out += "xdp_interfaces:" + ifs + "\n";
    if (!m_xdp_off.empty())
        out += "note:XDP off: " + m_xdp_off + "\n";
    line("bans", m_table.bans());
    line("prefixes", m_table.prefixes());
    line("reports", m_c.reports);
    line("bad_reports", m_c.bad_reports);
    line("banned", m_c.banned);
    line("unbanned", m_c.unbanned);
    line("never_refused", m_table.refused_never());
    line("evicted", m_table.evicted());
    line("trapped", m_c.trapped);
    line("tarpitted", m_c.tarpitted);
    line("tarpit_held", m_tarpit.size());
    line("script_spared", m_c.script_spared);
    for (size_t r = 1; r < reasons; ++r)
        if (m_c.by_reason[r])
            out += "banned_" + std::string(reason_name(static_cast<reason>(r))) + ":" + std::to_string(m_c.by_reason[r]) + "\n";
    if (m_xdp.loaded())
    {
        const auto d = m_xdp.dropped();
        for (size_t r = 1; r < reasons; ++r)
            out += "dropped_" + std::string(reason_name(static_cast<reason>(r))) + ":" + std::to_string(d[r]) + "\n";
        line("rate_limit", m_xdp.rate());
        if (m_xdp.has_syn_stage())
            line("syn_cookies", m_xdp.syn_cookies());
        if (!m_xdp.has_syn_stage())
            out += "note:XDP SYN cookies off: " + m_xdp.syn_off() + "\n";
        else if (!m_xdp.syn_cookies_valid())
            out += "note:XDP SYN cookies off: net.ipv4.tcp_syncookies is not 2, so the kernel would refuse a cookie it "
                   "did not send\n";
    }
    std::string traps;
    for (uint16_t p : m_trap_ports)
        traps += (traps.empty() ? "" : ",") + std::to_string(p);
    out += "traps:" + (traps.empty() ? std::string("none") : traps) + "\n";
    for (const list_source& l : m_lists)
        out += std::string(l.allow ? "allowlist" : "blocklist") + " " + l.source + ":" + std::to_string(l.prefixes.size()) +
               " prefixes, " + (l.status.empty() ? std::string("not read yet") : l.status) + "\n";
    if (m_links)
    {
        const cluster::cluster_node* self = m_nodes.self_node();
        for (const auto& n : m_nodes.nodes)
            if (!self || n.number != self->number)
                out += "node " + n.name + ":" + (m_links->up(n.number) ? "up" : "down") + "\n";
        line("to_nodes", m_c.to_nodes);
        line("from_nodes", m_c.from_nodes);
        line("node_dropped", m_c.node_dropped);
    }
    return out;
}

}   // namespace socketley::shield
