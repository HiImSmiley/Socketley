#include "dns_resolve.h"
#include "dns_instance.h"

#include "../mesh/mesh_registry.h"
#include "../mesh/mesh_wire.h"
#include "../../shared/dns/rpz.h"
#include "../../shared/dns/special_use.h"
#include "../../shared/dns/svcb.h"
#include "../../shared/dns/text.h"
#include "../../shared/dns/wire.h"
#include "../../shared/ipc/memfd_region.h"
#include "../../shared/net/dns_client.h"
#include "../../shared/net/dns_feed.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/rtnl.h"
#include "../../shared/util/thread_buffer.h"
#include "../../shared/ipc/daemon_client.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/keyed_hash.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/util/hex.h"
#include "../../shared/loop/turn_clock.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/http/https_client.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/persist/paths.h"

#include <filesystem>

#include <algorithm>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <netdb.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sstream>
#include <unistd.h>

namespace socketley::dns
{

namespace
{

// The runtime a question from daemon.resolver's mailbox names itself as (opt_runtime in its OPT): printable bytes
// only, at most 63; empty for none.
std::string_view runtime_option(const uint8_t* q, size_t len)
{
    record_reader rd(q, len);
    record_view v;
    while (rd.next(v))
    {
        if (v.type != type::OPT)
            continue;
        for (size_t at = v.rdata_at; at + 4 <= v.rdata_at + v.rdlen && at + 4 <= len;)
        {
            const uint16_t code = rd16(q + at), olen = rd16(q + at + 2);
            if (at + 4 + olen > v.rdata_at + v.rdlen || at + 4 + olen > len)
                break;
            if (code == opt_runtime && olen > 0 && olen <= 63)
            {
                const std::string_view name(reinterpret_cast<const char*>(q + at + 4), olen);
                for (const char c : name)
                    if (c <= 0x20 || c >= 0x7F)
                        return {};
                return name;
            }
            at += 4 + olen;
        }
        break;
    }
    return {};
}

constexpr uint32_t blocked_ttl = 10;
constexpr uint32_t local_ttl = 300;
// How long a client keeps what _dns.resolver.arpa said; a port moved by an edit and a restart reaches it within this.
constexpr uint32_t ddr_ttl = 300;
constexpr std::string_view ipv4only_arpa{"\x08ipv4only\x04" "arpa\x00", 15};
constexpr std::string_view resolver_arpa_dns{"\x04_dns\x08resolver\x04" "arpa\x00", 20};

std::string_view trim(std::string_view s)
{
    while (!s.empty() && s.front() == ' ')
        s.remove_prefix(1);
    while (!s.empty() && s.back() == ' ')
        s.remove_suffix(1);
    return s;
}

// host:port, [v6]:port or a bare address, `port` when none is given; literal addresses only, since a forwarder named
// by a name would need a resolver to be found.
bool parse_address(std::string_view s, uint16_t port, server& out)
{
    std::string host(s);
    if (!s.empty() && s.front() == '[')
    {
        const size_t close = s.find(']');
        if (close == std::string_view::npos)
            return false;
        host = std::string(s.substr(1, close - 1));
        std::string_view rest = s.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':')
                return false;
            rest.remove_prefix(1);
            const auto [e, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), port);
            if (ec != std::errc{} || e != rest.data() + rest.size() || port == 0)
                return false;
        }
    }
    else if (std::count(s.begin(), s.end(), ':') == 1)
    {
        const size_t colon = s.find(':');
        host = std::string(s.substr(0, colon));
        const std::string_view p = s.substr(colon + 1);
        const auto [e, ec] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (ec != std::errc{} || e != p.data() + p.size() || port == 0)
            return false;
    }
    endpoint e;
    if (!literal_endpoint(host, port, e))
        return false;
    out.addr = e.addr;
    out.len = e.len;
    return true;
}

}   // namespace

bool parse_server_address(std::string_view s, uint16_t port, server& out)
{
    return parse_address(s, port, out);
}

const char* transport_name(transport t)
{
    switch (t)
    {
        case transport::udp: return "udp";
        case transport::tcp: return "tcp";
        case transport::dot: return "dot";
        case transport::doh: return "doh";
        case transport::doq: return "doq";
        case transport::mailbox: return "unix";
    }
    return "-";
}

bool parse_forward(std::string_view text, uint16_t default_port, std::vector<forward_rule>& out, std::string& why)
{
    out.clear();
    std::string zone(1, '\0');
    for (std::string_view rest = text; !rest.empty();)
    {
        std::string_view item = trim(take_item(rest));
        if (item.empty())
            continue;
        if (const size_t eq = item.find('='); eq != std::string_view::npos)
        {
            const std::string_view z = trim(item.substr(0, eq));
            std::string w;
            const std::string zt = z.empty() || z.back() == '.' ? std::string(z) : std::string(z) + ".";
            if (z.empty() || !name_from_text(zt, {}, w))
            {
                why = "--forward: '" + std::string(z) + "' is not a zone's name";
                return false;
            }
            zone = w;
            item = trim(item.substr(eq + 1));
        }
        bool recursive = true;
        if (item.starts_with("ns://"))
        {
            recursive = false;
            item.remove_prefix(5);
        }
        server s;
        // tls://address[:port]#name, https://address[:port][/path]#name, quic://address[:port]#name and
        // h3://address[:port][/path]#name: the certificate is checked against the name, which the address cannot give.
        const bool tls = item.starts_with("tls://"), https = item.starts_with("https://");
        const bool quic = item.starts_with("quic://"), h3 = item.starts_with("h3://");
        if (tls || https || quic || h3)
        {
            const std::string_view whole = item;
            item.remove_prefix(tls ? 6 : https ? 8 : quic ? 7 : 5);
            const size_t hash = item.find('#');
            if (hash == std::string_view::npos || hash + 1 == item.size())
            {
                why = "--forward: '" + std::string(whole) + "' needs the name its certificate is for after '#', as " +
                      (tls ? "tls://9.9.9.9#dns.quad9.net" : quic ? "quic://94.140.14.14#dns.adguard-dns.com"
                       : h3 ? "h3://1.1.1.1/dns-query#cloudflare-dns.com" : "https://9.9.9.9/dns-query#dns.quad9.net");
                return false;
            }
            s.name = std::string(item.substr(hash + 1));
            item = item.substr(0, hash);
            if (https || h3)
            {
                const size_t slash = item.find('/');
                s.path = slash == std::string_view::npos ? std::string("/dns-query") : std::string(item.substr(slash));
                item = item.substr(0, slash);
            }
            s.kind = tls ? upstream_kind::tls : https ? upstream_kind::https : quic ? upstream_kind::quic : upstream_kind::h3;
        }
        else if (item.find("://") != std::string_view::npos)
        {
            why = "--forward: '" + std::string(item) +
                  "' is no target; give host[:port], ns://, tls://, https://, quic:// or h3://";
            return false;
        }
        if (!parse_address(item, tls || quic ? 853 : https || h3 ? 443 : default_port, s))
        {
            why = "--forward requires [zone=]host[:port], ns://, tls://, https://, quic:// or h3:// with an address, not '" +
                  std::string(item) + "'";
            return false;
        }
        auto it = std::find_if(out.begin(), out.end(),
                               [&](const forward_rule& f) { return f.zone == zone && f.recursive == recursive; });
        if (it == out.end())
        {
            out.push_back(forward_rule{zone, {}, recursive});
            it = out.end() - 1;
        }
        it->to.push_back(s);
    }
    if (out.empty())
    {
        why = "--forward requires [zone=]host[:port], comma-separated";
        return false;
    }
    return true;
}

bool parse_block_answer(std::string_view text, block_answer& out)
{
    out = block_answer{};
    if (text.empty() || text == "null")
        return true;
    if (text == "nxdomain")
        out.what = block_answer::kind::nxdomain;
    else if (text == "nodata")
        out.what = block_answer::kind::nodata;
    else if (text == "refused")
        out.what = block_answer::kind::refused;
    else
    {
        const std::string t(text);
        if (::inet_pton(AF_INET, t.c_str(), out.addr) == 1)
            out.family = AF_INET;
        else if (::inet_pton(AF_INET6, t.c_str(), out.addr) == 1)
            out.family = AF_INET6;
        else
            return false;
        out.what = block_answer::kind::address;
    }
    return true;
}

struct resolve_role::exchange
{
    uint64_t ticket{0};
    uint64_t sent_ns{0};
    int fd{-1};
    bool tcp{false};
    bool cancelled{false};
    bool connected{false};
    // The ID a UDP question went out under.
    uint16_t qid{0};
    io_request req{};
    msghdr msg{};
    iovec iov{};
    std::string out;
    std::vector<uint8_t> in;
    size_t got{0};
    uint8_t buf[4096];
};

resolve_role::resolve_role(dns_instance& owner, event_loop& loop, io_handler* handler)
    : m_owner(owner), m_loop(loop), m_handler(handler)
{
}

resolve_role::~resolve_role()
{
    // The resolver first: it lets go of the exchanges it still holds, which must be there to be let go of.
    m_resolver.reset();
    if (m_build && m_build->th.joinable())
        m_build->th.join();
    for (auto& j : m_jobs)
        if (j->th.joinable())
            j->th.join();
    if (m_snap_writer.joinable())
        m_snap_writer.join();
    if (m_cache_base)
        ::munmap(m_cache_base, m_cache_len);
    if (m_cache_fd >= 0)
        ::close(m_cache_fd);
}

int64_t resolve_role::now_ms() const
{
    return rate_clock_ms();
}

bool resolve_role::start(std::string& why)
{
    if (!m_owner.get_recursion().empty() && !parse_recursion(m_owner.get_recursion(), m_access, why))
        return false;
    // A forwarder alone answers this machine: --recursion says who else.
    if (m_owner.get_recursion().empty())
        m_access.local = true;
    if (!parse_block_answer(m_owner.get_block_answer(), m_block))
    {
        why = "--block-answer requires null, nxdomain, nodata, refused or an address";
        return false;
    }
    m_block_from = std::string(m_owner.get_block_answer());
    if (const std::string p = m_owner.get_dns64(); !p.empty())
    {
        ip_block b;
        if (!ip_block::parse(p, b) || b.family != AF_INET6)
        {
            why = "--dns64 requires an IPv6 prefix of 32, 40, 48, 56, 64 or 96 bits, such as 64:ff9b::/96";
            return false;
        }
        std::memcpy(m_dns64_prefix, b.addr, 16);
        m_dns64_len = b.bits;
    }
    build_ddr();

    resolver_options o;
    const uint16_t port = settings::number<uint16_t>("SOCKETLEY_DNS_UPSTREAM_PORT").value_or(53);
    o.port = port;
    // The pool of questions under way, a shard's: 4096, or a quarter of the descriptors this process may open when that
    // is less, since each question holds a socket or two while it waits.
    if (const auto jobs = settings::number<size_t>("SOCKETLEY_DNS_MAX_JOBS"))
        o.max_jobs = *jobs;
    else if (rlimit nofile{}; ::getrlimit(RLIMIT_NOFILE, &nofile) == 0 && nofile.rlim_cur != RLIM_INFINITY)
        o.max_jobs = std::max<size_t>(64, std::min<size_t>(o.max_jobs, nofile.rlim_cur / 4));
    if (!m_owner.get_forward().empty() && !parse_forward(m_owner.get_forward(), 53, o.forwards, why))
        return false;
    // The zones the machine's other dns runtimes serve are asked of them directly, as their authority, never
    // through the root; this runtime's own are answered before the resolver is asked at all. Read again whenever the
    // daemon rewrites the file (tick), so a zone published after this runtime started is asked of its runtime too.
    m_forwards_given = o.forwards;
    m_zones_stamp = stamp_of(dns_feed::zones_path());
    o.forwards = with_machine_zones(m_forwards_given);
    if (const char* hints = settings::text("SOCKETLEY_DNS_ROOT_HINTS"))
    {
        for (std::string_view rest = hints; !rest.empty();)
        {
            const std::string_view item = trim(take_item(rest));
            server s;
            if (!item.empty() && parse_address(item, port, s))
                o.root.push_back(s);
        }
        if (o.root.empty())
        {
            why = std::string("SOCKETLEY_DNS_ROOT_HINTS names no address: '") + hints + "'";
            return false;
        }
    }
    else
        o.root = resolver::root_hints(port);
    // The root's anchors, or a lab's own; "none" turns validation off, and every answer is then insecure.
    if (const char* anchor = settings::text("SOCKETLEY_DNS_TRUST_ANCHOR"))
    {
        if (std::string_view(anchor) == "none")
            o.validate = false;
        else
        {
            std::string text;
            if (!socketley::read_file(anchor, text))
            {
                why = std::string("SOCKETLEY_DNS_TRUST_ANCHOR: ") + anchor + " could not be read";
                return false;
            }
            // DS lines as `socketley <dns> dnssec` prints them: "<zone> IN DS <tag> <alg> <type> <hex>".
            std::istringstream lines(text);
            for (std::string line; std::getline(lines, line);)
            {
                std::istringstream w(line);
                std::string zone, cls, kind, hex;
                unsigned tag = 0, alg = 0, dt = 0;
                if (!(w >> zone >> cls >> kind >> tag >> alg >> dt >> hex) || kind != "DS" || zone != ".")
                    continue;
                std::string ds;
                bytes::append_be16(ds, static_cast<uint16_t>(tag));
                ds += static_cast<char>(alg);
                ds += static_cast<char>(dt);
                for (size_t i = 0; i + 1 < hex.size(); i += 2)
                    ds += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
                o.anchors.push_back(std::move(ds));
            }
            if (o.anchors.empty())
            {
                why = std::string("SOCKETLEY_DNS_TRUST_ANCHOR: ") + anchor + " holds no DS line for the root";
                return false;
            }
        }
    }
    else
        o.anchors = root_anchors();
    m_base_anchors = o.anchors;
    // Test aids for recorded scenarios (Deckard): signatures judged at the recording's time, whole names asked.
    if (const auto at = settings::number<uint32_t>("SOCKETLEY_DNS_VALIDATE_AT"))
        o.fixed_time = *at;
    o.minimise = !settings::flag("SOCKETLEY_DNS_NO_MINIMISE", false);
    if (!load_trust_anchor(why))
        return false;

    // The cache every shard of this runtime shares, the region the daemon made of the whole --maxmemory; a worker
    // the daemon handed none (an older daemon, a region that could not be made) keeps today's own share of it.
    const uint32_t shards = std::max<uint32_t>(m_owner.get_shards(), 1);
    const uint32_t me = m_owner.get_shard_index();
    size_t shared_len = 0;
    void* shared = m_owner.shared_cache(shared_len);
    if (shared && !m_cache.attach(shared, shared_len, me))
        LOG_WARN(("dns " + std::string(m_owner.get_name()) +
                  ": the shared cache is not one this build can read; this shard keeps a cache of its own").c_str());
    if (!m_cache.attached())
    {
        m_cache_len = cache::region_size(std::max<size_t>(m_owner.get_max_memory() / shards, 1u << 20));
        if (!memfd_region::create("socketley-dns-cache", m_cache_len, m_cache_fd, m_cache_base) ||
            !cache::format(m_cache_base, m_cache_len) || !m_cache.attach(m_cache_base, m_cache_len, me))
        {
            why = "the resolver's cache of " + std::to_string(m_cache_len >> 20) + " MiB could not be made";
            return false;
        }
    }
    // What the last run kept, the time it was down taken off: a restart answers from the cache at once. Shard 0's
    // alone to read and write, into a region nothing was restored into yet, so a restarted shard 0 adds no copies.
    const std::filesystem::path dir =
        socketley_paths::resolve().state_dir / "dns" / (std::string(m_owner.get_name()) + ".resolver");
    if (me == 0)
    {
        m_snap_path = (dir / "cache.snap").string();
        std::string snap, from = m_snap_path;
        const socketley::read_options big{true, size_t(1) << 31, true};
        const bool claimed = m_cache.claim_restore();
        // A build that kept a snapshot a shard (cache-<shard>.snap) left shard 0's, read once in place of cache.snap.
        if (claimed && (!socketley::read_file(from, snap, big) || snap.empty()))
        {
            from = (dir / "cache-0.snap").string();
            if (!socketley::read_file(from, snap, big))
                snap.clear();
        }
        if (claimed && !snap.empty())
        {
            const long kept = m_cache.restore(snap, cache::now(), wall::now_sec());
            if (kept < 0)
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + from +
                          " is not a cache snapshot of this build, or was cut short; the cache starts empty").c_str());
            else
            {
                m_c.snapshot_loaded = static_cast<uint64_t>(kept);
                LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": " + std::to_string(kept) +
                          " answers brought back from the cache's snapshot").c_str());
            }
        }
        // Every cache-<shard>.snap is stale once there is one cache: read above, or of shards that no longer have one.
        std::error_code ec;
        for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
        {
            const std::string f = it->path().filename().string();
            if (f.size() > 11 && f.starts_with("cache-") && f.ends_with(".snap") &&
                std::all_of(f.begin() + 6, f.end() - 5, [](char c) { return c >= '0' && c <= '9'; }))
            {
                std::error_code gone;
                std::filesystem::remove(it->path(), gone);
            }
        }
    }
    // RFC 9539: authoritative servers asked over TLS where they answer on port 853.
    o.opportunistic_dot = m_owner.get_dot_probe();
    o.dot_port = settings::number<uint16_t>("SOCKETLEY_DNS_DOT_PORT").value_or(853);
    m_resolver = std::make_unique<resolver>(*this, &m_cache, std::move(o));
    // The key of this process's server cookies; without randomness, no cookies at all rather than guessable ones.
    if (uint64_t k[2]; socketley::random_bytes(k, sizeof k))
    {
        m_cookie_k0 = k[0];
        m_cookie_k1 = k[1] | 1;
    }
    m_rate = m_owner.get_rate_limit() > 0 ? std::max(1.0, m_owner.get_rate_limit() / shards) : 0;
    m_rate_from = m_owner.get_rate_limit();
    m_keep_from = m_owner.get_logs_keep();
    if (m_owner.get_logs())
    {
        // A directory a shard, so no two processes write one file; private, since what a household asks is theirs.
        const std::string dir = (socketley_paths::resolve().state_dir / "dns" /
                                 (std::string(m_owner.get_name()) + ".resolver") /
                                 ("queries-" + std::to_string(m_owner.get_shard_index())))
                                    .string();
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(dir).parent_path(), ec);
        m_log = std::make_unique<query_log>(m_loop, m_handler);
        if (!m_log->open(dir, m_owner.get_name(), static_cast<int64_t>(m_owner.get_logs_keep()), why))
            return false;
    }
    if (const std::string target = m_owner.get_dnstap(); !target.empty())
    {
        m_tap = std::make_unique<dnstap_writer>();
        if (!m_tap->start(target, std::string(m_owner.get_name()), why))
            return false;
    }
    m_lists_image = (socketley_paths::resolve().state_dir / "dns" / (std::string(m_owner.get_name()) + ".resolver") /
                     "lists.image")
                        .string();
    std::error_code lists_ec;
    std::filesystem::create_directories(std::filesystem::path(m_lists_image).parent_path(), lists_ec);
    m_lists_leader = std::max<uint32_t>(m_owner.get_shards(), 1) == 1 || m_owner.get_shard_index() == 0;
    m_policy_from = m_owner.get_policy();
    m_policy_path = m_policy_from;
    if (m_policy_path.empty())
        m_policy_path = (std::filesystem::path(m_lists_image).parent_path() / "policy").string();
    load_policy();
    follow_mesh();
    // What it trusts: the root's keys as RFC 5011 last saw them, the NTAs, --trust-anchor's; the root's keys asked at
    // the first tick by shard 0, which keeps their state: a client's first question may well be another shard's.
    load_5011();
    load_ntas();
    apply_trust();
    if (m_owner.get_local_root())
    {
        load_root();
        m_root_next_ms = m_root_zone ? 0 : 1;
    }
    m_root_refresh_ms = now_ms() + 1000;
    if (m_lists_leader)
        load_lists();
    else
        follow_lists();
    return open_mailbox(why);
}

bool resolve_role::open_mailbox(std::string& why)
{
    const std::filesystem::path dir =
        resolver_mailbox_dir(socketley_paths::resolve().socket_path.string(), m_owner.get_name());
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    // Passable for the daemon's group and nobody else, listable by nobody else: the socket's own mode and the
    // credentials of each datagram decide the rest.
    ::chmod(dir.c_str(), 0710);
    m_box_path = (dir / ("resolve-" + std::to_string(m_owner.get_shard_index()) + ".sock")).string();
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (m_box_path.size() >= sizeof a.sun_path)
    {
        why = m_box_path + " is too long a path for a unix socket";
        return false;
    }
    std::memcpy(a.sun_path, m_box_path.c_str(), m_box_path.size() + 1);
    m_box_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_box_fd < 0)
    {
        why = std::string("the resolver's mailbox could not be made: ") + std::strerror(errno);
        return false;
    }
    // A socket a run before this one left behind is this runtime's own to replace.
    ::unlink(m_box_path.c_str());
    const int one = 1;
    if (::bind(m_box_fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
        ::setsockopt(m_box_fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0)
    {
        why = m_box_path + ": " + std::strerror(errno);
        ::close(m_box_fd);
        m_box_fd = -1;
        return false;
    }
    ::chmod(m_box_path.c_str(), 0660);
    arm_mailbox();
    return true;
}

void resolve_role::arm_mailbox()
{
    if (m_box_armed || m_box_fd < 0 || m_stopped)
        return;
    m_box_iov.iov_base = m_box_buf;
    m_box_iov.iov_len = sizeof m_box_buf;
    m_box_msg = msghdr{};
    m_box_msg.msg_name = &m_box_from;
    m_box_msg.msg_namelen = sizeof m_box_from;
    m_box_msg.msg_iov = &m_box_iov;
    m_box_msg.msg_iovlen = 1;
    m_box_msg.msg_control = m_box_cbuf;
    m_box_msg.msg_controllen = sizeof m_box_cbuf;
    m_box_req = io_request{};
    m_box_req.owner = m_handler;
    m_box_req.type = op_recvmsg;
    m_box_req.fd = m_box_fd;
    m_box_armed = m_loop.submit_recvmsg(m_box_fd, &m_box_msg, &m_box_req);
    if (m_box_armed)
        m_requests[&m_box_req] = 0;
}

void resolve_role::mailbox_done(int res)
{
    m_box_armed = false;
    if (m_stopped || res <= 0)
    {
        arm_mailbox();
        return;
    }
    // Only this user, root and the packaged daemon's account may ask: the credentials come with each datagram
    // (SO_PASSCRED), since an unconnected socket has no one peer to ask about.
    bool trusted = false;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&m_box_msg); cm; cm = CMSG_NXTHDR(&m_box_msg, cm))
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS && cm->cmsg_len >= CMSG_LEN(sizeof(ucred)))
        {
            ucred cr{};
            std::memcpy(&cr, CMSG_DATA(cm), sizeof cr);
            trusted = peer_trusted(cr.uid);
        }
    const socklen_t from_len = m_box_msg.msg_namelen;
    if (!trusted || from_len <= sizeof(sa_family_t))
    {
        arm_mailbox();
        return;
    }
    const sockaddr_un from = m_box_from;
    // The mailbox is this machine: admitted as local, its answers as large as TCP's, never cut short. The runtime that
    // asked names itself in an option (dns_client, opt_runtime): carried as the peer's path to the query log, which
    // gives it as the client. Only this user's processes reach the mailbox, so the name is theirs to give.
    sockaddr_storage peer{};
    peer.ss_family = AF_UNIX;
    if (const std::string_view rt = runtime_option(m_box_buf, static_cast<size_t>(res)); !rt.empty())
    {
        auto& un = reinterpret_cast<sockaddr_un&>(peer);
        std::memcpy(un.sun_path, rt.data(), std::min(rt.size(), sizeof un.sun_path - 1));
    }
    const auto reply = [fd = m_box_fd, from, from_len](const uint8_t* m, size_t n) {
        if (fd >= 0 && n > 0 &&
            ::sendto(fd, m, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&from), from_len) < 0) {}
    };
    // The thread's scratch, not a buffer of max_message made and cleared for each question.
    struct mailbox_answer_site;
    uint8_t* const out = thread_buffer<uint8_t, max_message, mailbox_answer_site>();
    size_t n = 0;
    const size_t len = static_cast<size_t>(res);
    switch (serve(m_box_buf, len, peer, transport::mailbox, out, max_message, n))
    {
        case outcome::answered:
            reply(out, n);
            break;
        case outcome::miss:
            resolve(m_box_buf, len, peer, transport::mailbox, reply);
            break;
        case outcome::dropped:
            break;
    }
    arm_mailbox();
}

void resolve_role::stop()
{
    if (!m_stopped && m_cache.attached() && !m_snap_path.empty())
    {
        // Taken on the loop, which is the walk of the index, and written away from it.
        std::string snap = m_cache.snapshot(cache::now(), wall::now_sec());
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(m_snap_path).parent_path(), ec);
        m_snap_writer = std::thread([path = m_snap_path, snap = std::move(snap)] {
            if (!socketley::replace_file(path, snap, socketley::durability::data, nullptr, 0600))
                LOG_WARN(("dns: the cache's snapshot " + path + " could not be written").c_str());
        });
    }
    // Down before the sockets go, so a BGP daemon withdraws the route while this node still answers.
    if (!m_stopped && m_lists_leader && m_health_since_s)
    {
        m_healthy = false;
        m_health_reason = "stopping";
        m_health_since_s = wall::now_sec();
        write_health();
    }
    m_stopped = true;
    // A stats verb still waiting on a sibling is answered with what came; nothing reaches this role after.
    if (m_siblings)
        m_siblings->stop();
    if (m_tap)
        m_tap->stop();
    if (m_neigh)
        m_neigh->close();
    // Its services said goodbye to (TTL 0) before the responder's thread ends.
    if (m_mdns)
        m_mdns->stop();
    if (m_up)
        m_up->stop();
    if (m_doq_up)
        m_doq_up->stop();
    if (m_h3_up)
        m_h3_up->stop();
    if (m_box_fd >= 0)
    {
        if (m_box_armed && !m_loop.submit_cancel_request(&m_box_req)) {}
        m_loop.close_fd(m_box_fd);
        m_box_fd = -1;
        ::unlink(m_box_path.c_str());
    }
    for (auto& [ticket, x] : m_exchanges)
        if (!x->cancelled)
        {
            x->cancelled = true;
            if (!m_loop.submit_cancel_request(&x->req)) {}
        }
    if (m_timer_armed && !m_loop.submit_timeout_remove(&m_timer)) {}
}

std::string resolve_role::lists_flags() const
{
    // The policy's trust lines are part of what the image was made from: a list trusted or no longer is compiled again.
    std::string f = std::string(m_owner.get_blocklist()) + '\n' + std::string(m_owner.get_allowlist());
    for (const auto& t : m_policy.trusted())
        f += '\n' + t;
    return f;
}

resolve_role::list_stamp resolve_role::stamp_of(const std::string& path)
{
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
        return {};
    return {st.st_dev, st.st_ino, st.st_size, int64_t(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec};
}

bool resolve_role::lists_changed() const
{
    if (lists_flags() != m_lists_from)
        return true;
    for (size_t i = 0; i < m_list_sources.size(); ++i)
        if (!(stamp_of(m_list_sources[i]) == m_list_stamps[i]))
            return true;
    return false;
}

namespace
{

constexpr char lists_magic[8] = {'S', 'K', 'L', 'I', 'S', 'T', 'S', '1'};

// The image file: the magic, the flags the lists came from, their names, then the image itself.
std::string lists_file(std::string_view flags, const std::vector<std::string>& names, std::string_view image)
{
    std::string f(lists_magic, sizeof lists_magic);
    bytes::append_be32(f, static_cast<uint32_t>(flags.size()));
    f += flags;
    bytes::append_be32(f, static_cast<uint32_t>(names.size()));
    for (const auto& n : names)
    {
        bytes::append_be32(f, static_cast<uint32_t>(n.size()));
        f += n;
    }
    f += image;
    return f;
}

bool read_lists_file(std::string_view f, std::string& flags, std::vector<std::string>& names, std::string_view& image)
{
    const auto take = [&](std::string& out) {
        if (f.size() < 4)
            return false;
        const uint32_t n = rd32(reinterpret_cast<const uint8_t*>(f.data()));
        if (f.size() - 4 < n)
            return false;
        out.assign(f.substr(4, n));
        f.remove_prefix(4 + n);
        return true;
    };
    if (f.size() < sizeof lists_magic || f.substr(0, sizeof lists_magic) != std::string_view(lists_magic, sizeof lists_magic))
        return false;
    f.remove_prefix(sizeof lists_magic);
    if (!take(flags) || f.size() < 4)
        return false;
    const uint32_t count = rd32(reinterpret_cast<const uint8_t*>(f.data()));
    f.remove_prefix(4);
    names.clear();
    for (uint32_t i = 0; i < count && i < 4096; ++i)
        if (std::string n; take(n))
            names.push_back(std::move(n));
        else
            return false;
    image = f;
    return true;
}

}   // namespace

void resolve_role::follow_lists()
{
    // The flags are this shard's too, so lists taken away clear it at once.
    const std::string flags = lists_flags();
    if (m_owner.get_blocklist().empty() && m_owner.get_allowlist().empty())
    {
        if (m_filter.attached())
        {
            m_filter = filter_view{};
            m_image.clear();
            fold_blocked_lists(m_blocked_by_list);
            m_blocked_list_n.clear();
            m_list_names.clear();
        }
        return;
    }
    const list_stamp st = stamp_of(m_lists_image);
    if (st == m_image_stamp)
        return;
    m_image_stamp = st;
    std::string file;
    if (!socketley::read_file(m_lists_image, file, socketley::read_options{true, size_t(1) << 30, true}) || file.empty())
        return;
    std::string from;
    std::vector<std::string> names;
    std::string_view image;
    // An image of other flags is a run before this one's, and waits for shard 0 to write the one of these.
    if (!read_lists_file(file, from, names, image) || from != flags)
        return;
    std::string bytes_kept(image);
    filter_view fresh;
    if (!fresh.attach(bytes_kept))
        return;
    m_image = std::move(bytes_kept);
    if (!m_filter.attach(m_image)) {}
    fold_blocked_lists(m_blocked_by_list);
    m_blocked_list_n.clear();
    m_list_names = std::move(names);
}

void resolve_role::load_lists()
{
    const std::string blocks(m_owner.get_blocklist()), allows(m_owner.get_allowlist());
    m_lists_from = lists_flags();
    m_list_sources.clear();
    m_list_stamps.clear();
    if (blocks.empty() && allows.empty())
    {
        // The last list taken away: nothing blocked from now on.
        m_filter = filter_view{};
        m_image.clear();
        fold_blocked_lists(m_blocked_by_list);
        m_blocked_list_n.clear();
        m_list_names.clear();
        m_list_state.clear();
        m_fetches.clear();
        for (auto& w : std::exchange(m_lists_waiters, {}))
            w({});
        if (!m_lists_image.empty())
            ::unlink(m_lists_image.c_str());
        return;
    }
    std::vector<std::pair<std::string, bool>> sources;
    std::vector<std::string> names;
    for (std::string_view rest = blocks; !rest.empty();)
        if (const std::string_view item = trim(take_item(rest)); !item.empty())
            sources.emplace_back(std::string(item), false);
    for (std::string_view rest = allows; !rest.empty();)
        if (const std::string_view item = trim(take_item(rest)); !item.empty())
            sources.emplace_back(std::string(item), true);
    // A list from a URL is read from the copy fetch_lists() keeps of it.
    std::vector<list_fetch> fetches;
    for (auto& [src, allow] : sources)
    {
        names.push_back(src);
        // Kept from before create refused it: never fetched in the clear, where anyone on the path writes the list.
        if (src.starts_with("http://"))
        {
            m_list_sources.emplace_back();
            m_list_stamps.push_back(stamp_of({}));
            continue;
        }
        // An RPZ feed, transferred from its primary, is a list fetched as well.
        if (src.starts_with("https://") || src.starts_with("rpz://"))
        {
            list_fetch f;
            f.url = src;
            f.path = list_path(src);
            for (const auto& old : m_fetches)
                if (old.url == src)
                    f = old;
            if (f.next_ms == 0)
            {
                // Fetched again a day after the last time it was asked, whatever this run's age.
                const list_stamp asked = stamp_of(f.path + ".etag");
                f.next_ms = asked.size < 0 ? 1 : asked.mtime_ns / 1000000 + list_refresh_ms();
            }
            src = f.path;
            fetches.push_back(std::move(f));
        }
        m_list_sources.push_back(src);
        m_list_stamps.push_back(stamp_of(src));
    }
    m_fetches = std::move(fetches);
    m_build = std::make_unique<list_build>();
    list_build* b = m_build.get();
    b->names = names;
    b->flags = m_lists_from;
    if (std::max<uint32_t>(m_owner.get_shards(), 1) > 1)
        b->file = m_lists_image;
    // Read and compiled off the loop: a million rules take a second, which no query should wait for.
    // Which lists may redirect, as the policy says (trust lines), by the name the flags give them.
    std::vector<char> trusted(sources.size(), 0);
    for (size_t i = 0; i < sources.size(); ++i)
    {
        trusted[i] = m_policy.trusts(names[i]) ? 1 : 0;
        sources[i].first = m_list_sources[i];
    }
    b->th = std::thread([b, sources, trusted] {
        filter_builder fb;
        b->states.resize(sources.size());
        for (size_t i = 0; i < sources.size(); ++i)
        {
            std::string text;
            list_state& st = b->states[i];
            const std::string& file = sources[i].first;
            if (file.empty())
            {
                st.why = "refused: http://, a list comes over https:// or from a file";
                b->why += b->names[i] + " is refused: a list comes over https:// or from a file; ";
                continue;
            }
            if (!socketley::read_file(file, text, socketley::read_options{false, size_t(256) << 20, false}))
            {
                st.why = b->names[i] != file ? "not fetched yet" : "could not be read";
                if (b->names[i] == file)
                    b->why += file + " could not be read; ";
                continue;
            }
            filter_builder::counts c;
            if (!fb.add_list(static_cast<uint16_t>(i), text, sources[i].second, c, trusted[i] != 0))
            {
                st.why = "more rules than a resolver takes";
                b->why += b->names[i] + " holds more rules than a resolver takes; ";
            }
            st.rules = c.rules;
            st.unsupported = c.unsupported;
            st.extended = c.extended;
            st.untrusted_rewrites = c.untrusted_rewrites;
            st.invalid = c.invalid;
        }
        b->image = fb.build();
        b->rules = fb.size();
        // For the other shards, once it reads back: they take it as it is, and never compile.
        if (filter_view check; !b->file.empty() && check.attach(b->image) &&
            !socketley::replace_file(b->file, lists_file(b->flags, b->names, b->image), socketley::durability::none))
            b->why += b->file + " could not be written for the other shards; ";
        b->done.store(true, std::memory_order_release);
    });
}

void resolve_role::load_policy()
{
    m_policy_stamp = stamp_of(m_policy_path);
    std::string text;
    if (!socketley::read_file(m_policy_path, text, socketley::read_options{true, size_t(64) << 20, false}))
    {
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + m_policy_path + " could not be read").c_str());
        return;
    }
    policy next;
    std::string why;
    const std::string dir = std::filesystem::path(m_policy_path).parent_path().string();
    if (!next.parse(text, dir, why))
    {
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + m_policy_path + ", " + why +
                  "; the policy before it stays").c_str());
        return;
    }
    // A group's own forwarder, its first target; one that does not read refuses the policy as any other line would.
    std::vector<std::optional<server>> forwards(next.groups());
    for (size_t g = 0; g < next.groups(); ++g)
        if (const std::string& f = next.group(g).forward; !f.empty())
        {
            std::vector<forward_rule> rules;
            if (!parse_forward(f, 53, rules, why) || rules.empty() || rules[0].to.empty() || rules[0].zone.size() > 1)
            {
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + m_policy_path + ", group " +
                          next.group(g).name + ": forward=" + f + " is no target" + (why.empty() ? "" : " (" + why + ")") +
                          "; the policy before it stays").c_str());
                return;
            }
            forwards[g] = rules[0].to[0];
        }
    m_group_forward = std::move(forwards);
    fold_blocked_groups(m_blocked_by_group);
    m_blocked_group_n.clear();
    m_policy = std::move(next);
    if (!text.empty())
        LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": policy of " + std::to_string(m_policy.groups()) +
                  " groups and " + std::to_string(m_policy.records()) + " records").c_str());
}

bool resolve_role::log_key(int64_t day)
{
    if (day == m_log_key_day)
        return true;
    // In the resolver's own state, beside its query log, wherever the policy file is.
    const std::filesystem::path dir = std::filesystem::path(m_lists_image).parent_path();
    const std::string path = (dir / ("logkey-" + std::to_string(day))).string();
    // The first shard to need the day's key makes it; the others read it, so a client hashes alike on every shard.
    uint64_t k[2] = {0, 0};
    if (const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600); fd >= 0)
    {
        const bool made = socketley::random_bytes(k, sizeof k) && ::write(fd, k, sizeof k) == sizeof k;
        ::close(fd);
        if (!made)
        {
            ::unlink(path.c_str());
            return false;
        }
        // Yesterday's keys go, so a hash in an old day's file cannot be matched to an address again.
        std::error_code ec;
        for (const auto& e : std::filesystem::directory_iterator(dir, ec))
            if (const std::string n = e.path().filename().string(); n.starts_with("logkey-") && n != "logkey-" + std::to_string(day))
                std::filesystem::remove(e.path(), ec);
    }
    else
    {
        std::string got;
        if (!socketley::read_file(path, got, socketley::read_options{false, 64, true}) || got.size() != sizeof k)
            return false;
        std::memcpy(k, got.data(), sizeof k);
    }
    m_log_k0 = k[0];
    m_log_k1 = k[1];
    m_log_key_day = day;
    return true;
}

std::string resolve_role::list_path(const std::string& source) const
{
    const std::string d = jws::sha256(source);
    return resolver_dir() + "/lists/" + hex_encode(d.data(), 8) + ".list";
}

int64_t resolve_role::list_refresh_ms()
{
    return settings::number<int64_t>("SOCKETLEY_DNS_LIST_REFRESH").value_or(86400) * 1000;
}

namespace
{

// An rpz:// feed transferred and written as a list: rpz://host[:port]/zone[?key=name[&alg=hmac-sha512]], the key one of
// --keys, its secret's bytes the HMAC key. The status said, and the period until the next transfer (the zone's SOA
// refresh, between a minute and the lists' period) in `refresh_ms`.
bool fetch_rpz(const std::string& url, const std::string& path, const std::string& keys_path, std::string& status,
               int64_t& refresh_ms)
{
    std::string_view rest = std::string_view(url).substr(6);
    const size_t q = rest.find('?');
    const std::string_view params = q == std::string_view::npos ? std::string_view{} : rest.substr(q + 1);
    rest = rest.substr(0, q);
    const size_t slash = rest.find('/');
    if (slash == std::string_view::npos || slash + 1 >= rest.size())
        return status = "error: rpz:// names a primary and a zone, as rpz://192.0.2.1/rpz.example", false;
    const std::string_view host = rest.substr(0, slash), zone_text = rest.substr(slash + 1);
    std::string zone;
    if (!name_from_text(std::string(zone_text) + (zone_text.ends_with('.') ? "" : "."), {}, zone))
        return status = "error: '" + std::string(zone_text) + "' is not a zone's name", false;
    server primary;
    if (!parse_address(host, 53, primary))
    {
        // A name, looked up here, off the loop.
        std::string h(host);
        std::string port = "53";
        if (const size_t colon = h.rfind(':'); colon != std::string::npos && h.find(':') == colon)
        {
            port = h.substr(colon + 1);
            h.resize(colon);
        }
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(h.c_str(), port.c_str(), &hints, &res) != 0 || !res)
            return status = "error: the primary " + h + " has no address", false;
        std::memcpy(&primary.addr, res->ai_addr, std::min<size_t>(res->ai_addrlen, sizeof primary.addr));
        ::freeaddrinfo(res);
    }
    tsig::key key;
    bool keyed = false;
    for (std::string_view p = params; !p.empty();)
    {
        const size_t amp = p.find('&');
        const std::string_view kv = p.substr(0, amp);
        p = amp == std::string_view::npos ? std::string_view{} : p.substr(amp + 1);
        const size_t eq = kv.find('=');
        const std::string_view k = kv.substr(0, eq), v = eq == std::string_view::npos ? std::string_view{} : kv.substr(eq + 1);
        if (k == "key" && !v.empty())
        {
            std::string text, why;
            std::vector<socketley::service_key> keys;
            if (keys_path.empty())
                return status = "error: rpz:// names key " + std::string(v) + ", and the runtime has no --keys", false;
            if (!socketley::read_file(keys_path, text, socketley::read_options{true, size_t(1) << 20, false}) ||
                !socketley::parse_service_keys(text, 16, keys, why))
                return status = "error: " + keys_path + (why.empty() ? " cannot be read" : ": " + why), false;
            const socketley::service_key* found = nullptr;
            for (const auto& x : keys)
                if (x.name == v)
                    found = &x;
            if (!found || !name_from_text(std::string(v) + ".", {}, key.name))
                return status = "error: no key " + std::string(v) + " in " + keys_path, false;
            key.secret = found->secret;
            keyed = true;
        }
        else if (k == "alg")
        {
            if (!tsig::algorithm_of(v, key.alg))
                return status = "error: alg= is hmac-sha256 or hmac-sha512, not '" + std::string(v) + "'", false;
        }
        else
            return status = "error: rpz:// takes key= and alg=, not '" + std::string(kv) + "'", false;
    }
    std::vector<xfr::record> records;
    std::string why;
    if (!xfr::axfr(primary.addr, zone, keyed ? &key : nullptr, xfr::limits{}, records, why))
        return status = "error: " + why, false;
    uint32_t serial = 0, refresh = 0;
    for (const auto& r : records)
        if (r.type == type::SOA && r.owner == zone && xfr::soa_numbers(r, serial, refresh))
            break;
    rpz::counts c;
    const std::string list = rpz::to_list(zone, records, c);
    if (!socketley::replace_file(path, list, socketley::durability::data, &why))
        return status = "error: " + why, false;
    refresh_ms = std::clamp<int64_t>(int64_t(refresh) * 1000, 60 * 1000, std::max<int64_t>(60 * 1000, refresh_ms));
    status = "transferred, serial " + std::to_string(serial) + ", " + std::to_string(c.rules) + " rules" +
             (c.unsupported ? ", " + std::to_string(c.unsupported) + " records not taken" : std::string());
    return true;
}

}   // namespace

void resolve_role::fetch_lists(bool now)
{
    if (!m_lists_leader || m_fetch_busy || m_fetches.empty())
        return;
    const int64_t t = wall::now_ms();
    struct item
    {
        size_t at;
        std::string url, path, status;
        bool ok{false};
        // An RPZ feed's own period, from its SOA; 0 for the lists' period.
        int64_t refresh_ms{0};
    };
    auto items = std::make_shared<std::vector<item>>();
    for (size_t i = 0; i < m_fetches.size(); ++i)
        if (now || m_fetches[i].next_ms <= t)
            items->push_back({i, m_fetches[i].url, m_fetches[i].path, {}, false, 0});
    if (items->empty())
        return;
    m_fetch_busy = true;
    // Off the loop, with the client the ACME and webhook calls use: a list is a few megabytes once a day, and the
    // copy it leaves is what the compile, on a thread of its own as well, reads.
    // The CA a test names for its upstreams, its list server's too; the system's roots otherwise.
    const char* ca = settings::text("SOCKETLEY_DNS_UPSTREAM_CA");
    off_loop(
        [items, ca = std::string(ca ? ca : ""), keys_path = m_owner.get_keys_path()](bool&) {
            std::error_code ec;
            for (item& it : *items)
            {
                std::filesystem::create_directories(std::filesystem::path(it.path).parent_path(), ec);
                if (it.url.starts_with("rpz://"))
                {
                    it.refresh_ms = list_refresh_ms();
                    it.ok = fetch_rpz(it.url, it.path, keys_path, it.status, it.refresh_ms);
                    continue;
                }
                https_client::client c;
                std::string err, etag;
                if (!c.init(err, ca))
                {
                    it.status = "error: " + err;
                    continue;
                }
                std::vector<std::pair<std::string, std::string>> headers;
                if (socketley::read_file(it.path + ".etag", etag, socketley::read_options{true, 1024, true}) &&
                    !etag.empty() && std::filesystem::exists(it.path, ec))
                    headers.emplace_back("If-None-Match", etag);
                https_client::reply r;
                const std::string when = std::to_string(wall::now_sec());
                if (!c.request("GET", it.url, {}, {}, r, err, 120, size_t(256) << 20, headers))
                {
                    it.status = "error: " + err;
                    continue;
                }
                if (r.status == 304)
                {
                    it.ok = true;
                    it.status = "not modified";
                }
                else if (r.status == 200)
                {
                    if (!socketley::replace_file(it.path, r.body, socketley::durability::data, &err))
                    {
                        it.status = "error: " + err;
                        continue;
                    }
                    it.ok = true;
                    it.status = "fetched, " + std::to_string(r.body.size()) + " bytes";
                    etag = r.header("etag");
                }
                else
                {
                    it.status = "error: HTTP " + std::to_string(r.status);
                    continue;
                }
                // Written each time it is asked, so its time says when the list was last asked for.
                if (!socketley::replace_file(it.path + ".etag", etag, socketley::durability::none)) {}
            }
            return std::string();
        },
        [this, items, t](std::string) {
            m_fetch_busy = false;
            const int64_t every = list_refresh_ms();
            for (const item& it : *items)
            {
                if (it.at >= m_fetches.size() || m_fetches[it.at].url != it.url)
                    continue;
                list_fetch& f = m_fetches[it.at];
                f.status = it.status;
                f.asked_ms = wall::now_ms();
                // A source that failed is asked again within the hour, sooner if the period is shorter.
                f.next_ms = t + (it.ok ? (it.refresh_ms > 0 ? it.refresh_ms : every) : std::min<int64_t>(every, 3600 * 1000));
                if (!it.ok)
                    LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + it.url + ": " + it.status).c_str());
            }
        });
}

std::vector<forward_rule> resolve_role::with_machine_zones(std::vector<forward_rule> rules) const
{
    for (const auto& z : dns_feed::read_zones())
    {
        std::string w;
        server sv;
        if (z.runtime == m_owner.get_name() || z.address.empty() || !name_from_text(z.origin, {}, w) ||
            !parse_address(z.address, 53, sv))
            continue;
        // A rule --forward gave for the zone stands.
        const bool given = std::any_of(rules.begin(), rules.end(), [&](const forward_rule& f) { return f.zone == w; });
        if (!given)
            rules.push_back(forward_rule{w, {sv}, false});
    }
    return rules;
}

void resolve_role::follow_edit()
{
    // An answer the edit could not have stored (the daemon parses it first) keeps the one in force.
    if (const std::string_view b = m_owner.get_block_answer(); b != m_block_from)
    {
        if (block_answer ba; parse_block_answer(b, ba))
            m_block = ba;
        m_block_from = std::string(b);
    }
    if (std::string p = m_owner.get_policy(); p != m_policy_from)
    {
        m_policy_from = p;
        m_policy_path = p.empty() ? (std::filesystem::path(m_lists_image).parent_path() / "policy").string() : p;
        load_policy();
    }
    if (const uint64_t keep = m_owner.get_logs_keep(); keep != m_keep_from)
    {
        m_keep_from = keep;
        if (m_log)
            m_log->set_keep(static_cast<int64_t>(keep));
    }
    if (const double r = m_owner.get_rate_limit(); r != m_rate_from)
    {
        m_rate_from = r;
        const uint32_t shards = std::max<uint32_t>(m_owner.get_shards(), 1);
        m_rate = r > 0 ? std::max(1.0, r / shards) : 0;
    }
}

void resolve_role::tick()
{
    finish_jobs();
    if (m_resolver)
        if (const list_stamp st = stamp_of(dns_feed::zones_path()); !(st == m_zones_stamp))
        {
            // The machine's zones changed: a runtime added, removed, or moved to another port.
            m_zones_stamp = st;
            resolver_options o = m_resolver->options();
            const std::vector<forward_rule> was = o.forwards;
            o.forwards = with_machine_zones(m_forwards_given);
            // A zone newly sent to a runtime of this machine that no parent delegates: what the cache holds of it came
            // from the root (its NXDOMAIN for home.lan., kept for an hour), so it goes. A delegated zone's cached answers
            // are its own servers' and stay.
            for (const forward_rule& f : o.forwards)
                if (f.zone.size() > 1 && undelegated_zone(f.zone) &&
                    std::none_of(was.begin(), was.end(), [&](const forward_rule& w) { return w.zone == f.zone; }))
                    m_cache.flush_below(f.zone);
            m_resolver->set_options(std::move(o));
            // And their negative trust anchors: a zone of the machine no parent delegates (home.lan) is answered
            // unvalidated from the moment it is listed, not only when this runtime started after it (it was SERVFAIL,
            // EDE 10, for every zone made after the resolver).
            apply_trust();
            ++m_c.machine_zones_read;
        }
    follow_edit();
    follow_neighbours();
    follow_services();
    follow_mesh();
    follow_trust();
    follow_root();
    follow_cluster();
    if (m_lists_leader)
        fetch_lists(false);
    if (!m_policy_path.empty() && !(stamp_of(m_policy_path) == m_policy_stamp))
        load_policy();
    flush_log();
    follow_health();
    if (!m_dot_probes.empty())
        expire_probes();
    if (m_up)
        m_up->tick(now_ms());
    if (m_doq_up)
        m_doq_up->tick(now_ms());
    if (m_h3_up)
        m_h3_up->tick(now_ms());
    if (m_build && m_build->done.load(std::memory_order_acquire))
    {
        m_build->th.join();
        if (!m_build->why.empty())
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + m_build->why).c_str());
        // The new image replaces the one in force only when it reads back; until then the old one answers.
        filter_view fresh;
        if (!m_build->image.empty() && fresh.attach(m_build->image))
        {
            m_image = std::move(m_build->image);
            if (!m_filter.attach(m_image)) {}   // the same bytes that just read back
            fold_blocked_lists(m_blocked_by_list);
            m_blocked_list_n.clear();
            m_list_names = std::move(m_build->names);
            ++m_c.list_compiles;
            m_list_state = std::move(m_build->states);
            for (auto& st : m_list_state)
                st.compiled_ms = wall::now_ms();
            {
                std::string j = "{\"rules\":" + std::to_string(m_filter.rules()) + ",\"lists\":[";
                for (size_t i = 0; i < m_list_state.size() && i < m_list_names.size(); ++i)
                    j += std::string(i ? "," : "") + "{\"source\":" + socketley::json::quote(m_list_names[i]) +
                         ",\"rules\":" + std::to_string(m_list_state[i].rules) +
                         (m_list_state[i].why.empty() ? std::string()
                                                      : ",\"why\":" + socketley::json::quote(m_list_state[i].why)) +
                         "}";
                event("lists", j + "]}");
            }
            LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": " + std::to_string(m_filter.rules()) +
                      " rules from " + std::to_string(m_list_names.size()) + " lists").c_str());
        }
        else if (!m_build->image.empty())
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the lists' image did not read back").c_str());
        else
            m_list_state = std::move(m_build->states);
        m_build.reset();
        for (auto& w : std::exchange(m_lists_waiters, {}))
            w(lists_text());
    }
    else if (m_lists_leader && !m_build && !m_fetch_busy && lists_changed())
        load_lists();
    if (!m_lists_leader)
        follow_lists();
}

// ─── Answers made here ──────────────────────────────────────────────────────

void resolve_role::finish_header(const query_view& q, uint8_t* out, uint8_t rcode, bool ad) const
{
    out[2] = static_cast<uint8_t>(0x80 | (q.rd ? 0x01 : 0));
    // AD only to a client that says it understands it (RFC 6840 5.7).
    out[3] = static_cast<uint8_t>(0x80 | (ad && (q.ad || q.do_bit) ? 0x20 : 0) | (q.cd ? 0x10 : 0) | (rcode & 0x0F));
    wr16(out + 4, 1);
}

size_t resolve_role::server_cookie(const query_view& q, const sockaddr_storage& peer, uint8_t* out) const
{
    const uint8_t* ip = nullptr;
    size_t ip_len = 0;
    if (peer.ss_family == AF_INET)
    {
        ip = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr);
        ip_len = 4;
    }
    else if (peer.ss_family == AF_INET6)
    {
        ip = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr);
        ip_len = 16;
    }
    else
        return 0;
    // Version 1, three reserved bytes, the time, and SipHash-2-4 of the client cookie, those eight and the address.
    out[0] = 1;
    out[1] = out[2] = out[3] = 0;
    wr32(out + 4, static_cast<uint32_t>(wall::now_sec()));
    uint8_t in[8 + 8 + 16];
    std::memcpy(in, q.client_cookie, 8);
    std::memcpy(in + 8, out, 8);
    std::memcpy(in + 16, ip, ip_len);
    const uint64_t h = siphash24(sip_key{m_cookie_k0, m_cookie_k1},
                                 std::string_view(reinterpret_cast<const char*>(in), 16 + ip_len));
    // In the order a reference reads the hash's bytes out: little-endian, as SipHash's own output is.
    for (int i = 0; i < 8; ++i)
        out[8 + i] = static_cast<uint8_t>(h >> (8 * i));
    return 16;
}

size_t resolve_role::finish_answer(const query_view& q, uint8_t* out, size_t n, size_t cap, bool tcp,
                                   uint16_t ede_code, std::string_view ede_text, bool too_large) const
{
    const size_t limit = std::min(cap, tcp ? size_t(max_message) : q.edns ? std::min<size_t>(q.udp_size, udp_payload) : 512);
    if (ede_code != ede::none)
        ++m_ede[std::min<size_t>(ede_code, m_ede.size() - 1)];
    writer w(out, limit);
    w.resume(n);
    wr16(out + 10, 0);
    opt_out o;
    o.do_bit = q.do_bit;
    o.ede_code = ede_code;
    o.ede_text = ede_text;
    // A client cookie is answered with it and a server cookie of this resolver's (RFC 7873, 9018).
    uint8_t cookie[8 + 16];
    if (q.cookie && m_to && m_cookie_k1)
        if (const size_t sc = server_cookie(q, *m_to, cookie + 8); sc > 0)
        {
            std::memcpy(cookie, q.client_cookie, 8);
            o.cookie = cookie;
            o.cookie_len = 8 + sc;
        }
    // How long a stream may stay quiet, to a client that asked (RFC 7828 3.3.2: never over UDP).
    if (q.keepalive && is_stream(m_via) && m_via != transport::mailbox)
        o.keepalive = static_cast<uint16_t>(std::min<uint32_t>((m_via == transport::dot ? m_idle_dot : m_idle_tcp) * 10,
                                                               0xFFFE));
    // Over an encrypted transport an answer's size says what was asked, unless it is padded to a block (RFC 8467).
    if (q.padding && is_encrypted(m_via))
        o.pad_block = pad_answers;
    if (!too_large && n <= limit && (!q.edns || write_opt(w, o)))
        return q.edns ? w.size() : n;
    // Too large for its transport: the header and question alone, truncated, so the client asks over TCP.
    out[2] = static_cast<uint8_t>(out[2] | 0x02);
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    w.resume(q.question_end);
    if (q.edns)
    {
        o.ede_text = {};
        if (!write_opt(w, o))
            return q.question_end;
    }
    return w.size();
}

size_t resolve_role::compose(const query_view& q, const uint8_t* query, const resolution& r, uint8_t* out,
                             size_t cap, bool tcp, uint16_t ede_code, std::string_view ede_text) const
{
    std::memcpy(out, query, q.question_end);
    // A client that set CD is given a bogus answer's own records, unvalidated and without AD (RFC 4035 3.2.2): it
    // validates them itself.
    const bool unchecked = q.cd && r.sec == security::bogus && !r.sections_cd_do.empty();
    finish_header(q, out, unchecked ? r.rcode_cd : r.rcode, unchecked ? false : r.ad);
    size_t n = q.question_end;
    const bool dnssec = q.do_bit && !(unchecked ? r.sections_cd_do : r.sections_do).empty();
    const std::string& sections = unchecked ? (dnssec ? r.sections_cd_do : r.sections_cd)
                                            : dnssec ? r.sections_do : r.sections;
    const bool fits = n + sections.size() <= cap;
    if (fits)
    {
        std::memcpy(out + n, sections.data(), sections.size());
        n += sections.size();
        wr16(out + 6, unchecked ? (dnssec ? r.an_cd_do : r.an_cd) : dnssec ? r.an_do : r.an);
        wr16(out + 8, unchecked ? (dnssec ? r.ns_cd_do : r.ns_cd) : dnssec ? r.ns_do : r.ns);
    }
    else
    {
        wr16(out + 6, 0);
        wr16(out + 8, 0);
    }
    // One too large for the buffer is truncated, so the client asks over TCP, never told the name has no records.
    return finish_answer(q, out, n, cap, tcp, ede_code != ede::none ? ede_code : r.ede,
                         ede_code != ede::none ? ede_text : std::string_view(r.ede_text), !fits);
}

size_t resolve_role::local_answer(const query_view& q, const uint8_t* query, uint8_t rcode, uint16_t type,
                                  const uint8_t* rd, uint16_t rdlen, uint32_t ttl, uint16_t ede_code,
                                  std::string_view ede_text, uint8_t* out, size_t cap, bool tcp) const
{
    std::memcpy(out, query, q.question_end);
    finish_header(q, out, rcode, false);
    size_t n = q.question_end;
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    if (rd && n + 12 + rdlen <= cap)
    {
        // The owner is the question's name, by a pointer to it.
        wr16(out + n, 0xC00C);
        wr16(out + n + 2, type);
        wr16(out + n + 4, rclass::IN);
        wr32(out + n + 6, ttl);
        wr16(out + n + 10, rdlen);
        std::memcpy(out + n + 12, rd, rdlen);
        n += 12 + rdlen;
        wr16(out + 6, 1);
    }
    return finish_answer(q, out, n, cap, tcp, ede_code, ede_text);
}

size_t resolve_role::policy_answer(const query_view& q, const uint8_t* query,
                                   const std::vector<const policy_record*>& recs, uint8_t* out, size_t cap,
                                   bool tcp) const
{
    std::memcpy(out, query, q.question_end);
    finish_header(q, out, rcode::NOERROR, false);
    size_t at = q.question_end;
    uint16_t count = 0;
    for (const policy_record* r : recs)
    {
        if (at + 12 + r->rdata.size() > cap)
            break;
        wr16(out + at, 0xC00C);
        wr16(out + at + 2, r->type);
        wr16(out + at + 4, rclass::IN);
        wr32(out + at + 6, r->ttl);
        wr16(out + at + 10, static_cast<uint16_t>(r->rdata.size()));
        std::memcpy(out + at + 12, r->rdata.data(), r->rdata.size());
        at += 12 + r->rdata.size();
        ++count;
    }
    wr16(out + 6, count);
    wr16(out + 8, 0);
    return finish_answer(q, out, at, cap, tcp, ede::none, {});
}

void resolve_role::build_ddr()
{
    m_ddr.clear();
    m_ddr_name.clear();
    // The resolver's name: the first --domain that is a name (not a *. pattern of device ids).
    std::string domain;
    for (std::string_view rest = m_owner.get_domains(); !rest.empty();)
    {
        const size_t comma = rest.find(',');
        const std::string_view d = trim(rest.substr(0, comma));
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
        if (!d.empty() && !d.starts_with("*."))
        {
            domain.assign(d);
            break;
        }
    }
    std::string target;
    if (domain.empty() || !name_from_text(domain.back() == '.' ? domain : domain + ".", {}, target))
        return;
    // The addresses to try it at: --publish's, and --bind's when it names one.
    svcb::record base;
    base.target = target;
    std::string csv(m_owner.get_publish());
    if (!m_owner.get_bind_address().empty())
        csv += (csv.empty() ? "" : ",") + std::string(m_owner.get_bind_address());
    for (std::string_view rest = csv; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        const std::string a(trim(rest.substr(0, comma)));
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
        in_addr a4{};
        in6_addr a6{};
        if (::inet_pton(AF_INET, a.c_str(), &a4) == 1 && a4.s_addr != 0 && base.ipv4hint.size() < 8)
        {
            std::array<uint8_t, 4> h{};
            std::memcpy(h.data(), &a4, 4);
            if (std::find(base.ipv4hint.begin(), base.ipv4hint.end(), h) == base.ipv4hint.end())
                base.ipv4hint.push_back(h);
        }
        else if (::inet_pton(AF_INET6, a.c_str(), &a6) == 1 && !IN6_IS_ADDR_UNSPECIFIED(&a6) && base.ipv6hint.size() < 8)
        {
            std::array<uint8_t, 16> h{};
            std::memcpy(h.data(), &a6, 16);
            if (std::find(base.ipv6hint.begin(), base.ipv6hint.end(), h) == base.ipv6hint.end())
                base.ipv6hint.push_back(h);
        }
    }
    uint16_t priority = 1;
    // DoH first, as the browsers and Windows ask for it; its port only where it is not 443, the entrance's.
    if (m_owner.serves_doh())
    {
        svcb::record r = base;
        r.priority = priority++;
        r.alpn = {"h2"};
        if (m_owner.doh_own_tls() && m_owner.get_doh_port() != 443)
            r.port = m_owner.get_doh_port();
        r.dohpath = "/dns-query{?dns}";
        m_ddr.push_back(svcb::encode(r));
    }
    if (m_owner.get_dot_port())
    {
        svcb::record r = base;
        r.priority = priority++;
        r.alpn = {"dot"};
        if (m_owner.get_dot_port() != 853)
            r.port = m_owner.get_dot_port();
        m_ddr.push_back(svcb::encode(r));
    }
    if (m_owner.get_doq_port())
    {
        svcb::record r = base;
        r.priority = priority++;
        r.alpn = {"doq"};
        if (m_owner.get_doq_port() != 853)
            r.port = m_owner.get_doq_port();
        m_ddr.push_back(svcb::encode(r));
    }
    if (!m_ddr.empty())
        m_ddr_name = std::string("\x04_dns", 5) + target;
}

size_t resolve_role::ddr_answer(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp) const
{
    std::memcpy(out, query, q.question_end);
    finish_header(q, out, rcode::NOERROR, false);
    size_t at = q.question_end;
    uint16_t count = 0;
    for (const std::string& rd : m_ddr)
    {
        if (at + 12 + rd.size() > cap)
            break;
        wr16(out + at, 0xC00C);
        wr16(out + at + 2, type::SVCB);
        wr16(out + at + 4, rclass::IN);
        wr32(out + at + 6, ddr_ttl);
        wr16(out + at + 10, static_cast<uint16_t>(rd.size()));
        std::memcpy(out + at + 12, rd.data(), rd.size());
        at += 12 + rd.size();
        ++count;
    }
    wr16(out + 6, count);
    wr16(out + 8, 0);
    return finish_answer(q, out, at, cap, tcp, ede::none, {});
}

size_t resolve_role::block_with(const query_view& q, const uint8_t* query, std::string_view text, uint8_t* out,
                                size_t cap, bool tcp) const
{
    // The client's group may say how its blocked names are answered, and the rule's $dnsrewrite before it.
    block_answer ba = m_block;
    if (const std::string& g = m_policy.group(m_group < m_policy.groups() ? m_group : 0).block_answer; !g.empty())
        parse_block_answer(g, ba);
    // An RPZ feed's TCP-only: an empty answer with TC, so the client asks again over TCP, where it is let by.
    if (m_block_rewrite == "tcp-only")
    {
        const size_t n = local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
        if (n > 2)
            out[2] |= 0x02;
        return n;
    }
    // A DROP found after the question was sent upstream has an answer owed to it, so it is refused instead.
    if (m_block_rewrite == "drop")
        ba.what = block_answer::kind::refused;
    else if (!m_block_rewrite.empty())
        parse_block_answer(m_block_rewrite, ba);
    static constexpr uint8_t zeros[16]{};
    switch (ba.what)
    {
        case block_answer::kind::nxdomain:
            return local_answer(q, query, rcode::NXDOMAIN, 0, nullptr, 0, 0, ede::blocked, text, out, cap, tcp);
        case block_answer::kind::nodata:
            return local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::blocked, text, out, cap, tcp);
        case block_answer::kind::refused:
            return local_answer(q, query, rcode::REFUSED, 0, nullptr, 0, 0, ede::blocked, text, out, cap, tcp);
        case block_answer::kind::address:
            if ((q.qtype == type::A && ba.family == AF_INET) || (q.qtype == type::AAAA && ba.family == AF_INET6))
                return local_answer(q, query, rcode::NOERROR, q.qtype, ba.addr, q.qtype == type::A ? 4 : 16,
                                    blocked_ttl, ede::blocked, text, out, cap, tcp);
            return local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::blocked, text, out, cap, tcp);
        case block_answer::kind::null:
        default:
            // 0.0.0.0 and ::, which a client fails to reach at once (Pi-hole's default).
            if (q.qtype == type::A || q.qtype == type::AAAA)
                return local_answer(q, query, rcode::NOERROR, q.qtype, zeros, q.qtype == type::A ? 4 : 16, blocked_ttl,
                                    ede::blocked, text, out, cap, tcp);
            return local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::blocked, text, out, cap, tcp);
    }
}

size_t resolve_role::from_cache(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp,
                                bool stale)
{
    std::memcpy(out, query, q.question_end);
    cache::hit_info info;
    // A client with DO is given the signatures and proofs, which it may check itself.
    size_t n = m_cache.lookup(cache::key{q.name(), q.qtype, rclass::IN, q.do_bit ? cache::key_do : uint8_t(0)}, out,
                              q.question_end, cap, cache::now(), info, stale);
    // The resolver keeps no DO copy of an answer that has none to add, so a DO client is given the plain one, unless
    // it was validated and its own copy, the signatures with it, is what went.
    if (n == 0 && q.do_bit && !info.too_large)
    {
        n = m_cache.lookup(cache::key{q.name(), q.qtype, rclass::IN, 0}, out, q.question_end, cap, cache::now(), info,
                           stale);
        if ((n || info.too_large) && info.status == static_cast<uint8_t>(security::secure))
        {
            n = 0;
            info.too_large = false;
        }
    }
    // Kept, and too large for this buffer: truncated from the cache, so the client asks over TCP and the name is not
    // resolved again for every such question.
    if (n == 0 && info.too_large)
    {
        finish_header(q, out, info.rcode, info.ad);
        wr16(out + 6, 0);
        wr16(out + 8, 0);
        return finish_answer(q, out, q.question_end, cap, tcp, ede::none, {}, true);
    }
    if (n == 0)
        return 0;
    finish_header(q, out, info.rcode, info.ad);
    if (info.prefetch)
        prefetch(q);
    if (info.how == cache::found::stale)
    {
        ++m_c.stale;
        return finish_answer(q, out, n, cap, tcp, info.rcode == rcode::NXDOMAIN ? ede::stale_nxdomain : ede::stale_answer,
                             {});
    }
    return finish_answer(q, out, n, cap, tcp, ede::none, {});
}

void resolve_role::prefetch(const query_view& q)
{
    ++m_c.prefetch;
    m_resolver->resolve(q.name(), q.qtype, [](const resolution&) {}, now_ms());
    arm_timer();
}

void resolve_role::set_client(const sockaddr_storage& peer, std::string_view device)
{
    m_device = device.empty() ? nullptr : m_policy.device(device);
    m_group = m_device ? m_device->group : m_policy.group_of(peer);
    // A device known by its MAC is in that group wherever its address is, unless it named itself (DoT, DoH).
    if (!m_device && !m_macs.empty() && m_policy.has_macs())
    {
        std::string key;
        if (peer.ss_family == AF_INET)
            key.assign(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr), 4);
        else if (peer.ss_family == AF_INET6)
        {
            const auto* a6 = &reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr;
            key = IN6_IS_ADDR_V4MAPPED(a6) ? std::string(reinterpret_cast<const char*>(a6) + 12, 4)
                                           : std::string(reinterpret_cast<const char*>(a6), 16);
        }
        if (const auto it = m_macs.find(key); it != m_macs.end())
            m_group = m_policy.group_of_mac(it->second, m_group);
    }
    m_client = peer;
}

void resolve_role::tap(bool response, const sockaddr_storage& peer, transport via, std::string_view query,
                       std::string_view answer, int64_t asked_ns)
{
    // A group logged with none is not tapped either: dnstap is the query log in another form.
    if (m_group < m_policy.groups() && m_policy.group(m_group).log == log_level::none)
        return;
    const dnstap_writer::proto p = via == transport::tcp   ? dnstap_writer::proto::tcp
                                   : via == transport::dot ? dnstap_writer::proto::dot
                                   : via == transport::doh ? dnstap_writer::proto::doh
                                   : via == transport::doq ? dnstap_writer::proto::doq
                                                           : dnstap_writer::proto::udp;
    const int64_t now = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    m_tap->client(response, peer, p, query, answer, asked_ns, now);
}

bool resolve_role::is_local_name(std::string_view wire)
{
    static constexpr std::string_view local{"\x05local\x00", 7};
    if (wire.size() < local.size() || wire.substr(wire.size() - local.size()) != local)
        return false;
    // On a label's start.
    for (size_t at = 0; at < wire.size() && wire[at];)
    {
        if (wire.size() - at == local.size())
            return at > 0;
        at += 1 + static_cast<uint8_t>(wire[at]);
    }
    return false;
}

void resolve_role::follow_services()
{
    if (!m_owner.get_mdns() || !m_lists_leader)
        return;
    if (!m_mdns)
    {
        char h[256] = {};
        std::string host = ::gethostname(h, sizeof h - 1) == 0 ? std::string(h) : std::string("socketley");
        host = host.substr(0, host.find('.'));
        m_mdns = std::make_unique<socketley::mdns::responder>();
        std::string why;
        if (!m_mdns->start(host, why))
        {
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": --mdns announces nothing: " + why).c_str());
            m_mdns.reset();
            return;
        }
        m_services_stamp = list_stamp{};
    }
    const list_stamp st = stamp_of(dns_feed::services_path());
    if (st == m_services_stamp)
        return;
    m_services_stamp = st;
    // "<runtime> <_type._tcp> <port>" lines, each announced as "<runtime> on <host>".
    char h[256] = {};
    std::string host = ::gethostname(h, sizeof h - 1) == 0 ? std::string(h) : std::string("socketley");
    host = host.substr(0, host.find('.'));
    std::vector<socketley::mdns::service> list;
    std::istringstream in(dns_feed::read_services());
    for (std::string line; std::getline(in, line);)
    {
        std::istringstream w(line);
        socketley::mdns::service s;
        std::string rt;
        unsigned port = 0;
        if (!(w >> rt >> s.type >> port) || port == 0 || port > 65535 || !s.type.starts_with("_"))
            continue;
        s.instance = rt + " on " + host;
        s.port = static_cast<uint16_t>(port);
        list.push_back(std::move(s));
    }
    m_mdns->set_services(std::move(list));
}

void resolve_role::mdns_resolve(const query_view& q, const std::string& kept, const sockaddr_storage& peer,
                                transport via, later_fn later)
{
    std::string key(q.name());
    bytes::append_be16(key, q.qtype);
    mdns_waiter w{q, kept, peer, via, std::move(later), now_ms()};
    if (const auto out = m_mdns_out.find(key); out != m_mdns_out.end())
    {
        if (out->second.size() >= mdns_waiters)
            mdns_answer(w, nullptr);
        else
            out->second.push_back(std::move(w));
        return;
    }
    if (m_mdns_out.size() >= mdns_lookups)
    {
        mdns_answer(w, nullptr);
        return;
    }
    m_mdns_out[key].push_back(std::move(w));
    // One-shot (RFC 6762 5.1), off the loop: it waits up to a second for the link.
    auto recs = std::make_shared<std::vector<socketley::mdns::record>>();
    off_loop(
        [recs, name = std::string(q.name()), qtype = q.qtype](bool&) {
            socketley::mdns::one_shot(name, qtype, 1000, *recs);
            return std::string();
        },
        [this, recs, key](std::string) {
            auto waiting = m_mdns_out.extract(key);
            if (m_stopped || waiting.empty())
                return;
            for (mdns_waiter& x : waiting.mapped())
                mdns_answer(x, recs.get());
        });
}

void resolve_role::mdns_answer(mdns_waiter& w, const std::vector<socketley::mdns::record>* recs)
{
    const query_view& q = w.q;
    const bool tcp = is_stream(w.via);
    std::vector<uint8_t> out(tcp ? max_message : 4096);
    std::memcpy(out.data(), w.kept.data(), q.question_end);
    // No lookup made for it: the link was not asked, so nothing is said of the name.
    finish_header(q, out.data(), !recs ? rcode::SERVFAIL : recs->empty() ? rcode::NXDOMAIN : rcode::NOERROR, false);
    size_t at = q.question_end;
    uint16_t count = 0;
    for (size_t i = 0; recs && i < recs->size(); ++i)
    {
        const auto& r = (*recs)[i];
        const bool same = r.owner == q.name();
        const size_t need = (same ? 2 : r.owner.size()) + 10 + r.rdata.size();
        if (at + need > out.size())
            break;
        if (same)
        {
            wr16(out.data() + at, 0xC00C);
            at += 2;
        }
        else
        {
            std::memcpy(out.data() + at, r.owner.data(), r.owner.size());
            at += r.owner.size();
        }
        wr16(out.data() + at, r.type);
        wr16(out.data() + at + 2, rclass::IN);
        wr32(out.data() + at + 4, r.ttl);
        wr16(out.data() + at + 8, static_cast<uint16_t>(r.rdata.size()));
        std::memcpy(out.data() + at + 10, r.rdata.data(), r.rdata.size());
        at += 10 + r.rdata.size();
        ++count;
    }
    wr16(out.data() + 6, count);
    wr16(out.data() + 8, 0);
    const size_t n = finish_answer(q, out.data(), at, out.size(), tcp, ede::none, {});
    ++(recs ? m_c.mdns : m_c.mdns_busy);
    if (m_log && n >= 4)
        log_line(q, w.peer, w.via, out[3] & 0x0F, recs ? "mdns" : "mdns-busy", now_ms() - w.asked);
    w.later(out.data(), n);
}

void resolve_role::follow_neighbours()
{
    if (!m_policy.has_macs() || m_neigh_busy || now_ms() < m_neigh_next_ms)
        return;
    if (!m_neigh)
    {
        m_neigh = std::make_unique<socketley::netlink::nl_channel>(m_loop, m_handler);
        std::string why;
        if (!m_neigh->open(NETLINK_ROUTE, why))
        {
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the neighbour table cannot be read (" + why +
                      "); clients are known by their addresses alone").c_str());
            m_neigh.reset();
            m_neigh_next_ms = now_ms() + 600 * 1000;
            return;
        }
    }
    m_neigh_busy = true;
    m_macs_next.clear();
    const auto take = [this](const socketley::netlink::header& h) {
        rtnl::neigh_info n;
        if (rtnl::parse_neighbour(h, n) && n.lladdr.size() == 6)
            m_macs_next[std::string(reinterpret_cast<const char*>(n.addr.addr), n.addr.family == AF_INET ? 4 : 16)] =
                n.lladdr;
    };
    m_neigh->ask(rtnl::dump_neighbours(AF_INET), take, [this, take](int, const std::string&) {
        m_neigh->ask(rtnl::dump_neighbours(AF_INET6), take, [this](int, const std::string&) {
            m_macs.swap(m_macs_next);
            m_neigh_busy = false;
            m_neigh_next_ms = now_ms() + 10 * 1000;
        });
    });
}

bool resolve_role::blocked(std::string_view name, char (&why)[160], uint16_t qtype) const
{
    m_block_rewrite.clear();
    const int64_t now_s = wall::now_sec();
    if (m_policy.rules() && m_policy.paused(m_group, now_s))
        return false;
    if (const policy_rule* r = m_policy.rules() ? m_policy.rule_for(name, m_group, now_s) : nullptr)
    {
        if (r->allow)
            return false;
        std::snprintf(why, sizeof why, "blocked by the policy, line %d", r->line);
        m_block_source = -1;
        return true;
    }
    if (!m_filter.attached())
        return false;
    // Who asks, for $dnstype, $client and $ctag.
    filter_context ctx;
    ctx.qtype = qtype;
    ctx.client = m_client.ss_family ? &m_client : nullptr;
    if (m_policy.groups())
        ctx.group = m_policy.group(m_group < m_policy.groups() ? m_group : 0).name;
    if (m_device)
        ctx.device = m_device->name;
    const filter_view::verdict fv = m_filter.check(name, &ctx);
    if (fv.what != filter_view::verdict_kind::blocked)
        return false;
    m_block_rewrite.assign(fv.rewrite);
    const std::string list = fv.list < m_list_names.size() ? m_list_names[fv.list] : std::string("a list");
    std::snprintf(why, sizeof why, "blocked by %s line %u", list.c_str(), fv.line);
    m_block_source = static_cast<int64_t>(fv.list);
    return true;
}

namespace
{

// A list's file or address, or a group's name, as the rest of a stats key: the last path segment, letters, digits,
// '.', '_' and '-' kept and the rest '_', at most 48 bytes -- a key holds no ':' or space, and the label stays short.
std::string blocked_label(std::string_view s)
{
    while (!s.empty() && s.back() == '/')
        s.remove_suffix(1);
    if (const size_t slash = s.rfind('/'); slash != std::string_view::npos)
        s.remove_prefix(slash + 1);
    std::string k;
    for (const char c : s.substr(0, 48))
        k.push_back((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                            c == '-'
                        ? c
                        : '_');
    return k.empty() ? std::string("unnamed") : k;
}

void add_in(std::unordered_map<std::string, uint64_t>& by, std::string key, uint64_t n, size_t cap)
{
    if (n == 0)
        return;
    if (const auto it = by.find(key); it != by.end())
        it->second += n;
    else if (by.size() < cap)
        by.emplace(std::move(key), n);
    else
        by["other"] += n;
}

}   // namespace

void resolve_role::count_blocked()
{
    ++m_c.blocked;
    // Index by index: the last slot is the policy's rule, or the client in no group.
    const size_t lists = m_list_names.size();
    const size_t li = m_block_source < 0 || static_cast<size_t>(m_block_source) >= lists ? lists
                                                                                        : static_cast<size_t>(m_block_source);
    if (m_blocked_list_n.size() < lists + 1)
        m_blocked_list_n.resize(lists + 1);
    ++m_blocked_list_n[li];
    const size_t groups = m_policy.groups();
    const size_t gi = m_group < groups ? m_group : groups;
    if (m_blocked_group_n.size() < groups + 1)
        m_blocked_group_n.resize(groups + 1);
    ++m_blocked_group_n[gi];
}

void resolve_role::fold_blocked_lists(std::unordered_map<std::string, uint64_t>& into) const
{
    for (size_t i = 0; i < m_blocked_list_n.size(); ++i)
        add_in(into, i < m_list_names.size() ? blocked_label(m_list_names[i]) : std::string("policy"),
               m_blocked_list_n[i], max_blocked_keys);
}

void resolve_role::fold_blocked_groups(std::unordered_map<std::string, uint64_t>& into) const
{
    for (size_t i = 0; i < m_blocked_group_n.size(); ++i)
        add_in(into, i < m_policy.groups() ? blocked_label(m_policy.group(i).name) : std::string("default"),
               m_blocked_group_n[i], max_blocked_keys);
}

size_t resolve_role::compose_rewrite(const query_view& q, const uint8_t* query, std::string_view target,
                                     const resolution& r, uint8_t* out, size_t cap, bool tcp) const
{
    std::memcpy(out, query, q.question_end);
    // Made here, so never validated, whatever the target's answer was.
    finish_header(q, out, r.rcode, false);
    size_t n = q.question_end;
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    if (n + 12 + target.size() + r.sections.size() > cap)
        return finish_answer(q, out, n, cap, tcp, ede::none, {}, true);
    wr16(out + n, 0xC00C);
    wr16(out + n + 2, type::CNAME);
    wr16(out + n + 4, rclass::IN);
    wr32(out + n + 6, local_ttl);
    wr16(out + n + 10, static_cast<uint16_t>(target.size()));
    std::memcpy(out + n + 12, target.data(), target.size());
    n += 12 + target.size();
    std::memcpy(out + n, r.sections.data(), r.sections.size());
    n += r.sections.size();
    wr16(out + 6, static_cast<uint16_t>(r.an + 1));
    wr16(out + 8, r.ns);
    return finish_answer(q, out, n, cap, tcp, ede::none, {});
}

resolve_role::outcome resolve_role::serve(const uint8_t* query, size_t len, const sockaddr_storage& peer,
                                          transport via, uint8_t* out, size_t cap, size_t& n, std::string_view device)
{
    query_view q;
    m_how = "-";
    m_via = via;
    m_to = &peer;
    m_route.reset();
    set_client(peer, device);
    outcome o = serve_now(query, len, peer, is_stream(via), out, cap, n, q);
#ifndef SOCKETLEY_NO_LUA
    if (o == outcome::answered && m_owner.lua() && std::string_view(m_how) != "script")
        lua_on_answer(q, peer, query, out, cap, is_stream(via), n, o, m_how, 0);
#endif
    m_to = nullptr;
    if (m_tap)
    {
        // The question now; an answer found later is tapped where it is handed on (resolve()).
        const std::string_view qs(reinterpret_cast<const char*>(query), len);
        const int64_t t = static_cast<int64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        tap(false, peer, via, qs, {}, t);
        if (o == outcome::answered && n > 0)
            tap(true, peer, via, qs, std::string_view(reinterpret_cast<const char*>(out), n), t);
    }
    if (o == outcome::answered && n >= 4 && m_log)
        log_line(q, peer, via, out[3] & 0x0F, m_how, 0);
    else if (o == outcome::dropped && m_log && q.qname_len)
        log_line(q, peer, via, 0, "dropped", 0);
    return o;
}

void resolve_role::log_line(const query_view& q, const sockaddr_storage& peer, transport via, uint8_t rc, const char* how,
                            int64_t ms)
{
    const log_level level = m_policy.group(m_group < m_policy.groups() ? m_group : 0).log;
    if (level == log_level::none)
        return;
    char client[80] = "unix";
    if (peer.ss_family == AF_UNIX && reinterpret_cast<const sockaddr_un&>(peer).sun_path[0])
        std::snprintf(client, sizeof client, "runtime:%.63s", reinterpret_cast<const sockaddr_un&>(peer).sun_path);
    else if (peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(peer).sin_addr, client, sizeof client);
    else if (peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr, client, sizeof client);
    // A group logged by hash: the address under the day's key, the same client the same all day and not after.
    if (level == log_level::hash && peer.ss_family != AF_UNIX)
    {
        const int64_t day = wall::now_sec() / 86400;
        if (!log_key(day))
            return;
        const auto* a = peer.ss_family == AF_INET
                            ? reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr)
                            : reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr);
        const uint64_t h = siphash24(sip_key{m_log_k0, m_log_k1}, std::string_view(a, peer.ss_family == AF_INET ? 4 : 16));
        std::snprintf(client, sizeof client, "h:%016llx", static_cast<unsigned long long>(h));
    }
    static constexpr const char* rcodes[16] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "6",
                                               "7", "8", "9", "10", "11", "12", "13", "14", "15"};
    // The name as text without allocating: labels joined by dots into a buffer of a name's longest text.
    char name[4 * max_name + 2];
    size_t at = 0;
    for (size_t i = 0; i < q.qname_len && q.qname[i] && at + 4 * 63 + 2 < sizeof name; i += 1 + q.qname[i])
    {
        for (size_t k = 1; k <= q.qname[i] && i + k < q.qname_len; ++k)
        {
            const uint8_t c = q.qname[i + k];
            if (c > 0x20 && c < 0x7F && c != '.' && c != '\\' && c != '"')
                name[at++] = static_cast<char>(c);
            else
                at += static_cast<size_t>(std::snprintf(name + at, 5, "\\%03u", c));
        }
        name[at++] = '.';
    }
    if (at == 0)
        name[at++] = '.';
    name[at] = 0;
    char line[1400];
    int len = std::snprintf(line, sizeof line, "client=%s proto=%s q=%s t=%u rc=%s st=%s ms=%lld", client,
                            transport_name(via), name, q.qtype, rcodes[rc & 15], how, static_cast<long long>(ms));
    if (m_device && len > 0 && static_cast<size_t>(len) < sizeof line)
        len += std::snprintf(line + len, sizeof line - static_cast<size_t>(len), " device=%.64s", m_device->name.c_str());
    if (len > 0)
        m_log->add(wall::now_ms_coarse(), std::string_view(line, std::min<size_t>(static_cast<size_t>(len), sizeof line - 1)));
    if (m_log && m_log->counted().lines % 512 == 0)
        m_log->flush(wall::now_ms_coarse());
}

void resolve_role::flush_log()
{
    if (m_log)
        m_log->flush(wall::now_ms_coarse());
}

resolve_role::outcome resolve_role::serve_now(const uint8_t* query, size_t len, const sockaddr_storage& peer, bool tcp,
                                              uint8_t* out, size_t cap, size_t& n, query_view& q)
{
    const query_verdict v = read_query(query, len, q);
    if (v == query_verdict::drop)
        return outcome::dropped;
    ++m_c.queries;
    if (v != query_verdict::ok)
    {
        m_how = "error";
        // A refusal with the header and, where it was read, the question.
        const size_t keep = q.question_end ? q.question_end : header_len;
        std::memcpy(out, query, keep);
        q.question_end = keep;
        finish_header(q, out, v == query_verdict::notimp ? rcode::NOTIMP : rcode::FORMERR, false);
        if (keep == header_len)
            wr16(out + 4, 0);
        wr16(out + 6, 0);
        wr16(out + 8, 0);
        wr16(out + 10, 0);
        if (v == query_verdict::badvers)
        {
            // BADVERS is 16: 0 in the header, 1 in the OPT's upper bits (RFC 6891 6.1.3).
            out[3] = static_cast<uint8_t>(out[3] & 0xF0);
            writer w(out, cap);
            w.resume(keep);
            opt_out o;
            o.ext_rcode = 1;
            n = write_opt(w, o) ? w.size() : keep;
        }
        else
            n = keep;
        return outcome::answered;
    }
    if (q.qclass != rclass::IN)
    {
        m_how = "refused";
        n = local_answer(q, query, rcode::REFUSED, 0, nullptr, 0, 0, ede::not_supported, {}, out, cap, tcp);
        ++m_c.refused;
        return outcome::answered;
    }
    if (m_rate > 0 && peer.ss_family != AF_UNIX && !m_rates.take(client_key::of(peer), m_rate, m_rate, now_ms()))
    {
        ++m_c.rate_limited;
        m_how = "limited";
        // Over UDP the surplus is dropped, since an answer to a forged source is what a limit stops; over TCP a
        // silent drop would leave the client hanging, so it is told.
        if (!tcp)
            return outcome::dropped;
        n = local_answer(q, query, rcode::REFUSED, 0, nullptr, 0, 0, ede::prohibited, "rate limited", out, cap, tcp);
        return outcome::answered;
    }
#ifndef SOCKETLEY_NO_LUA
    // The script first, which may answer, block, refuse or drop the question in the runtime's place.
    if (outcome lo = outcome::miss; m_owner.lua() && lua_on_query(q, peer, query, out, cap, tcp, n, lo))
    {
        if (lo == outcome::answered)
            ++m_c.local;
        return lo;
    }
#endif
    // The names the policy holds, answered from it alone and before the special names, so home.arpa's are its own.
    if (m_policy.records())
    {
        thread_local std::vector<const policy_record*> recs;
        bool held = false;
        m_policy.find(q.name(), q.qtype, m_group, peer, recs, held);
        if (held)
        {
            ++m_c.local;
            m_how = "local";
            n = policy_answer(q, query, recs, out, cap, tcp);
            return outcome::answered;
        }
    }
    m_top_names.add(q.name());
    if (peer.ss_family == AF_INET)
        m_top_clients.add({reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr), 4});
    else if (peer.ss_family == AF_INET6)
        m_top_clients.add({reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr), 16});

    // A .local name is the link's: asked there with --mdns (resolve()), else no such name as below.
    if (m_owner.get_mdns() && is_local_name(q.name()))
    {
        m_how = "mdns";
        ++m_c.misses;
        return outcome::miss;
    }
    // Names answered here and never asked about.
    m_how = "local";
    // The members of this machine's mesh networks, under their network's domain (an .internal one most often, which
    // the special names below would answer as none).
    if (!m_mesh_domains.empty() && mesh_answer(q, query, out, cap, tcp, n))
    {
        ++m_c.local;
        return outcome::answered;
    }
    // An IPv4-only network's group is given no AAAA, so its devices do not try a path they lack.
    if (q.qtype == type::AAAA && m_group < m_policy.groups() && m_policy.group(m_group).aaaa_off)
    {
        ++m_c.local;
        n = local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
        return outcome::answered;
    }
    // RFC 8880: ipv4only.arpa is answered here, its two addresses, and under --dns64 their AAAA, by which a client
    // learns the prefix (RFC 7050).
    if (q.name() == ipv4only_arpa)
    {
        ++m_c.local;
        static constexpr uint8_t well_known[2][4] = {{192, 0, 0, 170}, {192, 0, 0, 171}};
        std::memcpy(out, query, q.question_end);
        finish_header(q, out, rcode::NOERROR, false);
        size_t at = q.question_end;
        uint16_t count = 0;
        for (const auto& a : well_known)
        {
            uint8_t v6[16];
            const bool six = q.qtype == type::AAAA && m_dns64_len;
            if (q.qtype != type::A && !six)
                break;
            if (six)
                dns64_embed(a, v6);
            const uint16_t len = six ? 16 : 4;
            if (at + 12 + len > cap)
                break;
            wr16(out + at, 0xC00C);
            wr16(out + at + 2, six ? type::AAAA : type::A);
            wr16(out + at + 4, rclass::IN);
            wr32(out + at + 6, 86400);
            wr16(out + at + 10, len);
            std::memcpy(out + at + 12, six ? v6 : a, len);
            at += 12 + len;
            ++count;
        }
        wr16(out + 6, count);
        wr16(out + 8, 0);
        n = finish_answer(q, out, at, cap, tcp, ede::none, {});
        return outcome::answered;
    }
    // _dns.<domain> is asked by a client verifying what _dns.resolver.arpa said (RFC 9462 4.2): the same records.
    if (q.qtype == type::SVCB && !m_ddr_name.empty() && q.name() == m_ddr_name)
    {
        ++m_c.local;
        ++m_c.ddr;
        n = ddr_answer(q, query, out, cap, tcp);
        return outcome::answered;
    }
    std::string_view zone;
    // A name the operator forwards is the forwarder's, a home network's reverse zone to its router most of all.
    switch (forwarded(q.name()) ? special_name::none : classify_special(q.name(), &zone))
    {
        case special_name::localhost:
        {
            ++m_c.local;
            static constexpr uint8_t v4[4] = {127, 0, 0, 1};
            static constexpr uint8_t v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
            if (q.qtype == type::A)
                n = local_answer(q, query, rcode::NOERROR, type::A, v4, 4, local_ttl, ede::none, {}, out, cap, tcp);
            else if (q.qtype == type::AAAA)
                n = local_answer(q, query, rcode::NOERROR, type::AAAA, v6, 16, local_ttl, ede::none, {}, out, cap, tcp);
            else
                n = local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
            return outcome::answered;
        }
        case special_name::no_such:
            ++m_c.local;
            // A zone's own apex exists, if empty; every name below it does not.
            n = local_answer(q, query, q.name() == zone ? rcode::NOERROR : rcode::NXDOMAIN, 0, nullptr, 0, 0,
                             ede::none, {}, out, cap, tcp);
            return outcome::answered;
        case special_name::resolver:
            ++m_c.local;
            // _dns.resolver.arpa's SVCB names this resolver's encrypted transports; the rest of the zone is empty.
            if (q.qtype == type::SVCB && q.name() == resolver_arpa_dns && !m_ddr.empty())
            {
                ++m_c.ddr;
                n = ddr_answer(q, query, out, cap, tcp);
            }
            else
                n = local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
            return outcome::answered;
        case special_name::none:
            break;
    }
    // Mozilla's signal that this network filters, so Firefox does not turn DNS over HTTPS on by itself.
    if ((m_filter.attached() || m_policy.rules()) && q.name() == use_application_dns)
    {
        ++m_c.local;
        n = local_answer(q, query, rcode::NXDOMAIN, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
        return outcome::answered;
    }
    if (char why[160]; (blocked(q.name(), why, q.qtype) || client_blocked(peer, q.qtype, why)) &&
                       !(tcp && m_block_rewrite == "tcp-only"))
    {
        count_blocked();
        m_how = "blocked";
        m_top_blocked.add(q.name());
        // An RPZ feed's DROP: no answer at all, as the client would see a server that is not there.
        if (m_block_rewrite == "drop")
        {
            m_how = "dropped";
            return outcome::dropped;
        }
        n = block_with(q, query, why, out, cap, tcp);
        return outcome::answered;
    }
    // ANY is answered here with RFC 8482's one small record, as the authoritative side answers it (dns_answer.cpp):
    // never asked upstream, where it matched no type and its empty NOERROR was kept as the name's ANY.
    if (q.qtype == type::ANY)
    {
        ++m_c.local;
        m_how = "local";
        static constexpr uint8_t rfc8482[9] = {7, 'R', 'F', 'C', '8', '4', '8', '2', 0};
        n = local_answer(q, query, rcode::NOERROR, type::HINFO, rfc8482, sizeof rfc8482, 3789, ede::none, {}, out, cap,
                         tcp);
        return outcome::answered;
    }
    // A name the policy makes an alias of another is the resolver's to answer, for the other.
    if (m_policy.rules() && m_policy.rewrite_for(q.name(), m_group))
    {
        ++m_c.misses;
        return outcome::miss;
    }
    // A group with a forwarder of its own is answered by it alone, never from what others were answered; a name the
    // policy sends with the client's network is that network's; an AAAA question --dns64 may synthesize for is
    // answered from the cache only when it has an AAAA of its own.
    const bool own_answer = group_forward() || !client_subnet(q.name(), peer).empty();
    size_t got = own_answer ? 0 : from_cache(q, query, out, cap, tcp, false);
    if (got && dns64_wanted(q) && (out[3] & 0x0F) == rcode::NOERROR && !has_aaaa(out, got))
        got = 0;
    // RFC 8020: a name whose ancestor is known not to exist does not exist either, and is not asked about.
    if (!got && !group_forward() && nxdomain_above(q))
    {
        ++m_c.nxdomain_cut;
        m_how = "nxdomain-cut";
        n = local_answer(q, query, rcode::NXDOMAIN, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
        return outcome::answered;
    }
    // RFC 8198 for a name not asked before: what a secure zone's validated denials or wildcard already prove is
    // written into the cache from them and read back as a hit, answered with the batch, rather than through a
    // question under way, its waiter and a reply sent by itself (a signed wildcard's every new name went that way).
    if (!got && !own_answer && m_resolver && m_resolver->cache_synthesized(q.name(), q.qtype, now_ms()))
    {
        got = from_cache(q, query, out, cap, tcp, false);
        if (got && dns64_wanted(q) && (out[3] & 0x0F) == rcode::NOERROR && !has_aaaa(out, got))
            got = 0;
    }
    if (got)
    {
        ++m_c.hits;
        m_how = "hit";
        n = got;
        // A chain cached before a list named its target is blocked as the name asked, as on the way in.
        if ((m_filter.attached() || m_policy.rules()) && rd16(out + 6) > 1)
        {
            record_reader rr(out, got);
            record_view r;
            std::string target;
            char why[160];
            while (rr.next(r) && r.section == 0)
                if (r.type == type::CNAME && expand_rdata(out, got, r.type, r.rdata_at, r.rdlen, target) &&
                    blocked(target, why, q.qtype) && !(tcp && m_block_rewrite == "tcp-only"))
                {
                    count_blocked();
                    m_how = "blocked";
                    n = block_with(q, query, why, out, cap, tcp);
                    break;
                }
        }
        if (m_how != std::string_view("blocked") && rebinds(q, out, n))
        {
            m_how = "rebinding";
            n = local_answer(q, query, rcode::NOERROR, 0, nullptr, 0, 0, ede::filtered,
                             "a public name answered with a private address", out, cap, tcp);
        }
        else if (m_how == std::string_view("hit") && sentinel_fails(q, (out[3] & 0x20) != 0))
        {
            m_how = "sentinel";
            n = local_answer(q, query, rcode::SERVFAIL, 0, nullptr, 0, 0, ede::none, {}, out, cap, tcp);
        }
        else if (char why[160]; m_how == std::string_view("hit") && answer_blocked(q, out, n, why))
        {
            count_blocked();
            m_how = "blocked";
            n = block_with(q, query, why, out, cap, tcp);
        }
        return outcome::answered;
    }
    ++m_c.misses;
    return outcome::miss;
}

bool resolve_role::client_blocked(const sockaddr_storage& peer, uint16_t qtype, char (&why)[160])
{
    if (!m_filter.attached() || !m_filter.has_client_ip() || (peer.ss_family != AF_INET && peer.ss_family != AF_INET6))
        return false;
    filter_context ctx;
    ctx.qtype = qtype;
    ctx.client = &peer;
    const filter_view::verdict fv = m_filter.check_client(reinterpret_cast<const sockaddr*>(&peer), &ctx);
    if (fv.what != filter_view::verdict_kind::blocked)
        return false;
    const std::string list = fv.list < m_list_names.size() ? m_list_names[fv.list] : std::string("a list");
    std::snprintf(why, sizeof why, "the client blocked by %s line %u", list.c_str(), fv.line);
    m_block_source = static_cast<int64_t>(fv.list);
    m_block_rewrite.assign(fv.rewrite);
    return true;
}

bool resolve_role::answer_blocked(const query_view& q, const uint8_t* ans, size_t n, char (&why)[160])
{
    if (!m_filter.attached() || n < header_len || (!m_filter.has_answer_ip() && !m_filter.has_ns_triggers()))
        return false;
    filter_context ctx;
    ctx.qtype = q.qtype;
    ctx.client = m_client.ss_family ? &m_client : nullptr;
    const auto say = [&](const filter_view::verdict& fv, const char* what) {
        const std::string list = fv.list < m_list_names.size() ? m_list_names[fv.list] : std::string("a list");
        std::snprintf(why, sizeof why, "%s blocked by %s line %u", what, list.c_str(), fv.line);
        m_block_source = static_cast<int64_t>(fv.list);
        m_block_rewrite.assign(fv.rewrite);
        return true;
    };
    const auto addr_of = [](uint16_t type, const uint8_t* rd, sockaddr_storage& a) {
        a = sockaddr_storage{};
        if (type == type::A)
        {
            auto& v4 = reinterpret_cast<sockaddr_in&>(a);
            v4.sin_family = AF_INET;
            std::memcpy(&v4.sin_addr, rd, 4);
        }
        else
        {
            auto& v6 = reinterpret_cast<sockaddr_in6&>(a);
            v6.sin6_family = AF_INET6;
            std::memcpy(&v6.sin6_addr, rd, 16);
        }
    };
    if (m_filter.has_answer_ip())
    {
        record_reader rr(ans, n);
        record_view r;
        while (rr.next(r) && r.section == 0)
            if ((r.type == type::A && r.rdlen == 4) || (r.type == type::AAAA && r.rdlen == 16))
            {
                sockaddr_storage a;
                addr_of(r.type, rr.rdata(r), a);
                if (const auto fv = m_filter.check_answer_ip(reinterpret_cast<const sockaddr*>(&a), &ctx);
                    fv.what == filter_view::verdict_kind::blocked)
                    return say(fv, "an address of the answer");
            }
    }
    if (!m_filter.has_ns_triggers())
        return false;
    // The closest delegation the cache holds: its NS names in the authority section, their addresses beneath.
    uint8_t buf[4096];
    const std::string_view name = q.name();
    for (size_t at = 0; at < name.size();)
    {
        const std::string_view zone = name.substr(at);
        cache::hit_info info;
        std::memset(buf, 0, header_len);
        const size_t got = m_cache.lookup(cache::key{zone, type::NS, rclass::IN, 0, 0, cache::kind::delegation}, buf,
                                          header_len, sizeof buf, cache::now(), info, true);
        if (got)
        {
            wr16(buf + 6, info.an);
            wr16(buf + 8, info.ns);
            wr16(buf + 10, info.ar);
            record_reader rr(buf, got);
            record_view r;
            while (rr.next(r))
            {
                if (r.type == type::NS)
                {
                    std::string ns;
                    if (expand_rdata(buf, got, r.type, r.rdata_at, r.rdlen, ns))
                        if (const auto fv = m_filter.check_nsdname(ns, &ctx); fv.what == filter_view::verdict_kind::blocked)
                            return say(fv, "a name server of the zone");
                }
                else if ((r.type == type::A && r.rdlen == 4) || (r.type == type::AAAA && r.rdlen == 16))
                {
                    sockaddr_storage a;
                    addr_of(r.type, rr.rdata(r), a);
                    if (const auto fv = m_filter.check_nsip(reinterpret_cast<const sockaddr*>(&a), &ctx);
                        fv.what == filter_view::verdict_kind::blocked)
                        return say(fv, "a name server's address");
                }
            }
            return false;
        }
        if (name[at] == 0)
            break;
        at += 1 + static_cast<uint8_t>(name[at]);
    }
    return false;
}

bool resolve_role::nxdomain_above(const query_view& q)
{
    const std::string_view name = q.name();
    if (name.size() <= 1)
        return false;
    uint8_t scratch[512];
    cache::hit_info info;
    // Not above the zone the name is sent to: a parent's NXDOMAIN does not reach a zone this machine serves.
    const std::string_view fz = m_resolver ? m_resolver->forward_zone(name) : std::string_view();
    // Each ancestor below the root, asked for the types a client asks most and this one's.
    size_t at = 1 + static_cast<uint8_t>(name[0]);
    for (int depth = 0; at < name.size() && name[at] && depth < 8; ++depth)
    {
        const std::string_view up = name.substr(at);
        if (up.size() < fz.size())
            break;
        for (const uint16_t t : {q.qtype, type::A, type::AAAA})
        {
            info = cache::hit_info{};
            std::memcpy(scratch, "\0\0\0\0\0\0\0\0\0\0\0\0", 12);
            if (m_cache.lookup(cache::key{up, t, rclass::IN, 0}, scratch, 12, sizeof scratch, cache::now(), info, false) &&
                info.rcode == rcode::NXDOMAIN)
                return true;
        }
        at += 1 + static_cast<uint8_t>(name[at]);
    }
    return false;
}

bool resolve_role::sentinel_fails(const query_view& q, bool secure) const
{
    // RFC 8509: root-key-sentinel-is-ta-<tag> and root-key-sentinel-not-ta-<tag>, the tag five decimal digits, as the
    // leftmost label of a name that validated.
    if (!secure || !m_resolver)
        return false;
    const std::string_view name = q.name();
    if (name.empty())
        return false;
    const std::string_view label = name.substr(1, static_cast<uint8_t>(name[0]));
    constexpr std::string_view is = "root-key-sentinel-is-ta-", not_ = "root-key-sentinel-not-ta-";
    const bool want_is = label.size() == is.size() + 5 && label.starts_with(is);
    const bool want_not = label.size() == not_.size() + 5 && label.starts_with(not_);
    if (!want_is && !want_not)
        return false;
    const std::string_view digits = label.substr(label.size() - 5);
    unsigned tag = 0;
    if (std::from_chars(digits.data(), digits.data() + 5, tag).ec != std::errc{} || tag > 65535)
        return false;
    bool anchor = false;
    for (const auto& ds : m_resolver->options().anchors)
        if (ds.size() >= 2 && rd16(reinterpret_cast<const uint8_t*>(ds.data())) == tag)
            anchor = true;
    return want_is ? !anchor : anchor;
}

void resolve_role::resolve(const uint8_t* query, size_t len, const sockaddr_storage& peer, transport via,
                           later_fn later, std::string_view device)
{
    query_view q;
    if (read_query(query, len, q) != query_verdict::ok)
        return;
    // The answer tapped as it is handed on, whichever way it was found.
    if (m_tap)
        later = [this, inner = std::move(later), peer, via, whole = std::string(reinterpret_cast<const char*>(query), len),
                 t = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count())](const uint8_t* m, size_t n) {
            if (m_tap && n > 0)
                tap(true, peer, via, whole, std::string_view(reinterpret_cast<const char*>(m), n), t);
            inner(m, n);
        };
    // The question kept for the answer, and the client's view of it.
    std::string kept(reinterpret_cast<const char*>(query), q.question_end);
    // A rewritten name is resolved as its target, for the answer made of both; the script's route before the policy's.
    set_client(peer, device);
    if (m_owner.get_mdns() && is_local_name(q.name()))
    {
        mdns_resolve(q, kept, peer, via, std::move(later));
        return;
    }
#ifndef SOCKETLEY_NO_LUA
    // on_query waits: the question goes on when it returns.
    if (m_script_wait && m_script_wait->id == q.id && m_script_wait->qname == q.name())
    {
        std::shared_ptr<script_wait> w = std::move(m_script_wait->w);
        m_script_wait.reset();
        w->then = [this, whole = std::string(reinterpret_cast<const char*>(query), len), peer, via,
                   later = std::move(later), device = std::string(device)](const std::shared_ptr<script_wait>& self) {
            if (!m_stopped)
                script_resumed(*self, whole, peer, via, later, device);
        };
        if (w->done)
            w->then(w);
        return;
    }
#endif
    std::optional<script_route> route;
    if (m_route && m_route->id == q.id && m_route->qname == q.name())
        route = std::move(m_route);
    m_route.reset();
    const policy_rewrite* rw = m_policy.rules() ? m_policy.rewrite_for(q.name(), m_group) : nullptr;
    std::string target = route && !route->rewrite.empty() ? route->rewrite : rw ? rw->target : std::string();
    // The script's forwarder, else the client's group's: asked alone, its answer kept by nobody (resolver::finish).
    const server* to = route && route->forward ? &*route->forward : group_forward();
    m_resolver->resolve(
        target.empty() ? q.name() : std::string_view(target), q.qtype,
        [this, q, kept = std::move(kept), peer, via, later = std::move(later), asked = now_ms(),
         asked_ns = turn_clock::now_ns(),
         device = std::string(device), target, forwarded = to != nullptr](const resolution& r) {
            if (m_stopped)
                return;
            m_resolve_time.observe(asked_ns, turn_clock::now_ns());
            const bool tcp = is_stream(via);
            // The answer made here is for this client, by this transport, whatever was served in between.
            struct answering
            {
                resolve_role& role;
                answering(resolve_role& r, transport v, const sockaddr_storage* p, std::string_view d) : role(r)
                {
                    role.m_via = v;
                    role.m_to = p;
                    role.set_client(*p, d);
                }
                ~answering() { role.m_to = nullptr; }
            } answering_for{*this, via, &peer, device};
            // The line said once the answer goes, with how long it took.
            const char* how = r.rcode == rcode::SERVFAIL ? "servfail" : forwarded ? "forwarded" : "miss";
            struct logged
            {
                resolve_role& role;
                const query_view& q;
                const sockaddr_storage& peer;
                transport via;
                const char*& how;
                const std::vector<uint8_t>& buf;
                size_t& n;
                int64_t asked;
                ~logged()
                {
                    if (role.m_log && n >= 4)
                        role.log_line(q, peer, via, buf[3] & 0x0F, how, role.now_ms() - asked);
                }
            };
            std::vector<uint8_t> buf(tcp ? max_message : 4096);
            const auto* qb = reinterpret_cast<const uint8_t*>(kept.data());
            size_t out_len = 0;
            const logged said{*this, q, peer, via, how, buf, out_len, asked};
            // The answer handed on, through the script's on_answer first.
            const auto hand_on = [&] {
#ifndef SOCKETLEY_NO_LUA
                outcome lo = outcome::answered;
                if (m_owner.lua())
                    lua_on_answer(q, peer, qb, buf.data(), buf.size(), tcp, out_len, lo, how, now_ms() - asked);
                if (lo == outcome::dropped)
                    out_len = 0;
#endif
                later(buf.data(), out_len);
            };
            // A name the chain led through that a list blocks is blocked as the name asked (CNAME cloaking).
            char why[160];
            if (m_filter.attached() || m_policy.rules())
                for (const std::string& name : r.chain)
                    if (blocked(name, why, q.qtype) && !(tcp && m_block_rewrite == "tcp-only"))
                    {
                        count_blocked();
                        how = "blocked";
                        out_len = block_with(q, qb, why, buf.data(), buf.size(), tcp);
                        hand_on();
                        return;
                    }
            if (!target.empty())
            {
                how = "rewritten";
                out_len = compose_rewrite(q, qb, target, r, buf.data(), buf.size(), tcp);
                hand_on();
                return;
            }
            if (r.rcode == rcode::SERVFAIL)
            {
                ++m_c.servfail;
                // An expired answer is better than none when no server answers (RFC 8767).
                if ((out_len = from_cache(q, qb, buf.data(), buf.size(), tcp, true)) != 0)
                {
                    how = "stale";
                    hand_on();
                    return;
                }
            }
            out_len = compose(q, qb, r, buf.data(), buf.size(), tcp);
            if (sentinel_fails(q, r.ad))
            {
                how = "sentinel";
                out_len = local_answer(q, qb, rcode::SERVFAIL, 0, nullptr, 0, 0, ede::none, {}, buf.data(), buf.size(),
                                       tcp);
            }
            else if (rebinds(q, buf.data(), out_len))
            {
                how = "rebinding";
                out_len = local_answer(q, qb, rcode::NOERROR, 0, nullptr, 0, 0, ede::filtered,
                                       "a public name answered with a private address", buf.data(), buf.size(), tcp);
            }
            else if (char why2[160]; answer_blocked(q, buf.data(), out_len, why2))
            {
                count_blocked();
                how = "blocked";
                out_len = block_with(q, qb, why2, buf.data(), buf.size(), tcp);
            }
            else if (r.rcode == rcode::NOERROR && dns64_wanted(q) && !has_aaaa(buf.data(), out_len))
            {
                // No AAAA of its own: one made of each A under the --dns64 prefix (RFC 6147), handed on from there.
                out_len = 0;
                dns64_synthesize(q, kept, peer, via, later, asked);
                return;
            }
            hand_on();
        },
        now_ms(), to, client_subnet(q.name(), peer));
    arm_timer();
}

void resolve_role::event(std::string_view sub, std::string json) const
{
    if (!m_lists_leader)
        return;
    const std::string topic = "dns/" + std::string(m_owner.get_name()) + "/" + std::string(sub);
    if (!m_owner.send_to_daemon(worker_proto::frame(worker_proto::frame_type::alert_note,
                                                    worker_proto::encode_alert_note(4 /* metrics::notify_events */,
                                                                                    topic, json, {}))))
    {
    }
}

bool resolve_role::dns64_wanted(const query_view& q) const
{
    return m_dns64_len && q.qtype == type::AAAA && !q.cd && !m_policy.dns64_excluded(q.name());
}

bool resolve_role::has_aaaa(const uint8_t* msg, size_t n)
{
    // An AAAA in ::ffff:0:0/96 is none (RFC 6147 5.1.4).
    static constexpr uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    record_reader rr(msg, n);
    record_view r;
    while (rr.next(r) && r.section == 0)
        if (r.type == type::AAAA && r.rdlen == 16 && std::memcmp(rr.rdata(r), mapped, 12) != 0)
            return true;
    return false;
}

void resolve_role::dns64_embed(const uint8_t v4[4], uint8_t out[16]) const
{
    // RFC 6052 2.2: the prefix, the IPv4 address after it, bits 64 to 71 (the u octet) left zero.
    std::memset(out, 0, 16);
    const size_t whole = m_dns64_len / 8;
    std::memcpy(out, m_dns64_prefix, whole);
    size_t pos = whole;
    for (int i = 0; i < 4; ++i)
    {
        if (pos == 8)
            ++pos;
        out[pos++] = v4[i];
    }
}

void resolve_role::dns64_synthesize(const query_view& q, const std::string& kept, const sockaddr_storage& peer,
                                    transport via, later_fn later, int64_t asked)
{
    m_resolver->resolve(
        q.name(), type::A,
        [this, q, kept, peer, via, later = std::move(later), asked](const resolution& ra) {
            if (m_stopped)
                return;
            const bool tcp = is_stream(via);
            const auto* qb = reinterpret_cast<const uint8_t*>(kept.data());
            std::vector<uint8_t> a(tcp ? max_message : 4096);
            const size_t an = ra.rcode == rcode::NOERROR ? compose(q, qb, ra, a.data(), a.size(), tcp) : 0;
            std::vector<uint8_t> out(a.size());
            std::memcpy(out.data(), qb, q.question_end);
            finish_header(q, out.data(), rcode::NOERROR, false);
            writer w(out.data(), out.size());
            w.resume(q.question_end);
            uint16_t count = 0;
            uint32_t least = 600;
            if (an)
            {
                record_reader rr(a.data(), an);
                record_view r;
                std::string data;
                while (rr.next(r) && r.section == 0)
                {
                    if (r.type == type::A && r.rdlen == 4)
                    {
                        uint8_t v6[16];
                        dns64_embed(rr.rdata(r), v6);
                        w.name(r.owner_name());
                        w.put16(type::AAAA);
                        w.put16(rclass::IN);
                        w.put32(r.ttl);
                        w.put16(16);
                        w.put(v6, 16);
                        ++count;
                        least = std::min(least, r.ttl);
                    }
                    else if (r.type == type::CNAME && expand_rdata(a.data(), an, r.type, r.rdata_at, r.rdlen, data))
                    {
                        w.name(r.owner_name());
                        w.put16(type::CNAME);
                        w.put16(rclass::IN);
                        w.put32(r.ttl);
                        const size_t len_at = w.size();
                        w.put16(0);
                        w.name(data, false);
                        w.patch16(len_at, static_cast<uint16_t>(w.size() - len_at - 2));
                        ++count;
                    }
                }
            }
            if (w.overflowed())
                return later(nullptr, 0);
            wr16(out.data() + 6, count);
            wr16(out.data() + 8, 0);
            wr16(out.data() + 10, 0);
            const size_t n = finish_answer(q, out.data(), w.size(), out.size(), tcp, ede::none, {});
            ++m_c.dns64;
            if (m_log && n >= 4)
                log_line(q, peer, via, out[3] & 0x0F, "dns64", now_ms() - asked);
            later(out.data(), n);
        },
        now_ms(), nullptr, client_subnet(q.name(), peer));
    arm_timer();
}

std::string resolve_role::client_subnet(std::string_view qname, const sockaddr_storage& peer) const
{
    // RFC 7871: only for a zone the policy names, only a public client's network, /24 or /56, never the address.
    if (!m_policy.ecs_zone(qname) || !socketley::is_public_address(reinterpret_cast<const sockaddr*>(&peer)))
        return {};
    std::string o;
    if (peer.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr);
        bytes::append_be16(o, 1);
        o += static_cast<char>(24);
        o += '\0';
        o.append(reinterpret_cast<const char*>(a), 3);
    }
    else if (peer.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr);
        bytes::append_be16(o, 2);
        o += static_cast<char>(56);
        o += '\0';
        o.append(reinterpret_cast<const char*>(a), 7);
    }
    return o;
}

// ─── Upstream questions over the ring ───────────────────────────────────────

void resolve_role::arm_timer()
{
    if (m_timer_armed || m_stopped || !m_resolver || m_resolver->busy() == 0)
        return;
    m_timer = io_request{};
    m_timer.owner = m_handler;
    m_timer.type = op_timeout;
    m_timer_armed = m_loop.submit_timeout(&m_timer_ts, &m_timer);
    if (m_timer_armed)
        m_requests[&m_timer] = 0;
}

void resolve_role::follow_mesh()
{
    namespace mesh = socketley::mesh;
    const std::filesystem::path root = socketley_paths::resolve().state_dir / "mesh";
    std::error_code ec;
    std::map<std::string, list_stamp> stamps;
    for (std::filesystem::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec))
        for (const char* f : {"welcome", "netmap", "registry"})
            if (const std::string p = (it->path() / f).string(); std::filesystem::exists(p, ec))
                stamps[p] = stamp_of(p);
    if (stamps == m_mesh_stamps)
        return;
    m_mesh_stamps = std::move(stamps);
    std::vector<ip_block> blocks;
    std::unordered_map<std::string, mesh_name> names;
    std::vector<std::string> domains;
    const auto add = [&](std::string_view label, std::string_view domain_wire, const ip_block& v4, const ip_block& v6) {
        std::string w;
        if (label.empty() || !host_to_wire(label, w))
            return;
        // A label alone is under the network's domain; a name with dots is taken as it is written.
        if (label.find('.') == std::string_view::npos && !domain_wire.empty())
            w = w.substr(0, w.size() - 1) + std::string(domain_wire);
        mesh_name& m = names[w];
        if (v4.family == AF_INET)
            m.v4.push_back({v4.addr[0], v4.addr[1], v4.addr[2], v4.addr[3]});
        if (v6.family == AF_INET6)
        {
            std::array<uint8_t, 16> a{};
            std::memcpy(a.data(), v6.addr, 16);
            m.v6.push_back(a);
        }
    };
    for (const auto& [path, st] : m_mesh_stamps)
    {
        std::string text;
        if (!socketley::read_file(path, text, socketley::read_options{true, size_t(16) << 20, false}))
            continue;
        const std::string dir = std::filesystem::path(path).parent_path().string();
        if (path.ends_with("/welcome"))
        {
            mesh::welcome w;
            if (!mesh::decode(text, w) || w.st != mesh::status::registered)
                continue;
            blocks.push_back(w.prefix4);
            blocks.push_back(w.prefix6);
            // Its own name, under the domain its netmap says.
            std::string nm;
            mesh::netmap m;
            std::string domain;
            if (socketley::read_file(dir + "/netmap", nm, socketley::read_options{true, size_t(16) << 20, false}) &&
                mesh::decode(nm, m) && !m.domain.empty() && host_to_wire(m.domain, domain))
                add(w.name, domain, w.v4, w.v6);
        }
        else if (path.ends_with("/netmap"))
        {
            mesh::netmap m;
            std::string domain;
            if (!mesh::decode(text, m) || m.domain.empty() || !host_to_wire(m.domain, domain))
                continue;
            domains.push_back(domain);
            for (const auto& p : m.peers)
                add(p.name, domain, p.v4, p.v6);
        }
        else
        {
            mesh::registry r;
            std::string why;
            if (!r.parse(text, why))
                continue;
            blocks.push_back(r.prefix4);
            blocks.push_back(r.prefix6);
        }
    }
    std::erase_if(blocks, [](const ip_block& b) { return b.family != AF_INET && b.family != AF_INET6; });
    m_access.mesh_blocks = std::move(blocks);
    m_mesh_names = std::move(names);
    std::sort(domains.begin(), domains.end());
    domains.erase(std::unique(domains.begin(), domains.end()), domains.end());
    m_mesh_domains = std::move(domains);
}

bool resolve_role::mesh_answer(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp, size_t& n)
{
    const auto it = m_mesh_names.find(std::string(q.name()));
    if (it == m_mesh_names.end())
    {
        // Under a mesh's domain and no member's: no such name; elsewhere not the mesh's to say.
        for (const auto& d : m_mesh_domains)
            if (is_subdomain(q.name(), d))
            {
                n = local_answer(q, query, q.name() == d ? rcode::NOERROR : rcode::NXDOMAIN, 0, nullptr, 0, 0,
                                 ede::none, {}, out, cap, tcp);
                return true;
            }
        return false;
    }
    // Every address of the type asked, after the question, as a member's TTL of 600 s says (mesh_P85).
    std::memcpy(out, query, q.question_end);
    finish_header(q, out, rcode::NOERROR, false);
    size_t at = q.question_end;
    uint16_t count = 0;
    const auto put = [&](uint16_t t, const uint8_t* rd, uint16_t len) {
        if (at + 12 + len > cap)
            return;
        wr16(out + at, 0xC00C);
        wr16(out + at + 2, t);
        wr16(out + at + 4, rclass::IN);
        wr32(out + at + 6, 600);
        wr16(out + at + 10, len);
        std::memcpy(out + at + 12, rd, len);
        at += 12 + len;
        ++count;
    };
    if (q.qtype == type::A)
        for (const auto& a : it->second.v4)
            put(type::A, a.data(), 4);
    if (q.qtype == type::AAAA)
        for (const auto& a : it->second.v6)
            put(type::AAAA, a.data(), 16);
    wr16(out + 6, count);
    wr16(out + 8, 0);
    n = finish_answer(q, out, at, cap, tcp, ede::none, {});
    return true;
}

const server* resolve_role::group_forward() const
{
    return m_group < m_group_forward.size() && m_group_forward[m_group] ? &*m_group_forward[m_group] : nullptr;
}

bool resolve_role::rebinds(const query_view& q, const uint8_t* ans, size_t n)
{
    if (n == 0 || m_group >= m_policy.groups() || !m_policy.group(m_group).rebinding_block)
        return false;
    // The machine's zones, a zone --forward sends elsewhere, and the policy's private names may answer privately.
    if (forwarded(q.name()) || m_policy.private_ok(q.name()))
        return false;
    record_reader rr(ans, n);
    record_view r;
    while (rr.next(r) && r.section == 0)
    {
        sockaddr_storage a{};
        if (r.type == type::A && r.rdlen == 4)
        {
            auto& v4 = reinterpret_cast<sockaddr_in&>(a);
            v4.sin_family = AF_INET;
            std::memcpy(&v4.sin_addr, rr.rdata(r), 4);
        }
        else if (r.type == type::AAAA && r.rdlen == 16)
        {
            auto& v6 = reinterpret_cast<sockaddr_in6&>(a);
            v6.sin6_family = AF_INET6;
            std::memcpy(&v6.sin6_addr, rr.rdata(r), 16);
        }
        else
            continue;
        if (!socketley::is_public_address(reinterpret_cast<const sockaddr*>(&a)))
        {
            ++m_c.rebinding;
            return true;
        }
    }
    return false;
}

bool resolve_role::forwarded(std::string_view name) const
{
    if (!m_resolver)
        return false;
    for (const forward_rule& f : m_resolver->options().forwards)
        if (f.zone.size() > 1 && is_subdomain(name, f.zone))
            return true;
    return false;
}

// The pool of kept connections: tls://, https://, plain TCP (RFC 7766, kept and pipelined), and RFC 9539's DoT to
// authoritative servers.
upstream_pool& resolve_role::pool()
{
    if (!m_up)
        m_up = std::make_unique<upstream_pool>(m_loop, m_handler, [this](uint64_t t, std::string_view msg) {
            if (m_stopped)
                return;
            // A probe's answer: only that the session answered counts; the question had its own over port 53.
            if (const auto p = m_dot_probes.find(t); p != m_dot_probes.end())
            {
                const sockaddr_storage asked = p->second.asked;
                m_dot_probes.erase(p);
                m_resolver->dot_probed(asked, false, !msg.empty(), now_ms());
                return;
            }
            if (const auto it = m_tls_sent_ns.find(t); it != m_tls_sent_ns.end())
            {
                if (!msg.empty())
                    m_upstream_rtt.observe(it->second, turn_clock::now_ns());
                m_tls_sent_ns.erase(it);
            }
            if (msg.empty())
            {
                ++m_c.upstream_failed;
                m_resolver->failed(t, now_ms());
            }
            else
                m_resolver->answer(t, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), now_ms());
            arm_timer();
        });
    return *m_up;
}

bool resolve_role::probe_dot(const server& to, const sockaddr_storage& asked, const uint8_t* query, size_t len)
{
    // A bound on probes out at once, so a burst of new servers opens no more sessions than this.
    if (m_stopped || m_dot_probes.size() >= 64)
        return false;
    const uint64_t ticket = (uint64_t{1} << 63) | m_next_probe++;
    const bool quic = to.kind == upstream_kind::quic;
    if (quic ? !doq().send(ticket, to.addr, to.len, to.name, query, len, true) : !pool().send(ticket, to, query, len))
        return false;
    m_dot_probes.emplace(ticket, dot_probe{asked, now_ms(), quic});
    arm_timer();
    return true;
}

void resolve_role::expire_probes()
{
    // A probe with no session after ten seconds (a port 853 that drops rather than refuses): failed, and damped.
    const int64_t now = now_ms();
    std::vector<uint64_t> gone;
    for (const auto& [t, p] : m_dot_probes)
        if (now - p.sent_ms > 10000)
            gone.push_back(t);
    for (const uint64_t t : gone)
    {
        const dot_probe p = m_dot_probes[t];
        m_dot_probes.erase(t);
        if (p.quic && m_doq_up)
            m_doq_up->cancel(t);
        else if (!p.quic && m_up)
            m_up->cancel(t);
        m_resolver->dot_probed(p.asked, p.quic, false, now);
    }
}

bool resolve_role::send(uint64_t ticket, const server& to, const uint8_t* query, size_t len, bool tcp)
{
    if (m_stopped)
        return false;
    if (m_root_zone && root_answer(ticket, to, query, len, tcp))
        return true;
    if (to.kind == upstream_kind::quic || to.kind == upstream_kind::h3)
    {
        const char* ca = settings::text("SOCKETLEY_DNS_UPSTREAM_CA");
        bool sent = false;
        if (to.kind == upstream_kind::quic)
            sent = doq().send(ticket, to.addr, to.len, to.name, query, len, to.unauthenticated);
        else
        {
            if (!m_h3_up)
                m_h3_up = std::make_unique<socketley::h3::client>(
                    m_loop, m_handler,
                    [this](uint64_t t, int status, std::string body) {
                        quic_answer(t, status == 200 ? std::string_view(body) : std::string_view{});
                    },
                    ca ? ca : "");
            sent = m_h3_up->post(ticket, to.addr, to.len, to.name, to.path, "application/dns-message",
                                 std::string(reinterpret_cast<const char*>(query), len));
        }
        if (!sent)
            return false;
        ++m_c.upstream_sent;
        m_tls_sent_ns[ticket] = turn_clock::now_ns();
        arm_timer();
        return true;
    }
    if (to.kind != upstream_kind::plain)
    {
        pool();
        if (!m_up->send(ticket, to, query, len))
            return false;
        m_tls_sent_ns[ticket] = turn_clock::now_ns();
        ++m_c.upstream_sent;
        arm_timer();
        return true;
    }
    if (m_trace)
        if (query_view qv; read_query(query, len, qv) == query_verdict::ok)
        {
            char at[INET6_ADDRSTRLEN] = "?";
            if (to.addr.ss_family == AF_INET)
                ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(to.addr).sin_addr, at, sizeof at);
            else if (to.addr.ss_family == AF_INET6)
                ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(to.addr).sin6_addr, at, sizeof at);
            m_trace->push_back("asked " + std::string(at) + " for " + to_text(qv.name()) + " " + type_text(qv.qtype) +
                               (tcp ? " over TCP" : ""));
        }
    if (tcp)
    {
        // Over TCP, on the server's kept connection: one handshake for every truncated answer it gives, not one each.
        if (!pool().send(ticket, to, query, len))
            return false;
        m_tls_sent_ns[ticket] = turn_clock::now_ns();
        ++m_c.upstream_sent;
        arm_timer();
        return true;
    }
    auto x = std::make_unique_for_overwrite<exchange>();
    x->ticket = ticket;
    x->sent_ns = turn_clock::now_ns();
    x->tcp = tcp;
    x->qid = len >= 2 ? rd16(query) : 0;
    x->fd = ::socket(to.addr.ss_family, (tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (x->fd < 0)
        return false;
    x->req.owner = m_handler;
    x->req.fd = x->fd;
    bool armed = false;
    if (!tcp)
    {
        // Connected, so the kernel lets in only that server's datagrams, to a port it drew (RFC 5452).
        if (::connect(x->fd, reinterpret_cast<const sockaddr*>(&to.addr), to.len) != 0 ||
            (::send(x->fd, query, len, MSG_DONTWAIT) < 0 && errno != EAGAIN))
        {
            ::close(x->fd);
            return false;
        }
        x->iov.iov_base = x->buf;
        x->iov.iov_len = sizeof x->buf;
        x->msg.msg_iov = &x->iov;
        x->msg.msg_iovlen = 1;
        x->req.type = op_recvmsg;
        armed = m_loop.submit_recvmsg(x->fd, &x->msg, &x->req);
    }
    else
    {
        x->out.resize(2);
        wr16(reinterpret_cast<uint8_t*>(x->out.data()), static_cast<uint16_t>(len));
        x->out.append(reinterpret_cast<const char*>(query), len);
        x->in.resize(2 + max_message);
        if (::connect(x->fd, reinterpret_cast<const sockaddr*>(&to.addr), to.len) != 0 && errno != EINPROGRESS)
        {
            ::close(x->fd);
            return false;
        }
        x->req.type = op_poll;
        armed = m_loop.submit_poll_add(x->fd, POLLOUT, &x->req);
    }
    if (!armed)
    {
        ::close(x->fd);
        return false;
    }
    ++m_c.upstream_sent;
    m_requests[&x->req] = ticket;
    m_exchanges.emplace(ticket, std::move(x));
    arm_timer();
    return true;
}

doq_client& resolve_role::doq()
{
    if (!m_doq_up)
    {
        const char* ca = settings::text("SOCKETLEY_DNS_UPSTREAM_CA");
        m_doq_up = std::make_unique<doq_client>(m_loop, m_handler,
                                                [this](uint64_t t, std::string_view m) { quic_answer(t, m); },
                                                ca ? ca : "");
    }
    return *m_doq_up;
}

void resolve_role::quic_answer(uint64_t ticket, std::string_view msg)
{
    if (m_stopped)
        return;
    // An RFC 9539 probe over DoQ: only that the session answered counts.
    if (const auto p = m_dot_probes.find(ticket); p != m_dot_probes.end())
    {
        const sockaddr_storage asked = p->second.asked;
        m_dot_probes.erase(p);
        m_resolver->dot_probed(asked, true, !msg.empty(), now_ms());
        return;
    }
    if (const auto it = m_tls_sent_ns.find(ticket); it != m_tls_sent_ns.end())
    {
        if (!msg.empty())
            m_upstream_rtt.observe(it->second, turn_clock::now_ns());
        m_tls_sent_ns.erase(it);
    }
    if (msg.empty())
    {
        ++m_c.upstream_failed;
        m_resolver->failed(ticket, now_ms());
    }
    else
        m_resolver->answer(ticket, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), now_ms());
    arm_timer();
}

void resolve_role::cancel(uint64_t ticket)
{
    std::erase_if(m_root_answers, [&](const auto& a) { return a.first == ticket; });
    if (m_up)
        m_up->cancel(ticket);
    if (m_doq_up)
        m_doq_up->cancel(ticket);
    if (m_h3_up)
        m_h3_up->cancel(ticket);
    m_tls_sent_ns.erase(ticket);
    const auto it = m_exchanges.find(ticket);
    if (it == m_exchanges.end() || it->second->cancelled)
        return;
    it->second->cancelled = true;
    if (!m_loop.submit_cancel_request(&it->second->req)) {}
}

void resolve_role::finish_exchange(exchange& x, int res)
{
    const uint64_t ticket = x.ticket;
    m_requests.erase(&x.req);
    m_loop.close_fd(x.fd);
    x.fd = -1;
    const bool cancelled = x.cancelled;
    // What the resolver is handed is copied out first, since what it does next may send and receive again.
    std::string answer;
    if (!cancelled && res > 0)
        answer.assign(reinterpret_cast<const char*>(x.tcp ? x.in.data() + 2 : x.buf), static_cast<size_t>(res));
    const uint64_t sent = x.sent_ns;
    m_exchanges.erase(ticket);
    if (cancelled || m_stopped)
        return;
    if (!answer.empty())
        m_upstream_rtt.observe(sent, turn_clock::now_ns());
    if (!answer.empty())
        m_resolver->answer(ticket, reinterpret_cast<const uint8_t*>(answer.data()), answer.size(), now_ms());
    else
    {
        ++m_c.upstream_failed;
        m_resolver->failed(ticket, now_ms());
    }
    arm_timer();
}

bool resolve_role::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (m_log && m_log->on_cqe(cqe, req->type))
        return true;
    if (m_neigh && m_neigh->on_cqe(req, cqe))
        return true;
    if (m_up && m_up->on_cqe(req, cqe))
        return true;
    if (m_doq_up && m_doq_up->owns(req))
    {
        m_doq_up->completion(req, cqe->res);
        return true;
    }
    if (m_h3_up && m_h3_up->owns(req))
    {
        m_h3_up->completion(req, cqe->res);
        return true;
    }
    const auto r = m_requests.find(req);
    if (r == m_requests.end())
        return false;
    if (req == &m_box_req)
    {
        m_requests.erase(r);
        mailbox_done(cqe->res);
        return true;
    }
    if (req == &m_timer)
    {
        m_requests.erase(r);
        m_timer_armed = false;
        if (!m_stopped)
        {
            m_resolver->tick(now_ms());
            arm_timer();
        }
        return true;
    }
    const auto it = m_exchanges.find(r->second);
    if (it == m_exchanges.end())
    {
        m_requests.erase(r);
        return true;
    }
    exchange& x = *it->second;
    const int res = cqe->res;
    if (x.cancelled || m_stopped || !x.tcp)
    {
        // A datagram that is no answer under this question's ID is what a forger who found the port sends: passed
        // over and the socket read again, so it cannot end the question while the real answer is on its way.
        if (!x.tcp && !x.cancelled && !m_stopped && res >= 0 &&
            (res < static_cast<int>(header_len) || rd16(x.buf) != x.qid || !(x.buf[2] & 0x80)))
        {
            ++m_c.upstream_strays;
            if (m_loop.submit_recvmsg(x.fd, &x.msg, &x.req))
                return true;
        }
        finish_exchange(x, x.tcp ? -1 : res);
        return true;
    }
    if (!x.connected)
    {
        // The connection made, or refused: SO_ERROR says which.
        int err = 0;
        socklen_t l = sizeof err;
        if (res < 0 || ::getsockopt(x.fd, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err != 0 ||
            ::send(x.fd, x.out.data(), x.out.size(), MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(x.out.size()))
        {
            finish_exchange(x, -1);
            return true;
        }
        x.connected = true;
    }
    else
    {
        if (res <= 0)
        {
            finish_exchange(x, -1);
            return true;
        }
        x.got += static_cast<size_t>(res);
        if (x.got >= 2)
        {
            const size_t want = rd16(x.in.data());
            if (x.got >= 2 + want)
            {
                finish_exchange(x, static_cast<int>(want));
                return true;
            }
        }
    }
    x.req.type = op_read;
    if (!m_loop.submit_read(x.fd, reinterpret_cast<char*>(x.in.data() + x.got), static_cast<uint32_t>(x.in.size() - x.got),
                            &x.req))
        finish_exchange(x, -1);
    return true;
}

quic::counters resolve_role::quic_counted() const
{
    quic::counters q;
    if (m_doq_up)
        q.add(m_doq_up->quic_counted());
    if (m_h3_up)
        q.add(m_h3_up->quic_counted());
    return q;
}

std::string resolve_role::stats_lines() const
{
    std::ostringstream out;
    const auto& rc = m_resolver ? m_resolver->counted() : resolver::counters{};
    out << "resolver_queries:" << m_c.queries << "\n"
        << "cache_hits:" << m_c.hits << "\n"
        << "cache_misses:" << m_c.misses << "\n"
        << "cache_stale:" << m_c.stale << "\n"
        << "cache_prefetch:" << m_c.prefetch << "\n"
        << "cache_bytes:" << m_cache.entries_bytes() << "\n"
        << "local_answers:" << m_c.local << "\n"
        << "ddr_answers:" << m_c.ddr << "\n"
        << "rebinding_withheld:" << m_c.rebinding << "\n"
        << "nxdomain_cut:" << m_c.nxdomain_cut << "\n"
        << "dns64_synthesized:" << m_c.dns64 << "\n"
        << "mdns_answers:" << m_c.mdns << "\n"
        << "mdns_busy:" << m_c.mdns_busy << "\n"
        << "mdns_questions:" << (m_mdns ? m_mdns->counted().questions.load() : 0) << "\n"
        << "mdns_announcements:" << (m_mdns ? m_mdns->counted().announcements.load() : 0) << "\n"
        << "mdns_refused_ttl:" << (m_mdns ? m_mdns->counted().refused_ttl.load() : 0) << "\n"
        << "dnstap_frames:" << (m_tap ? m_tap->counted().frames.load() : 0) << "\n"
        << "dnstap_dropped:" << (m_tap ? m_tap->counted().dropped.load() : 0) << "\n"
        << "local_root_answers:" << m_c.local_root << "\n"
        << "local_root_transfers:" << m_c.root_transfers << "\n"
        << "local_root_serial:" << (m_root_zone ? m_root_zone->serial : 0) << "\n"
        << "blocked:" << m_c.blocked << "\n"
        << "rate_limited:" << m_c.rate_limited << "\n"
        << "resolver_servfail:" << m_c.servfail << "\n"
        << "upstream_queries:" << rc.queries << "\n"
        << "upstream_failed:" << m_c.upstream_failed << "\n"
        << "upstream_strays:" << m_c.upstream_strays << "\n"
        << "upstream_timeouts:" << rc.timeouts << "\n"
        << "upstream_tcp:" << rc.tcp << "\n"
        << "upstream_tcp_connects:" << (m_up ? m_up->counted().tcp_connects : 0) << "\n"
        << "upstream_mismatched:" << rc.mismatched << "\n"
        << "upstream_dot_sent:" << (m_up ? m_up->counted().dot_sent : 0) << "\n"
        << "upstream_doh_sent:" << (m_up ? m_up->counted().doh_sent : 0) << "\n"
        << "upstream_doq_sent:" << (m_doq_up ? m_doq_up->counted().sent : 0) << "\n"
        << "upstream_doq_links:" << (m_doq_up ? m_doq_up->links() : 0) << "\n"
        << "upstream_h3_sent:" << (m_h3_up ? m_h3_up->counted().sent : 0) << "\n"
        << "upstream_quic_connects:" << (m_doq_up ? m_doq_up->counted().connects : 0) + (m_h3_up ? m_h3_up->counted().connects : 0) << "\n"
        << "upstream_tls_connects:" << (m_up ? m_up->counted().connects : 0) << "\n"
        << "upstream_tls_failed:" << (m_up ? m_up->counted().failed : 0) + (m_doq_up ? m_doq_up->counted().failed : 0) +
               (m_h3_up ? m_h3_up->counted().failed : 0) << "\n"
        << "upstream_h2:" << (m_up ? m_up->counted().h2 : 0) << "\n"
        << "upstream_h1:" << (m_up ? m_up->counted().h1 : 0) << "\n"
        << "referrals_followed:" << rc.referrals << "\n"
        << "lame_answers:" << rc.lame << "\n"
        << "lame_skipped:" << rc.lame_skipped << "\n"
        << "zone_waits:" << rc.zone_waits << "\n"
        << "authority_dot_probes:" << rc.dot_probes << "\n"
        << "authority_dot_probe_ok:" << rc.dot_probe_ok << "\n"
        << "authority_dot_queries:" << rc.dot_queries << "\n"
        << "authority_dot_failed:" << rc.dot_failed << "\n"
        << "authority_doq_queries:" << rc.doq_queries << "\n"
        << "upstream_edns_fallback:" << rc.edns_fallback << "\n"
        << "upstream_no_0x20:" << rc.no_case << "\n"
        << "upstream_cookie_bad:" << rc.cookie_bad << "\n"
        << "upstream_badcookie:" << rc.badcookie << "\n"
        << "infra_servers:" << (m_resolver ? m_resolver->infra_servers() : 0) << "\n"
        << "questions_joined:" << rc.joined << "\n"
        << "validated_secure:" << rc.secure << "\n"
        << "validated_insecure:" << rc.insecure << "\n"
        << "validated_bogus:" << rc.bogus << "\n"
        << "validated_bogus_retried:" << rc.bogus_retried << "\n"
        << "referral_ds:" << rc.referral_ds << "\n"
        << "trust_fetches:" << rc.trust_fetches << "\n"
        << "trust_zones:" << (m_resolver ? m_resolver->trust_zones() : 0) << "\n"
        << "synthesized:" << rc.synthesized << "\n"
        << "denial_records:" << (m_resolver ? m_resolver->denial_records() : 0) << "\n"
        << "jobs_busy:" << (m_resolver ? m_resolver->busy() : 0) << "\n"
        << "jobs_refused:" << rc.refused_busy << "\n"
        << "list_rules:" << m_filter.rules() << "\n"
        << "snapshot_loaded:" << m_c.snapshot_loaded << "\n"
        << "list_compiles:" << m_c.list_compiles << "\n"
        << "machine_zones_read:" << m_c.machine_zones_read << "\n"
        << "lua_calls:" << m_c.lua_calls << "\n";
    for (size_t c = 0; c < m_ede.size(); ++c)
        if (m_ede[c])
            out << (c + 1 < m_ede.size() ? "ede_" + std::to_string(c) : std::string("ede_other")) << ":" << m_ede[c] << "\n";
    {
        std::string h;
        m_upstream_rtt.put(h, "upstream_rtt");
        m_resolve_time.put(h, "resolve_latency");
        out << h;
    }
    const auto tops = [&](const char* label, const top_k& t) {
        for (const auto& e : t.top(10))
            out << label << ":" << to_text(e.item) << " " << e.count << "\n";
    };
    tops("top_name", m_top_names);
    tops("top_blocked", m_top_blocked);
    // The root's keys by their RFC 5011 state, for socketley_dns_trust_anchors{state}.
    {
        size_t n[4] = {0, 0, 0, 0};
        for (const auto& k : m_5011)
            ++n[static_cast<uint8_t>(k.st)];
        static constexpr const char* names[] = {"addpend", "valid", "missing", "revoked"};
        for (int i = 0; i < 4; ++i)
            out << "trust_anchors_" << names[i] << ":" << n[i] << "\n";
        out << "nta:" << (m_resolver ? m_resolver->options().nta.size() : 0) << "\n";
    }
    {
        // The counts by index stay until the lists or the policy change, so a copy of the maps takes them.
        auto by_list = m_blocked_by_list;
        auto by_group = m_blocked_by_group;
        fold_blocked_lists(by_list);
        fold_blocked_groups(by_group);
        for (const auto& [k, v] : by_list)
            out << "blocked_list_" << k << ":" << v << "\n";
        for (const auto& [k, v] : by_group)
            out << "blocked_group_" << k << ":" << v << "\n";
    }
    if (m_lists_leader && m_health_since_s)
        out << "healthy:" << (m_healthy ? 1 : 0) << "\n"
            << "health_checks:" << m_c.health_checks << "\n"
            << "health_failed:" << m_c.health_failed << "\n";
    return out.str();
}

}   // namespace socketley::dns
