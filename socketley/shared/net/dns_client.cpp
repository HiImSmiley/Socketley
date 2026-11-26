#include "dns_client.h"
#include "dns_cache_reads.h"
#include "peer_address.h"
#include "../util/settings.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <system_error>
#include <thread>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../dns/wire.h"
#include "../util/random_id.h"
#include "../util/settings.h"

namespace socketley
{

namespace
{

// This process's runtime, at most 63 bytes: the one a worker was made for (name_runtime), else the one an `add`
// runtime is told it is (SOCKETLEY_NAME); empty without either.
std::string& named_runtime()
{
    static std::string name = [] {
        const char* n = settings::text("SOCKETLEY_NAME");
        std::string v = n ? n : "";
        if (v.size() > 63)
            v.resize(63);
        return v;
    }();
    return name;
}

std::string_view runtime_name() { return named_runtime(); }

}   // namespace


namespace
{

// The test aid SOCKETLEY_RESOLV_CONF names another, so a test can point the resolver at a server of its own.
const char* resolv_conf()
{
    const char* e = settings::text("SOCKETLEY_RESOLV_CONF");
    return e && *e ? e : "/etc/resolv.conf";
}
constexpr const char* hosts_file = "/etc/hosts";
// A job nobody asked about again for this long is let go, its sockets with it.
constexpr auto abandoned = std::chrono::seconds(60);

int64_t mtime_of(const char* path)
{
    struct stat st{};
    if (::stat(path, &st) != 0)
        return -1;
    return static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
}

std::string lower_copy(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        c = static_cast<char>(dns::lower(static_cast<uint8_t>(c)));
    return out;
}

}  // namespace

void dns_client::name_runtime(std::string_view name)
{
    named_runtime().assign(name.substr(0, 63));
}

dns_client& dns_client::here()
{
    thread_local dns_client c;
    return c;
}

dns_client::~dns_client()
{
    for (auto& [_, j] : m_jobs)
        close_all(j);
}

void dns_client::refresh()
{
    const auto now = clock::now();
    if (m_checked != clock::time_point{} && now - m_checked < std::chrono::seconds(1))
        return;
    m_checked = now;

    if (const int64_t mt = mtime_of(resolv_conf()); mt != m_conf_mtime)
    {
        m_conf_mtime = mt;
        config c;
        int port = 53;
        std::ifstream f(resolv_conf());
        for (std::string line; std::getline(f, line);)
        {
            std::istringstream words(line.substr(0, line.find_first_of("#;")));
            std::string key;
            if (!(words >> key))
                continue;
            if (key == "nameserver")
            {
                std::string addr;
                endpoint e;
                // At most three, as the resolver library reads; a scope id is the kernel's business here.
                if (words >> addr && c.servers.size() < 3 && literal_endpoint(addr.substr(0, addr.find('%')), 53, e))
                    c.servers.push_back(e);
            }
            else if (key == "search" || key == "domain")
            {
                c.search.clear();
                // "." is the root, which searches nothing.
                for (std::string d; words >> d && c.search.size() < 6;)
                    if (d != ".")
                        c.search.push_back(lower_copy(d.back() == '.' ? d.substr(0, d.size() - 1) : d));
            }
            else if (key == "options")
                for (std::string o; words >> o;)
                {
                    const auto num = [&](std::string_view k, int lo, int hi, int& into)
                    {
                        if (o.rfind(k, 0) == 0)
                            into = std::clamp(std::atoi(o.c_str() + k.size()), lo, hi);
                    };
                    int t = static_cast<int>(c.timeout.count() / 1000);
                    num("ndots:", 0, 15, c.ndots);
                    num("timeout:", 1, 30, t);
                    num("attempts:", 1, 5, c.attempts);
                    // Ours alone, which the resolver library passes over: every nameserver asked on this port.
                    num("port:", 1, 65535, port);
                    c.timeout = std::chrono::milliseconds(t * 1000);
                }
        }
        // No nameserver line is the local one, as the resolver library takes it.
        if (c.servers.empty())
        {
            endpoint e;
            literal_endpoint("127.0.0.1", 53, e);
            c.servers.push_back(e);
        }
        for (endpoint& e : c.servers)
            reinterpret_cast<sockaddr_in*>(&e.addr)->sin_port = htons(static_cast<uint16_t>(port));
        m_cfg = std::move(c);
    }

    // The mailbox of daemon.resolver, a socket a shard: this process asks the one its pid falls on.
    m_mailbox = endpoint{};
    if (const char* box = settings::text("SOCKETLEY_DNS_RESOLVER"))
    {
        int shards = 0;
        struct stat st{};
        while (shards < 64 &&
               ::stat((std::string(box) + "/resolve-" + std::to_string(shards) + ".sock").c_str(), &st) == 0 &&
               S_ISSOCK(st.st_mode))
            ++shards;
        if (shards > 0)
        {
            const std::string path = std::string(box) + "/resolve-" + std::to_string(::getpid() % shards) + ".sock";
            auto& un = reinterpret_cast<sockaddr_un&>(m_mailbox.addr);
            if (path.size() < sizeof un.sun_path)
            {
                un.sun_family = AF_UNIX;
                std::memcpy(un.sun_path, path.c_str(), path.size() + 1);
                m_mailbox.len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
            }
        }
    }

    if (const int64_t mt = mtime_of(hosts_file); mt != m_hosts_mtime)
    {
        m_hosts_mtime = mt;
        m_hosts.clear();
        std::ifstream f(hosts_file);
        for (std::string line; std::getline(f, line);)
        {
            std::istringstream words(line.substr(0, line.find('#')));
            std::string addr, name;
            endpoint e;
            if (!(words >> addr) || !literal_endpoint(addr.substr(0, addr.find('%')), 0, e))
                continue;
            while (words >> name)
                m_hosts[lower_copy(name)].push_back(e);
        }
    }
}

bool dns_client::from_hosts(const std::string& host, int family, std::vector<endpoint>& out) const
{
    std::string key = lower_copy(host);
    if (!key.empty() && key.back() == '.')
        key.pop_back();
    const auto it = m_hosts.find(key);
    if (it == m_hosts.end())
        return false;
    out.clear();
    for (const endpoint& e : it->second)
        if (family == AF_UNSPEC || e.addr.ss_family == family)
            out.push_back(e);
    return !out.empty();
}

dns_client::state dns_client::ask(const std::string& host, int family, std::vector<endpoint>& out, uint32_t* ttl)
{
    endpoint lit;
    if (literal_endpoint(host, 0, lit))
    {
        if (family != AF_UNSPEC && lit.addr.ss_family != family)
            return state::unsure;
        out.assign(1, lit);
        if (ttl)
            *ttl = UINT32_MAX;
        return state::ready;
    }
    refresh();
    if (from_hosts(host, family, out))
    {
        ++m_c.from_hosts;
        if (ttl)
            *ttl = UINT32_MAX;
        return state::ready;
    }

    // Questions no caller came back for are let go once a second, not on every ask.
    const auto now = clock::now();
    if (now - m_swept > std::chrono::seconds(1))
    {
        m_swept = now;
        for (auto it = m_jobs.begin(); it != m_jobs.end();)
            if (now - it->second.sent > abandoned)
            {
                close_all(it->second);
                it = m_jobs.erase(it);
            }
            else
                ++it;
    }

    const std::string key = lower_copy(host) + '\n' + std::to_string(family);
    auto it = m_jobs.find(key);
    if (it == m_jobs.end())
    {
        job j;
        j.family = family;
        std::string n = lower_copy(host);
        const bool absolute = !n.empty() && n.back() == '.';
        if (absolute)
            n.pop_back();
        std::string wire;
        if (!dns::host_to_wire(n, wire))
        {
            ++m_c.unsure;
            return state::unsure;
        }
        const auto dots = std::count(n.begin(), n.end(), '.');
        std::vector<std::string> searched;
        if (!absolute)
            for (const std::string& d : m_cfg.search)
                searched.push_back(n + "." + d);
        // As the resolver library orders them: the name as given first when it has ndots dots, else last.
        if (absolute || dots >= m_cfg.ndots)
            j.names.push_back(n);
        j.names.insert(j.names.end(), searched.begin(), searched.end());
        if (!absolute && dots < m_cfg.ndots)
            j.names.push_back(n);
        if (family != AF_INET6)
            j.qs.push_back(question{dns::type::A, 0, -1, false, false, {}, {}, false});
        if (family != AF_INET)
            j.qs.push_back(question{dns::type::AAAA, 0, -1, false, false, {}, {}, false});
        if (!send(j))
        {
            close_all(j);
            ++m_c.unsure;
            return state::unsure;
        }
        it = m_jobs.emplace(key, std::move(j)).first;
        // Every question answered from daemon.resolver's cache in place: the answer is here now, and given now rather
        // than at the caller's next ask (a script's lookup slept 2 ms for each one).
        if (!std::all_of(it->second.qs.begin(), it->second.qs.end(), [](const question& q) { return q.done; }))
            return state::pending;
        settle(it->second);
    }

    job& j = it->second;
    if (!j.over)
        pump(j);
    if (!j.over)
        return state::pending;
    const state st = j.result;
    if (st == state::ready)
    {
        out = std::move(j.addrs);
        if (ttl)
            *ttl = j.ttl;
        ++m_c.answered;
    }
    else
        ++m_c.unsure;
    close_all(j);
    m_jobs.erase(it);
    return st;
}

namespace
{
dns_client::cache_reader g_cache_reader = nullptr;
}

void dns_client::use_cache_reader(cache_reader r)
{
    g_cache_reader = r;
}

bool dns_client::from_resolver_cache(job& j, question& q, const std::string& wire)
{
    if (!m_mailbox.len || !g_cache_reader || !random_bytes(&q.id, sizeof q.id))
        return false;
    // A page of stack, not a message's 64 KB: an answer larger than this is not found here and is asked of the
    // mailbox, which gives it whole.
    uint8_t msg[4096];
    dns::wr16(msg, q.id);
    msg[2] = 0;
    msg[3] = 0;
    dns::wr16(msg + 4, 1);
    dns::wr16(msg + 6, 0);
    dns::wr16(msg + 8, 0);
    dns::wr16(msg + 10, 0);
    std::memcpy(msg + dns::header_len, wire.data(), wire.size());
    size_t qend = dns::header_len + wire.size();
    dns::wr16(msg + qend, q.type);
    dns::wr16(msg + qend + 2, dns::rclass::IN);
    qend += 4;
    uint8_t rc = 0;
    bool ad = false;
    const size_t n = g_cache_reader(wire, q.type, msg, qend, sizeof msg, rc, ad);
    if (n <= qend)
        return false;
    msg[2] = 0x81;
    msg[3] = static_cast<uint8_t>(0x80 | (ad ? 0x20 : 0) | (rc & 0x0F));
    take(j, q, msg, n);
    if (!q.done)
        return false;
    ++m_c.from_cache;
    g_resolver_cache_reads.fetch_add(1, std::memory_order_relaxed);
    return true;
}

dns_client::state dns_client::known(const std::string& host, int family, std::vector<endpoint>& out, uint32_t* ttl)
{
    endpoint lit;
    if (literal_endpoint(host, 0, lit))
    {
        if (family != AF_UNSPEC && lit.addr.ss_family != family)
            return state::unsure;
        out.assign(1, lit);
        if (ttl)
            *ttl = UINT32_MAX;
        return state::ready;
    }
    refresh();
    if (from_hosts(host, family, out))
    {
        ++m_c.from_hosts;
        if (ttl)
            *ttl = UINT32_MAX;
        return state::ready;
    }
    // A name given whole has one candidate; a search list's are ask()'s to try in turn.
    std::string n = lower_copy(host);
    if (!m_mailbox.len || !g_cache_reader || n.size() < 2 || n.back() != '.')
        return state::pending;
    n.pop_back();
    std::string wire;
    if (!dns::host_to_wire(n, wire))
        return state::pending;
    job j;
    j.family = family;
    j.names.push_back(n);
    if (family != AF_INET6)
        j.qs.push_back(question{dns::type::A, 0, -1, false, false, {}, {}, false});
    if (family != AF_INET)
        j.qs.push_back(question{dns::type::AAAA, 0, -1, false, false, {}, {}, false});
    for (question& q : j.qs)
        if (!from_resolver_cache(j, q, wire))
            return state::pending;
    // Every question answered: their addresses, or none (the name's next candidate there is not, so no question).
    settle(j);
    if (!j.over || j.result != state::ready)
        return state::pending;
    out = std::move(j.addrs);
    if (ttl)
        *ttl = j.ttl;
    ++m_c.answered;
    return state::ready;
}

bool dns_client::send(job& j)
{
    std::string wire;
    // A candidate the search list made too long to be a name is passed over.
    while (j.at < j.names.size() && !dns::host_to_wire(j.names[j.at], wire))
        ++j.at;
    // No resolv.conf, as in a bare container, leaves no server to ask, and the modulo below would divide by zero.
    if (j.at >= j.names.size() || (m_cfg.servers.empty() && !m_mailbox.len))
        return false;
    const endpoint& server = m_mailbox.len ? m_mailbox : m_cfg.servers[j.server % m_cfg.servers.size()];
    for (question& q : j.qs)
    {
        if (q.done)
            continue;
        // daemon.resolver's own cache, read in place: an answer there is the one its mailbox would give, without the
        // datagram there and back.
        if (from_resolver_cache(j, q, wire))
            continue;
        if (q.fd >= 0)
            ::close(q.fd);
        q.fd = ::socket(server.addr.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (q.fd < 0)
            return false;
        // A unix datagram socket needs an address of its own for the answer to find: the kernel's autobind.
        if (server.addr.ss_family == AF_UNIX)
        {
            sockaddr_un self{};
            self.sun_family = AF_UNIX;
            if (::bind(q.fd, reinterpret_cast<sockaddr*>(&self), sizeof(sa_family_t)) != 0)
                return false;
        }
        // Connected, so the kernel lets only that server's datagrams in.
        if (::connect(q.fd, reinterpret_cast<const sockaddr*>(&server.addr), server.len) != 0)
            return false;
        // An identifier anyone could guess is what an off-path forger needs, so without the kernel's there is no question.
        if (!random_bytes(&q.id, sizeof q.id))
            return false;
        uint8_t msg[dns::header_len + 260 + 4 + 11 + 4 + 64]{};
        dns::wr16(msg, q.id);
        msg[2] = 0x01;   // recursion desired
        // AD asked of a validating resolver, which says so without the signatures DO would bring (RFC 6840 5.7).
        msg[3] = 0x20;
        dns::wr16(msg + 4, 1);
        // An OPT record, so an answer up to 1232 bytes comes whole over UDP rather than cut at 512 (RFC 6891).
        dns::wr16(msg + 10, 1);
        std::memcpy(msg + dns::header_len, wire.data(), wire.size());
        size_t len = dns::header_len + wire.size();
        dns::wr16(msg + len, q.type);
        dns::wr16(msg + len + 2, dns::rclass::IN);
        len += 4;
        msg[len] = 0;
        dns::wr16(msg + len + 1, dns::type::OPT);
        dns::wr16(msg + len + 3, dns::udp_payload);
        len += 11;
        // To daemon.resolver's mailbox, the name of the runtime asking (an option of the local range, RFC 6891 9),
        // which its query log gives as the client in place of "unix".
        if (server.addr.ss_family == AF_UNIX)
            if (const std::string_view rt = runtime_name(); !rt.empty())
            {
                dns::wr16(msg + len, dns::opt_runtime);
                dns::wr16(msg + len + 2, static_cast<uint16_t>(rt.size()));
                std::memcpy(msg + len + 4, rt.data(), rt.size());
                dns::wr16(msg + len - 2, static_cast<uint16_t>(4 + rt.size()));
                len += 4 + rt.size();
            }
        // One a full socket buffer kept is answered by the deadline as a lost one is.
        if (::send(q.fd, msg, len, MSG_DONTWAIT) < 0 && errno != EAGAIN) {}
        ++m_c.sent;
    }
    j.sent = clock::now();
    ++j.tries;
    return true;
}

void dns_client::pump(job& j)
{
    // As large as any message, since the mailbox never cuts an answer short.
    uint8_t buf[dns::max_message];
    for (question& q : j.qs)
        while (!q.done && !j.over && q.fd >= 0)
        {
            const ssize_t n = ::recv(q.fd, buf, sizeof buf, MSG_DONTWAIT);
            if (n <= 0)
                break;
            take(j, q, buf, static_cast<size_t>(n));
        }
    if (j.over)
        return;
    if (std::all_of(j.qs.begin(), j.qs.end(), [](const question& q) { return q.done; }))
    {
        settle(j);
        return;
    }
    if (clock::now() - j.sent < m_cfg.timeout)
        return;
    ++m_c.timeouts;
    // The next server, round them all `attempts` times, and then the system's resolver is asked instead.
    ++j.server;
    if (j.tries >= m_cfg.attempts * static_cast<int>(m_cfg.servers.size()) || !send(j))
    {
        j.over   = true;
        j.result = state::unsure;
    }
}

void dns_client::take(job& j, question& q, const uint8_t* msg, size_t len)
{
    if (len < dns::header_len || dns::rd16(msg) != q.id || !(msg[2] & 0x80) || ((msg[2] >> 3) & 0x0F) != 0 ||
        dns::rd16(msg + 4) != 1)
        return;
    // Cut short: what it left out could be every address, so the system's resolver, which retries over TCP, asks.
    if (msg[2] & 0x02)
    {
        j.over   = true;
        j.result = state::unsure;
        return;
    }
    uint8_t name[dns::max_name];
    size_t next = 0;
    const size_t nl = dns::read_name(msg, len, dns::header_len, name, next);
    std::string asked;
    if (nl == 0 || next + 4 > len || !dns::host_to_wire(j.names[j.at], asked) ||
        std::string_view(reinterpret_cast<const char*>(name), nl) != asked || dns::rd16(msg + next) != q.type ||
        dns::rd16(msg + next + 2) != dns::rclass::IN)
        return;

    const uint8_t rc = msg[3] & 0x0F;
    q.authentic = (msg[3] & 0x20) != 0;
    if (rc == dns::rcode::NXDOMAIN)
    {
        q.done = q.none = q.nxdomain = true;
        return;
    }
    if (rc != dns::rcode::NOERROR)
    {
        // A server that will not answer is passed over at once rather than at its deadline.
        j.sent = clock::time_point{};
        return;
    }
    std::vector<endpoint> got;
    dns::record_reader rr(msg, len);
    dns::record_view r;
    while (rr.next(r) && r.section == 0)
    {
        // The chain of aliases is the server's to follow; what it ends in is every record of the type asked, and the
        // answer lives as long as the shortest-lived of them all.
        if (r.rclass != dns::rclass::IN || (r.type != q.type && r.type != dns::type::CNAME))
            continue;
        q.ttl = std::min(q.ttl, r.ttl);
        if (r.type != q.type)
            continue;
        const uint8_t* rd = rr.rdata(r);
        const uint32_t ttl = r.ttl;
        endpoint e;
        if (r.type == dns::type::MX && r.rdlen > 2)
        {
            if (std::string ex = rr.name_text(r.rdata_at + 2); !ex.empty())
                q.records.push_back({dns::rd16(rd), std::move(ex), ttl});
        }
        else if (r.type == dns::type::TXT)
            q.records.push_back({0, dns::character_strings(rd, r.rdlen), ttl});
        else if (r.type == dns::type::PTR)
        {
            if (std::string target = rr.name_text(r.rdata_at); !target.empty())
                q.records.push_back({0, std::move(target), ttl});
        }
        else if (r.type == dns::type::TLSA && r.rdlen >= 3)
            q.records.push_back({0, std::string(reinterpret_cast<const char*>(rd), r.rdlen), ttl});
        else if (r.type == dns::type::A && r.rdlen == 4)
        {
            auto* v4 = reinterpret_cast<sockaddr_in*>(&e.addr);
            v4->sin_family = AF_INET;
            std::memcpy(&v4->sin_addr, rd, 4);
            e.len = sizeof(sockaddr_in);
            got.push_back(e);
        }
        else if (r.type == dns::type::AAAA && r.rdlen == 16)
        {
            auto* v6 = reinterpret_cast<sockaddr_in6*>(&e.addr);
            v6->sin6_family = AF_INET6;
            std::memcpy(&v6->sin6_addr, rd, 16);
            e.len = sizeof(sockaddr_in6);
            got.push_back(e);
        }
    }
    q.addrs = std::move(got);
    q.done  = true;
    q.none  = q.addrs.empty() && q.records.empty();
}

dns_client::state dns_client::ask_records(const std::string& name, uint16_t type, std::vector<record>& out,
                                          bool& no_domain, bool* secure)
{
    refresh();
    no_domain = false;
    if (secure)
        *secure = false;
    const auto now = clock::now();
    std::string n = lower_copy(name);
    if (!n.empty() && n.back() == '.')
        n.pop_back();
    const std::string key = n + '\n' + std::to_string(type) + "\nr";
    auto it = m_jobs.find(key);
    if (it == m_jobs.end())
    {
        std::string wire;
        if ((m_cfg.servers.empty() && !m_mailbox.len) || !dns::host_to_wire(n, wire))
        {
            ++m_c.unsure;
            return state::unsure;
        }
        job j;
        j.names.push_back(n);
        j.qs.push_back(question{type, 0, -1, false, false, {}, {}, false});
        if (!send(j))
        {
            close_all(j);
            ++m_c.unsure;
            return state::unsure;
        }
        j.sent = now;
        it = m_jobs.emplace(key, std::move(j)).first;
        // Answered from daemon.resolver's cache in place: given now, as ask() gives an address.
        if (!it->second.qs.front().done)
            return state::pending;
        it->second.over = true;
        it->second.result = state::ready;
    }
    job& j = it->second;
    if (!j.over)
    {
        pump_records(j);
        if (!j.over)
            return state::pending;
    }
    const state st = j.result;
    if (st == state::ready)
    {
        out = std::move(j.qs.front().records);
        // An address is a record too, its text the address, so a caller asks every type the same way.
        for (const endpoint& e : j.qs.front().addrs)
        {
            char buf[INET6_ADDRSTRLEN] = {};
            const void* at = e.addr.ss_family == AF_INET
                                 ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(&e.addr)->sin_addr)
                                 : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(&e.addr)->sin6_addr);
            if (::inet_ntop(e.addr.ss_family, at, buf, sizeof buf))
                out.push_back({0, buf, j.qs.front().ttl});
        }
        no_domain = j.qs.front().nxdomain;
        if (secure)
        {
            // The mailbox, or every nameserver asked on this machine; else the AD bit came across a network anyone
            // may write to.
            bool local = m_mailbox.len > 0 || !m_cfg.servers.empty();
            if (!m_mailbox.len)
                for (const endpoint& e : m_cfg.servers)
                    local = local && is_loopback(e.addr);
            *secure = local && j.qs.front().authentic;
        }
        ++m_c.answered;
    }
    else
        ++m_c.unsure;
    close_all(j);
    m_jobs.erase(it);
    return st;
}

void dns_client::pump_records(job& j)
{
    uint8_t buf[dns::max_message];
    question& q = j.qs.front();
    while (!q.done && !j.over && q.fd >= 0)
    {
        const ssize_t n = ::recv(q.fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n <= 0)
            break;
        take(j, q, buf, static_cast<size_t>(n));
    }
    if (j.over)
        return;
    if (q.done)
    {
        // An answer with no record, or no such name, is as good an answer as one with some.
        j.over = true;
        j.result = state::ready;
        return;
    }
    if (clock::now() - j.sent < m_cfg.timeout)
        return;
    ++m_c.timeouts;
    ++j.server;
    if (j.tries >= m_cfg.attempts * static_cast<int>(m_cfg.servers.size()) || !send(j))
    {
        j.over = true;
        j.result = state::unsure;
    }
}

void dns_client::settle(job& j)
{
    std::vector<endpoint> all;
    uint32_t ttl = UINT32_MAX;
    for (const question& q : j.qs)
    {
        all.insert(all.end(), q.addrs.begin(), q.addrs.end());
        if (!q.addrs.empty())
            ttl = std::min(ttl, q.ttl);
    }
    if (!all.empty())
    {
        j.over   = true;
        j.result = state::ready;
        j.addrs  = std::move(all);
        j.ttl    = ttl;
        return;
    }
    // No address under this candidate: the next, from the first server again.
    ++j.at;
    for (question& q : j.qs)
        q = question{q.type, 0, q.fd, false, false, {}, {}, false};
    j.server = 0;
    j.tries  = 0;
    if (j.at >= j.names.size() || !send(j))
    {
        j.over   = true;
        j.result = state::unsure;
    }
}

void dns_client::close_all(job& j)
{
    for (question& q : j.qs)
        if (q.fd >= 0)
        {
            ::close(q.fd);
            q.fd = -1;
        }
}


std::vector<endpoint> resolve_now(const std::string& host, const char* service, int family,
                                  std::chrono::milliseconds within)
{
    uint16_t port = 0;
    if (service && *service)
    {
        char* end = nullptr;
        const long v = std::strtol(service, &end, 10);
        if (*end != '\0' || v < 0 || v > 65535)
            return {};
        port = static_cast<uint16_t>(v);
    }
    const auto set_port = [port](endpoint& e) {
        if (e.addr.ss_family == AF_INET)
            reinterpret_cast<sockaddr_in*>(&e.addr)->sin_port = htons(port);
        else if (e.addr.ss_family == AF_INET6)
            reinterpret_cast<sockaddr_in6*>(&e.addr)->sin6_port = htons(port);
    };
    const auto until = std::chrono::steady_clock::now() + within;
    std::vector<endpoint> got;
    dns_client::state st;
    while ((st = dns_client::here().ask(host, family, got)) == dns_client::state::pending &&
           std::chrono::steady_clock::now() < until)
        ::usleep(500);
    if (st == dns_client::state::ready)
    {
        for (endpoint& e : got)
            set_port(e);
        return got;
    }
    if (st == dns_client::state::pending)
        return {};
    // What the loop's resolver cannot say, the system's, on a thread left to finish on its own when it is given up
    // on; eight at most wait at once in a process.
    struct answer
    {
        std::mutex mu;
        std::condition_variable cv;
        bool done{false};
        std::vector<endpoint> addrs;
    };
    static std::atomic<int> waiting{0};
    if (waiting.fetch_add(1, std::memory_order_relaxed) >= 8)
    {
        waiting.fetch_sub(1, std::memory_order_relaxed);
        return {};
    }
    auto a = std::make_shared<answer>();
    try
    {
        std::thread([a, host, svc = std::string(service ? service : ""), family] {
            std::vector<endpoint> r = resolve_all(host, svc.empty() ? nullptr : svc.c_str(), family);
            {
                std::lock_guard<std::mutex> lk(a->mu);
                a->addrs = std::move(r);
                a->done = true;
            }
            a->cv.notify_one();
            waiting.fetch_sub(1, std::memory_order_relaxed);
        }).detach();
    }
    catch (const std::system_error&)
    {
        waiting.fetch_sub(1, std::memory_order_relaxed);
        return {};
    }
    std::unique_lock<std::mutex> lk(a->mu);
    if (!a->cv.wait_until(lk, until, [&] { return a->done; }))
        return {};
    for (endpoint& e : a->addrs)
        set_port(e);
    return a->addrs;
}

}  // namespace socketley
