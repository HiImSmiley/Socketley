#include "mdns.h"

#include "../dns/wire.h"
#include "../util/random_id.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace socketley::mdns
{

namespace
{

constexpr uint32_t group_addr = 0xE00000FBu;   // 224.0.0.251
constexpr uint32_t host_ttl = 120, service_ttl = 4500;   // RFC 6762 10
constexpr uint16_t cache_flush = 0x8000;
constexpr size_t max_packet = 9000;   // RFC 6762 17
constexpr std::string_view local_wire{"\x05local\x00", 7};
constexpr std::string_view services_wire{"\x09_services\x07_dns-sd\x04_udp\x05local\x00", 30};

int64_t now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void label(std::string& w, std::string_view l)
{
    l = l.substr(0, dns::max_label);
    w.push_back(static_cast<char>(l.size()));
    w.append(l);
}

// "_webdav._tcp" as labels, then .local.
std::string type_wire(std::string_view type)
{
    std::string w;
    for (std::string_view rest = type; !rest.empty();)
    {
        const size_t dot = rest.find('.');
        label(w, rest.substr(0, dot));
        rest = dot == std::string_view::npos ? std::string_view{} : rest.substr(dot + 1);
    }
    return w + std::string(local_wire);
}

std::string lower(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(dns::lower(static_cast<uint8_t>(c)));
    return s;
}

void put_rr(std::string& out, std::string_view owner, uint16_t type, bool unique, uint32_t ttl, std::string_view rdata)
{
    out += owner;
    uint8_t f[10];
    dns::wr16(f, type);
    dns::wr16(f + 2, static_cast<uint16_t>(1 | (unique ? cache_flush : 0)));
    dns::wr32(f + 4, ttl);
    dns::wr16(f + 8, static_cast<uint16_t>(rdata.size()));
    out.append(reinterpret_cast<const char*>(f), sizeof f);
    out += rdata;
}

// The interfaces of the LAN: up, multicast, not loopback, with a private or link-local IPv4 address.
std::vector<std::pair<int, uint32_t>> lan_interfaces()
{
    std::vector<std::pair<int, uint32_t>> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (ifaddrs* i = list; i; i = i->ifa_next)
    {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) ||
            !(i->ifa_flags & IFF_MULTICAST) || (i->ifa_flags & IFF_LOOPBACK))
            continue;
        const uint32_t a = ntohl(reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr);
        const bool lan = (a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE ||
                         (a >> 22) == (100u << 2 | 1);   // 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10
        if (!lan)
            continue;
        const int idx = static_cast<int>(::if_nametoindex(i->ifa_name));
        if (idx > 0)
            out.emplace_back(idx, htonl(a));
    }
    ::freeifaddrs(list);
    return out;
}

bool local_source(uint32_t a)
{
    a = ntohl(a);
    return (a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE || (a >> 22) == (100u << 2 | 1) ||
           (a >> 24) == 127;
}

}   // namespace

bool one_shot(std::string_view name, uint16_t qtype, int timeout_ms, std::vector<record>& out)
{
    out.clear();
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    const int ttl = 255, loop = 1;
    if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl) != 0 ||
        ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop) != 0)
    {
        ::close(fd);
        return false;
    }
    uint16_t id = 0;
    if (!socketley::random_bytes(&id, sizeof id))
        id = 1;
    std::string q(dns::header_len, '\0');
    auto* h = reinterpret_cast<uint8_t*>(q.data());
    dns::wr16(h, id);
    dns::wr16(h + 4, 1);
    q += name;
    uint8_t tail[4];
    dns::wr16(tail, qtype);
    dns::wr16(tail + 2, 1);
    q.append(reinterpret_cast<const char*>(tail), 4);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(group_addr);
    // Out of every LAN interface, since the device may be on any of them.
    bool sent = false;
    for (const auto& [idx, addr] : lan_interfaces())
    {
        ip_mreqn m{};
        m.imr_ifindex = idx;
        m.imr_address.s_addr = addr;
        if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m) == 0 &&
            ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) >= 0)
            sent = true;
    }
    if (!sent && ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) >= 0)
        sent = true;
    const int64_t end = now_ms() + timeout_ms;
    while (sent && out.empty())
    {
        const int64_t left = end - now_ms();
        if (left <= 0)
            break;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(left)) <= 0)
            break;
        uint8_t buf[max_packet];
        sockaddr_in from{};
        socklen_t fl = sizeof from;
        const ssize_t n = ::recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
        // An answer from the link (RFC 6762 6.7: to the asking port, the ID ours), of a responder on it.
        if (n < static_cast<ssize_t>(dns::header_len) || !(buf[2] & 0x80) || ntohs(from.sin_port) != port ||
            !local_source(from.sin_addr.s_addr) || (dns::rd16(buf) != id && dns::rd16(buf) != 0))
            continue;
        take_answer(buf, static_cast<size_t>(n), name, qtype, out);
    }
    ::close(fd);
    return !out.empty();
}

void take_answer(const uint8_t* buf, size_t n, std::string_view name, uint16_t qtype, std::vector<record>& out)
{
    dns::record_reader rr(buf, n);
    dns::record_view r;
    while (rr.next(r))
    {
        if (r.section != 0 || r.owner_name() != name || (qtype != dns::type::ANY && r.type != qtype))
            continue;
        record x;
        x.owner.assign(r.owner_name());
        x.type = r.type;
        x.ttl = std::min<uint32_t>(r.ttl, 10);
        // Data that is not its type's is left out: kept raw, its pointers were read against the client's answer.
        if (!dns::expand_rdata(buf, n, r.type, r.rdata_at, r.rdlen, x.rdata))
            continue;
        out.push_back(std::move(x));
    }
}

responder::~responder()
{
    stop();
}

bool responder::start(std::string host_label, std::string& why)
{
    m_host = lower(std::move(host_label));
    m_ifaces = lan_interfaces();
    if (m_ifaces.empty())
        return why = "no LAN interface to announce on", false;
    m_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
        return why = "no socket for mDNS", false;
    const int on = 1, ttl = 255, loop = 1;
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
    ::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    ::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    ::setsockopt(m_fd, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    ::setsockopt(m_fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof on);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (::bind(m_fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0)
    {
        ::close(m_fd);
        m_fd = -1;
        return why = "port 5353 could not be bound", false;
    }
    bool joined = false;
    for (const auto& [idx, addr] : m_ifaces)
    {
        ip_mreqn m{};
        m.imr_multiaddr.s_addr = htonl(group_addr);
        m.imr_address.s_addr = addr;
        m.imr_ifindex = idx;
        joined = ::setsockopt(m_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) == 0 || joined;
    }
    if (!joined)
    {
        ::close(m_fd);
        m_fd = -1;
        return why = "the mDNS group could not be joined", false;
    }
    m_stop = false;
    m_th = std::thread([this] { run(); });
    return true;
}

void responder::set_services(std::vector<service> s)
{
    std::lock_guard g(m_mu);
    for (const auto& old : m_services)
        if (std::none_of(s.begin(), s.end(), [&](const service& n) {
                return n.instance == old.instance && n.type == old.type && n.port == old.port;
            }))
            m_goodbye.push_back(old);
    for (const auto& n : s)
        if (std::none_of(m_services.begin(), m_services.end(), [&](const service& o) {
                return n.instance == o.instance && n.type == o.type && n.port == o.port;
            }))
            m_announce.push_back(n);
    m_services = std::move(s);
}

void responder::stop()
{
    if (!m_th.joinable())
        return;
    {
        // Goodbyes for everything (TTL 0), sent by the thread before it ends.
        std::lock_guard g(m_mu);
        m_goodbye = m_services;
    }
    m_stop = true;
    m_th.join();
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
}

std::string responder::records_for(std::string_view name, uint16_t qtype, uint32_t ttl, uint16_t& count) const
{
    std::string out;
    const auto want = [&](uint16_t t) { return qtype == t || qtype == dns::type::ANY; };
    std::string host;
    label(host, m_host);
    host += local_wire;
    if (name == host && want(dns::type::A))
        for (const auto& [idx, addr] : m_ifaces)
        {
            put_rr(out, host, dns::type::A, true, ttl ? std::min(ttl, host_ttl) : 0,
                   std::string_view(reinterpret_cast<const char*>(&addr), 4));
            ++count;
        }
    std::lock_guard g(m_mu);
    std::vector<std::string> types;
    for (const auto& s : m_services)
    {
        const std::string tw = type_wire(s.type);
        std::string iw;
        label(iw, s.instance);
        iw += tw;
        if (std::find(types.begin(), types.end(), tw) == types.end())
            types.push_back(tw);
        if (name == tw && want(dns::type::PTR))
        {
            put_rr(out, tw, dns::type::PTR, false, ttl ? std::min(ttl, service_ttl) : 0, iw);
            ++count;
        }
        if (name == lower(iw))
        {
            if (want(dns::type::SRV))
            {
                std::string rd(6, '\0');
                dns::wr16(reinterpret_cast<uint8_t*>(rd.data()) + 4, s.port);
                rd += host;
                put_rr(out, iw, dns::type::SRV, true, ttl ? std::min(ttl, host_ttl) : 0, rd);
                ++count;
            }
            if (want(dns::type::TXT))
            {
                std::string rd;
                for (const auto& t : s.txt)
                    label(rd, t);
                if (rd.empty())
                    rd.push_back('\0');
                put_rr(out, iw, dns::type::TXT, true, ttl ? std::min(ttl, service_ttl) : 0, rd);
                ++count;
            }
        }
    }
    if (name == services_wire && want(dns::type::PTR))
        for (const auto& tw : types)
        {
            put_rr(out, services_wire, dns::type::PTR, false, ttl ? std::min(ttl, service_ttl) : 0, tw);
            ++count;
        }
    return out;
}

void responder::announce(const std::vector<service>& list, uint32_t ttl)
{
    // An unsolicited response: each service's PTR, SRV and TXT, and the host's addresses.
    std::string body;
    uint16_t count = 0;
    std::string host;
    label(host, m_host);
    host += local_wire;
    for (const auto& s : list)
    {
        const std::string tw = type_wire(s.type);
        std::string iw;
        label(iw, s.instance);
        iw += tw;
        put_rr(body, tw, dns::type::PTR, false, ttl, iw);
        std::string rd(6, '\0');
        dns::wr16(reinterpret_cast<uint8_t*>(rd.data()) + 4, s.port);
        rd += host;
        put_rr(body, iw, dns::type::SRV, true, ttl ? host_ttl : 0, rd);
        std::string txt;
        for (const auto& t : s.txt)
            label(txt, t);
        if (txt.empty())
            txt.push_back('\0');
        put_rr(body, iw, dns::type::TXT, true, ttl, txt);
        count += 3;
    }
    if (ttl)
        body += records_for(host, dns::type::A, host_ttl, count);
    if (count == 0)
        return;
    std::string msg(dns::header_len, '\0');
    auto* h = reinterpret_cast<uint8_t*>(msg.data());
    dns::wr16(h + 2, 0x8400);
    dns::wr16(h + 6, count);
    msg += body;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(group_addr);
    for (const auto& [idx, addr] : m_ifaces)
    {
        ip_mreqn m{};
        m.imr_ifindex = idx;
        m.imr_address.s_addr = addr;
        if (::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m) == 0 &&
            ::sendto(m_fd, msg.data(), msg.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) >= 0)
            ++m_c.announcements;
    }
}

void responder::answer(const uint8_t* q, size_t n, const sockaddr_in& from, int ifindex)
{
    bool unicast = false;
    const std::string msg = reply(q, n, ntohs(from.sin_port) != port, unicast);
    if (msg.empty())
        return;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    if (unicast)
        to = from;
    else
    {
        to.sin_port = htons(port);
        to.sin_addr.s_addr = htonl(group_addr);
        for (const auto& [idx, addr] : m_ifaces)
            if (idx == ifindex)
            {
                ip_mreqn m{};
                m.imr_ifindex = idx;
                m.imr_address.s_addr = addr;
                ::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m);
            }
    }
    if (::sendto(m_fd, msg.data(), msg.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) >= 0)
        ++m_c.answers;
}

void responder::set_identity(std::string host_label, std::vector<std::pair<int, uint32_t>> ifaces)
{
    m_host = std::move(host_label);
    m_ifaces = std::move(ifaces);
}

std::string responder::reply(const uint8_t* q, size_t n, bool legacy, bool& unicast)
{
    unicast = legacy;
    if (n < dns::header_len || (q[2] & 0x80) || ((q[2] >> 3) & 0x0F) != 0)
        return {};
    const uint16_t qd = dns::rd16(q + 4);
    size_t at = dns::header_len;
    std::string body;
    uint16_t count = 0;
    std::string questions;
    for (uint16_t i = 0; i < qd; ++i)
    {
        uint8_t nm[dns::max_name];
        size_t next = 0;
        const size_t nl = dns::read_name(q, n, at, nm, next);
        if (nl == 0 || next + 4 > n)
            return {};
        const std::string_view name(reinterpret_cast<const char*>(nm), nl);
        const uint16_t qtype = dns::rd16(q + next), qclass = dns::rd16(q + next + 2);
        unicast = unicast || (qclass & 0x8000);
        ++m_c.questions;
        // A legacy client is answered with TTLs of 10 s and no cache-flush bit (6.7).
        std::string rr = records_for(name, qtype, legacy ? 10 : service_ttl, count);
        if (legacy)
            for (size_t p = 0; p < rr.size();)
            {
                uint8_t own[dns::max_name];
                size_t after = 0;
                if (dns::read_name(reinterpret_cast<const uint8_t*>(rr.data()), rr.size(), p, own, after) == 0 ||
                    after + 10 > rr.size())
                    break;
                auto* f = reinterpret_cast<uint8_t*>(rr.data()) + after;
                dns::wr16(f + 2, 1);
                p = after + 10 + dns::rd16(f + 8);
            }
        body += rr;
        // The question as read, its name whole: a compression pointer copied from the query points elsewhere here.
        if (legacy)
        {
            questions.append(name);
            questions.append(reinterpret_cast<const char*>(q + next), 4);
        }
        at = next + 4;
    }
    if (count == 0)
        return {};
    // The header whole before anything is appended: an append may move the string, and a pointer taken into it before
    // then wrote the flags and the count into freed memory, the reply going out with neither.
    std::string msg(dns::header_len, '\0');
    auto* h = reinterpret_cast<uint8_t*>(msg.data());
    dns::wr16(h + 2, 0x8400);
    dns::wr16(h + 6, count);
    // A legacy query is answered under its ID with its question; a multicast answer carries neither.
    if (legacy)
    {
        dns::wr16(h, dns::rd16(q));
        dns::wr16(h + 4, qd);
        msg += questions;
    }
    msg += body;
    // No more than a packet may hold (RFC 6762 17): a query of many pointers to one long name asks for more.
    if (msg.size() > max_packet)
        return {};
    return msg;
}

void responder::run()
{
    int64_t second_round = 0;
    std::vector<service> again;
    while (true)
    {
        std::vector<service> now, bye;
        {
            std::lock_guard g(m_mu);
            now.swap(m_announce);
            bye.swap(m_goodbye);
        }
        if (!bye.empty())
            announce(bye, 0);
        if (m_stop)
            return;
        if (!now.empty())
        {
            // Twice, a second apart (RFC 6762 8.3).
            announce(now, service_ttl);
            again.insert(again.end(), now.begin(), now.end());
            second_round = now_ms() + 1000;
        }
        if (second_round && now_ms() >= second_round)
        {
            announce(again, service_ttl);
            again.clear();
            second_round = 0;
        }
        pollfd p{m_fd, POLLIN, 0};
        if (::poll(&p, 1, 250) <= 0)
            continue;
        uint8_t buf[max_packet];
        alignas(cmsghdr) char cbuf[128];
        sockaddr_in from{};
        iovec io{buf, sizeof buf};
        msghdr mh{};
        mh.msg_name = &from;
        mh.msg_namelen = sizeof from;
        mh.msg_iov = &io;
        mh.msg_iovlen = 1;
        mh.msg_control = cbuf;
        mh.msg_controllen = sizeof cbuf;
        const ssize_t n = ::recvmsg(m_fd, &mh, 0);
        if (n <= 0)
            continue;
        int ttl = -1, ifindex = 0;
        for (cmsghdr* c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c))
        {
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL)
                std::memcpy(&ttl, CMSG_DATA(c), sizeof ttl);
            else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO)
            {
                in_pktinfo pi{};
                std::memcpy(&pi, CMSG_DATA(c), sizeof pi);
                ifindex = pi.ipi_ifindex;
            }
        }
        // RFC 6762 11: of the link alone. A legacy one-shot query comes from a port other than 5353 and with any TTL.
        if (!local_source(from.sin_addr.s_addr) || (ntohs(from.sin_port) == port && ttl != 255))
        {
            ++m_c.refused_ttl;
            continue;
        }
        answer(buf, static_cast<size_t>(n), from, ifindex);
    }
}

}   // namespace socketley::mdns
