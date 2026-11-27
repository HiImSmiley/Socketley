#include "mesh_dns.h"

#include <cstring>
#include <fstream>
#include <sstream>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "../../shared/dns/message.h"
#include "../../shared/dns/wire.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"
#include "mesh_registry.h"

namespace socketley::mesh
{

namespace
{

constexpr uint32_t ttl_s = 60;
constexpr size_t most_pending = 256;
constexpr int64_t forward_limit_ms = 3000;

sockaddr_storage storage_of(const ip_block& b, uint16_t port, socklen_t& len)
{
    sockaddr_storage s{};
    if (b.family == AF_INET)
    {
        auto& in = reinterpret_cast<sockaddr_in&>(s);
        in.sin_family = AF_INET;
        in.sin_port = htons(port);
        std::memcpy(&in.sin_addr, b.addr, 4);
        len = sizeof in;
    }
    else
    {
        auto& in6 = reinterpret_cast<sockaddr_in6&>(s);
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons(port);
        std::memcpy(&in6.sin6_addr, b.addr, 16);
        len = sizeof in6;
    }
    return s;
}

socklen_t len_of(const sockaddr_storage& s)
{
    return s.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
}

// The reverse name of an address, wire form: 4.3.2.1.in-addr.arpa, or the 32 nibbles under ip6.arpa.
std::string reverse_of(const ip_block& b)
{
    std::string text;
    if (b.family == AF_INET)
        for (int i = 3; i >= 0; --i)
            text += std::to_string(b.addr[i]) + ".";
    else
    {
        static constexpr char hex[] = "0123456789abcdef";
        for (int i = 15; i >= 0; --i)
        {
            text += hex[b.addr[i] & 0xf];
            text += '.';
            text += hex[b.addr[i] >> 4];
            text += '.';
        }
    }
    text += b.family == AF_INET ? "in-addr.arpa" : "ip6.arpa";
    std::string wire;
    dns::host_to_wire(text, wire);
    return wire;
}

std::string label_wire(std::string_view label, std::string_view suffix_wire)
{
    std::string w;
    w += static_cast<char>(label.size());
    for (const char ch : label)
        w += static_cast<char>(dns::lower(static_cast<uint8_t>(ch)));
    w += suffix_wire;
    return w;
}

}   // namespace

bool stub_dns::open(const ip_block& v4, const ip_block& v6, std::string& why)
{
    close();
    m_own.clear();
    for (const ip_block* b : {&v4, &v6})
    {
        if (b->family != AF_INET && b->family != AF_INET6)
            continue;
        socklen_t len = 0;
        const sockaddr_storage on = storage_of(*b, 53, len);
        auto p = net::open_udp(on, len, false, 1500, why);
        if (!p)
        {
            close();
            why = "port 53 on " + block_text(*b, false) + ": " + why;
            return false;
        }
        p->got = [this](net::udp_port& u, std::string_view bytes) { query(u, bytes); };
        m_ports.arm(*p);
        m_listen.push_back(std::move(p));
        m_own.push_back(*b);
    }
    read_forwarders();
    return !m_listen.empty();
}

void stub_dns::close()
{
    for (auto& p : m_listen)
        m_ports.retire(std::move(p));
    m_listen.clear();
    for (auto& [id, q] : m_pending)
        m_ports.retire(std::move(q.io));
    m_pending.clear();
}

void stub_dns::read_forwarders()
{
    m_forwarders.clear();
    const char* e = settings::text("SOCKETLEY_RESOLV_CONF");
    std::ifstream f(e && *e ? e : "/etc/resolv.conf");
    std::vector<std::string> addrs;
    uint16_t port = 53;
    for (std::string line; std::getline(f, line);)
    {
        std::istringstream words(line.substr(0, line.find_first_of("#;")));
        std::string key, v;
        if (!(words >> key))
            continue;
        if (key == "nameserver" && words >> v && addrs.size() < 3)
            addrs.push_back(v.substr(0, v.find('%')));
        else if (key == "options")
            while (words >> v)
                if (v.starts_with("port:"))
                    port = static_cast<uint16_t>(std::strtoul(v.c_str() + 5, nullptr, 10));
    }
    for (const std::string& a : addrs)
    {
        endpoint ep;
        if (!literal_endpoint(a, port, ep))
            continue;
        // Never this stub itself, which would ask itself for ever.
        bool own = false;
        for (const ip_block& b : m_own)
        {
            socklen_t l = 0;
            const sockaddr_storage s = storage_of(b, port, l);
            own = own || (ep.len == l && std::memcmp(&ep.addr, &s, l) == 0);
        }
        if (!own)
            m_forwarders.push_back(ep.addr);
    }
}

void stub_dns::names(const netmap& m, const welcome& self)
{
    m_suffix_text = m.domain;
    m_suffix.clear();
    m_names.clear();
    m_reverse.clear();
    if (m.domain.empty() || !dns::host_to_wire(m.domain, m_suffix))
        return;
    const auto add = [&](std::string_view name, const ip_block& v4, const ip_block& v6) {
        if (name.empty() || name.size() > dns::max_label)
            return;
        const std::string w = label_wire(name, m_suffix);
        auto& e = m_names[w];
        if (v4.family == AF_INET)
        {
            e.first.push_back(v4);
            m_reverse[reverse_of(v4)] = w;
        }
        if (v6.family == AF_INET6)
        {
            e.second.push_back(v6);
            m_reverse[reverse_of(v6)] = w;
        }
    };
    add(self.name, self.v4, self.v6);
    for (const peer_info& p : m.peers)
        add(p.name, p.v4, p.v6);
}

void stub_dns::query(net::udp_port& from, std::string_view bytes)
{
    const auto* q = reinterpret_cast<const uint8_t*>(bytes.data());
    dns::query_view v;
    const dns::query_verdict verdict = dns::read_query(q, bytes.size(), v);
    if (verdict == dns::query_verdict::drop)
        return;
    const std::string_view name = v.name();
    const bool ours = !m_suffix.empty() && dns::is_subdomain(name, m_suffix);
    const auto rev = m_reverse.find(std::string(name));
    if (verdict == dns::query_verdict::ok && !ours && rev == m_reverse.end())
    {
        forward(from, bytes);
        return;
    }
    uint8_t buf[512];
    dns::writer w(buf, sizeof buf);
    // The header and the question as asked, then the answers.
    w.put(q, v.question_end > sizeof buf ? 0 : v.question_end);
    if (w.size() != v.question_end || verdict != dns::query_verdict::ok)
    {
        ++c.refused;
        w.resume(0);
        w.put(q, 12);
        if (w.size() < 12)
            return;
        buf[2] = static_cast<uint8_t>(0x80 | (q[2] & 0x79));
        buf[3] = verdict == dns::query_verdict::notimp ? dns::rcode::NOTIMP : dns::rcode::FORMERR;
        std::memset(buf + 4, 0, 8);
    }
    else
    {
        w.offer(name, 12);
        uint16_t answers = 0;
        uint8_t rcode = dns::rcode::NOERROR;
        if (rev != m_reverse.end())
        {
            if (v.qtype == dns::type::PTR || v.qtype == dns::type::ANY)
            {
                dns::write_rr(w, name, dns::type::PTR, ttl_s, rev->second);
                ++answers;
            }
        }
        else if (const auto it = m_names.find(std::string(name)); it != m_names.end())
        {
            if (v.qtype == dns::type::A || v.qtype == dns::type::ANY)
                for (const ip_block& a : it->second.first)
                {
                    dns::write_rr(w, name, dns::type::A, ttl_s, std::string_view(reinterpret_cast<const char*>(a.addr), 4));
                    ++answers;
                }
            if (v.qtype == dns::type::AAAA || v.qtype == dns::type::ANY)
                for (const ip_block& a : it->second.second)
                {
                    dns::write_rr(w, name, dns::type::AAAA, ttl_s,
                                  std::string_view(reinterpret_cast<const char*>(a.addr), 16));
                    ++answers;
                }
        }
        else if (name != m_suffix)
        {
            rcode = dns::rcode::NXDOMAIN;
            ++c.nxdomain;
        }
        // Authoritative for the network's names, and recursion offered, since the rest is passed on.
        buf[2] = static_cast<uint8_t>(0x80 | 0x04 | (q[2] & 0x01));
        buf[3] = static_cast<uint8_t>(0x80 | rcode);
        w.patch16(6, answers);
        w.patch16(8, 0);
        w.patch16(10, 0);
        if (v.edns)
        {
            dns::opt_out o;
            dns::write_opt(w, o);
        }
        ++c.answered;
    }
    if (w.overflowed())
        return;
    if (::sendto(from.fd, buf, w.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&from.from),
                 len_of(from.from)) < 0) {}
}

void stub_dns::forward(net::udp_port& from, std::string_view bytes)
{
    if (m_forwarders.empty() || m_pending.size() >= most_pending || bytes.size() < dns::header_len)
    {
        ++c.forward_failed;
        return;
    }
    const sockaddr_storage& to = m_forwarders[m_next % m_forwarders.size()];
    std::string why;
    auto io = net::open_udp(to, len_of(to), true, 4096, why);
    uint16_t id = 0;
    if (!io || !random_bytes(&id, sizeof id))
    {
        ++c.forward_failed;
        return;
    }
    // Under an ID of its own on a socket of its own, so an answer is taken only from the server asked, for this.
    std::string msg(bytes);
    const uint16_t client_id = dns::rd16(reinterpret_cast<const uint8_t*>(msg.data()));
    dns::wr16(reinterpret_cast<uint8_t*>(msg.data()), id);
    const uint64_t key = m_next++;
    pending& p = m_pending[key];
    p.listen = &from;
    p.client = from.from;
    p.client_id = client_id;
    p.our_id = id;
    p.asked_ms = wall::now_ms();
    io->got = [this, key](net::udp_port& u, std::string_view answer) {
        const auto it = m_pending.find(key);
        if (it == m_pending.end() || answer.size() < dns::header_len || !it->second.listen ||
            dns::rd16(reinterpret_cast<const uint8_t*>(answer.data())) != it->second.our_id)
            return;
        std::string back(answer);
        dns::wr16(reinterpret_cast<uint8_t*>(back.data()), it->second.client_id);
        if (::sendto(it->second.listen->fd, back.data(), back.size(), MSG_DONTWAIT,
                     reinterpret_cast<const sockaddr*>(&it->second.client), len_of(it->second.client)) > 0)
            ++c.forwarded;
        // Retired by the next tick, never here, where the ring's answer is still being handled.
        it->second.listen = nullptr;
        u.got = nullptr;
    };
    if (::send(io->fd, msg.data(), msg.size(), MSG_DONTWAIT) < 0)
    {
        ++c.forward_failed;
        m_pending.erase(key);
        m_ports.retire(std::move(io));
        return;
    }
    m_ports.arm(*io);
    p.io = std::move(io);
}

void stub_dns::tick(int64_t now_ms)
{
    for (auto it = m_pending.begin(); it != m_pending.end();)
        if (!it->second.listen || now_ms - it->second.asked_ms > forward_limit_ms)
        {
            if (it->second.listen)
                ++c.forward_failed;
            m_ports.retire(std::move(it->second.io));
            it = m_pending.erase(it);
        }
        else
            ++it;
}

}   // namespace socketley::mesh
