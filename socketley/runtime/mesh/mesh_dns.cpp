#include "mesh_dns.h"

#include <cstring>
#include <fstream>
#include <sstream>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include "../../shared/dns/forward.h"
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
constexpr size_t most_clients = 32;
constexpr int64_t client_idle_ms = 10000;
constexpr size_t client_out_max = 1u << 20;
// What an answer of the network's own names may take over TCP: every address of a name, far below it.
constexpr size_t own_answer_max = 4096;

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
        if (!open_tcp(on, len, why))
        {
            close();
            why = "TCP port 53 on " + block_text(*b, false) + ": " + why;
            return false;
        }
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
    for (auto& l : m_tcp)
    {
        const bool out = l->armed && m_loop.submit_cancel_request(&l->req);
        m_loop.close_fd(l->fd);
        l->fd = -1;
        if (out)
            m_tcp_dying.push_back(std::move(l));
    }
    m_tcp.clear();
    if (m_pool)
        for (const auto& [ticket, p] : m_tcp_pending)
            m_pool->cancel(ticket);
    m_tcp_pending.clear();
    std::vector<uint64_t> ids;
    for (auto& [id, cl] : m_clients)
    {
        drop(*cl);
        ids.push_back(id);
    }
    for (const uint64_t id : ids)
        reap(id);
}

void stub_dns::stop()
{
    close();
    if (m_pool)
        m_pool->stop();
}

bool stub_dns::open_tcp(const sockaddr_storage& on, socklen_t len, std::string& why)
{
    // A blocking socket: the ring's accept waits on it, where a non-blocking one would answer "none yet" at once.
    const int fd = ::socket(on.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int one = 1;
    if (fd < 0 || ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0 ||
        (on.ss_family == AF_INET6 && ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) < 0) ||
        ::bind(fd, reinterpret_cast<const sockaddr*>(&on), len) < 0 || ::listen(fd, 16) < 0)
    {
        why = std::strerror(errno);
        if (fd >= 0)
            ::close(fd);
        return false;
    }
    auto l = std::make_unique<tcp_listener>();
    l->fd = fd;
    arm_accept(*l);
    m_tcp.push_back(std::move(l));
    return true;
}

void stub_dns::arm_accept(tcp_listener& l)
{
    if (l.armed || l.fd < 0)
        return;
    l.req = io_request{};
    l.req.owner = m_handler;
    l.req.type = op_accept;
    l.req.fd = l.fd;
    l.armed = m_loop.submit_accept(l.fd, nullptr, nullptr, &l.req);
}

void stub_dns::accepted(tcp_listener& l, int res)
{
    l.armed = false;
    if (res >= 0)
    {
        if (m_clients.size() >= most_clients)
            ::close(res);
        else
        {
            const uint64_t id = m_next_client++;
            auto cl = std::make_unique<tcp_client>();
            cl->fd = res;
            cl->heard_ms = wall::now_ms();
            tcp_client& ref = *cl;
            m_clients[id] = std::move(cl);
            arm_read(ref);
            reap(id);
        }
    }
    // A refusal the kernel may repeat at once (no descriptor left) waits for the next tick.
    if (res >= 0 || res == -ECONNABORTED || res == -EINTR)
        arm_accept(l);
}

void stub_dns::arm_read(tcp_client& c)
{
    c.rd = io_request{};
    c.rd.owner = m_handler;
    c.rd.type = op_read;
    c.rd.fd = c.fd;
    c.rd.buffer = c.buf;
    c.rd.length = sizeof c.buf;
    c.reading = m_loop.submit_read(c.fd, c.buf, sizeof c.buf, &c.rd);
    if (!c.reading)
        drop(c);
}

void stub_dns::drop(tcp_client& c)
{
    if (c.dying)
        return;
    c.dying = true;
    // What is out on it comes back at once, and the client is freed with the last of it.
    if (::shutdown(c.fd, SHUT_RDWR) < 0) {}
}

void stub_dns::reap(uint64_t id)
{
    const auto it = m_clients.find(id);
    if (it == m_clients.end() || !it->second->dying || it->second->reading || it->second->writing)
        return;
    m_loop.close_fd(it->second->fd);
    m_clients.erase(it);
}

void stub_dns::heard(uint64_t id, int res)
{
    tcp_client& cl = *m_clients.find(id)->second;
    cl.reading = false;
    if (res <= 0)
        drop(cl);
    else if (!cl.dying)
    {
        cl.heard_ms = wall::now_ms();
        cl.in.append(cl.buf, static_cast<size_t>(res));
        size_t at = 0;
        while (!cl.dying && cl.in.size() - at >= 2)
        {
            const size_t n = dns::rd16(reinterpret_cast<const uint8_t*>(cl.in.data() + at));
            if (n < dns::header_len)
            {
                drop(cl);
                break;
            }
            if (cl.in.size() - at - 2 < n)
                break;
            // A copy: what answers it may be written while the buffer it came in is still read.
            const std::string msg(cl.in, at + 2, n);
            at += 2 + n;
            ++c.tcp;
            serve(id, cl, msg);
        }
        cl.in.erase(0, at);
        if (!cl.dying)
            arm_read(cl);
    }
    reap(id);
}

void stub_dns::wrote(uint64_t id, int res)
{
    tcp_client& cl = *m_clients.find(id)->second;
    cl.writing = false;
    if (res <= 0)
        drop(cl);
    else if (!cl.dying)
    {
        cl.out.erase(0, static_cast<size_t>(res));
        if (cl.out.empty())
            cl.out.swap(cl.later);
        if (!cl.out.empty())
        {
            cl.wr = io_request{};
            cl.wr.owner = m_handler;
            cl.wr.type = op_write;
            cl.wr.fd = cl.fd;
            cl.writing = m_loop.submit_write(cl.fd, cl.out.data(), static_cast<uint32_t>(cl.out.size()), &cl.wr);
            if (!cl.writing)
                drop(cl);
        }
    }
    reap(id);
}

void stub_dns::send(tcp_client& cl, std::string_view msg)
{
    if (cl.dying || msg.size() > dns::max_message)
        return;
    std::string& to = cl.writing ? cl.later : cl.out;
    if (to.size() + msg.size() + 2 > client_out_max)
    {
        // A client that asks and does not read.
        drop(cl);
        return;
    }
    char len[2];
    dns::wr16(reinterpret_cast<uint8_t*>(len), static_cast<uint16_t>(msg.size()));
    to.append(len, 2);
    to.append(msg);
    if (cl.writing)
        return;
    cl.wr = io_request{};
    cl.wr.owner = m_handler;
    cl.wr.type = op_write;
    cl.wr.fd = cl.fd;
    cl.writing = m_loop.submit_write(cl.fd, cl.out.data(), static_cast<uint32_t>(cl.out.size()), &cl.wr);
    if (!cl.writing)
        drop(cl);
}

void stub_dns::servfail(tcp_client& cl, std::string_view query)
{
    if (query.size() < dns::header_len)
        return drop(cl);
    std::string r(query);
    r[2] = static_cast<char>(0x80 | (r[2] & 0x79));
    r[3] = static_cast<char>(0x80 | dns::rcode::SERVFAIL);
    send(cl, r);
}

void stub_dns::serve(uint64_t id, tcp_client& cl, std::string_view msg)
{
    uint8_t buf[own_answer_max];
    bool pass = false;
    const size_t n = answer(msg, buf, sizeof buf, pass);
    if (pass)
        forward_tcp(id, cl, msg);
    else if (n)
        send(cl, std::string_view(reinterpret_cast<const char*>(buf), n));
}

void stub_dns::forward_tcp(uint64_t id, tcp_client& cl, std::string_view msg)
{
    dns::query_view v;
    dns::server to;
    if (dns::read_query(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), v) == dns::query_verdict::ok &&
        server_for(v.name(), to) && m_tcp_pending.size() < most_pending)
    {
        std::string q(msg);
        // Under an ID of its own, as over UDP; one that is out on the connection already is drawn again.
        for (int tries = 0; tries < 4; ++tries)
        {
            uint16_t own = 0;
            if (!random_bytes(&own, sizeof own))
                break;
            dns::wr16(reinterpret_cast<uint8_t*>(q.data()), own);
            const uint64_t ticket = m_next++;
            if (!pool().send(ticket, to, reinterpret_cast<const uint8_t*>(q.data()), q.size()))
                continue;
            tcp_pending& p = m_tcp_pending[ticket];
            p.client = id;
            p.client_id = dns::rd16(reinterpret_cast<const uint8_t*>(msg.data()));
            p.asked_ms = wall::now_ms();
            p.query = std::string(msg);
            ++cl.asked;
            return;
        }
    }
    ++c.forward_failed;
    servfail(cl, msg);
}

void stub_dns::tcp_answered(uint64_t ticket, std::string_view msg)
{
    const auto it = m_tcp_pending.find(ticket);
    if (it == m_tcp_pending.end())
        return;
    const tcp_pending p = std::move(it->second);
    m_tcp_pending.erase(it);
    if (p.listen)
    {
        // A UDP client's: the answer as a datagram, cut to its question with TC where it is more than the client takes.
        dns::query_view v;
        if (msg.size() < dns::header_len ||
            dns::read_query(reinterpret_cast<const uint8_t*>(p.query.data()), p.query.size(), v) != dns::query_verdict::ok)
        {
            ++c.forward_failed;
            return;
        }
        std::string back(msg);
        if (back.size() > std::max<size_t>(512, v.udp_size) && v.question_end <= back.size())
        {
            back.resize(v.question_end);
            back[2] = static_cast<char>(back[2] | 0x02);
            for (size_t i = 6; i < 12; ++i)
                back[i] = 0;
        }
        dns::wr16(reinterpret_cast<uint8_t*>(back.data()), p.client_id);
        if (::sendto(p.listen->fd, back.data(), back.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&p.from),
                     len_of(p.from)) > 0)
            ++c.forwarded;
        return;
    }
    const auto cit = m_clients.find(p.client);
    if (cit == m_clients.end())
        return;
    tcp_client& cl = *cit->second;
    if (cl.asked)
        --cl.asked;
    if (msg.size() < dns::header_len)
    {
        ++c.forward_failed;
        servfail(cl, p.query);
        return;
    }
    std::string back(msg);
    dns::wr16(reinterpret_cast<uint8_t*>(back.data()), p.client_id);
    harvest(back);
    send(cl, back);
    ++c.forwarded;
}

bool stub_dns::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (m_pool && m_pool->on_cqe(req, cqe))
        return true;
    for (auto& l : m_tcp)
        if (req == &l->req)
        {
            accepted(*l, cqe->res);
            return true;
        }
    for (auto it = m_tcp_dying.begin(); it != m_tcp_dying.end(); ++it)
        if (req == &(*it)->req)
        {
            // A connection taken as the listener closed has nobody to serve it.
            if (cqe->res >= 0)
                ::close(cqe->res);
            m_tcp_dying.erase(it);
            return true;
        }
    for (auto& [id, cl] : m_clients)
    {
        if (req == &cl->rd)
        {
            heard(id, cqe->res);
            return true;
        }
        if (req == &cl->wr)
        {
            wrote(id, cqe->res);
            return true;
        }
    }
    return false;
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
    // The names an admin gave addresses that are no member's.
    for (const auto& [name, addr] : m.records)
        add(name, addr.family == AF_INET ? addr : ip_block{}, addr.family == AF_INET6 ? addr : ip_block{});
}

void stub_dns::rules(std::string_view forward)
{
    if (forward == m_rules_text)
        return;
    std::vector<dns::forward_rule> parsed;
    std::string why;
    if (!forward.empty() && !dns::parse_forward(forward, 53, parsed, why))
        return;
    m_rules = std::move(parsed);
    m_rules_text = std::string(forward);
    m_zone_texts.clear();
    m_takes_all = false;
    for (const dns::forward_rule& r : m_rules)
    {
        if (r.zone.size() <= 1)
            m_takes_all = true;
        else
        {
            std::string text = dns::to_text(r.zone);
            if (text.size() > 1 && text.back() == '.')
                text.pop_back();
            if (std::find(m_zone_texts.begin(), m_zone_texts.end(), text) == m_zone_texts.end())
                m_zone_texts.push_back(std::move(text));
        }
    }
}

void stub_dns::apps(const netmap& m)
{
    m_app_names.clear();
    for (const netmap::app& a : m.apps)
        for (const std::string& d : a.domains)
        {
            app_name n;
            std::string_view text = d;
            n.under = text.starts_with("*.");
            if (n.under)
                text.remove_prefix(2);
            if (text.empty() || !dns::host_to_wire(std::string(text), n.zone) || m_app_names.size() >= 1024)
                continue;
            n.self = a.self;
            if (!a.self)
            {
                if (a.connectors.empty())
                    continue;
                socklen_t len = 0;
                n.via = storage_of(a.connectors[m_next % a.connectors.size()], 53, len);
            }
            m_app_names.push_back(std::move(n));
        }
}

const stub_dns::app_name* stub_dns::app_of(std::string_view name) const
{
    for (const app_name& a : m_app_names)
        if (name == a.zone || (a.under && name.size() > a.zone.size() && dns::is_subdomain(name, a.zone)))
            return &a;
    return nullptr;
}

void stub_dns::harvest(std::string_view answer)
{
    // The question's name, then each answer's: only A and AAAA of a question about one of this connector's apps.
    const auto* p = reinterpret_cast<const uint8_t*>(answer.data());
    const size_t n = answer.size();
    if (!learned || n < dns::header_len || dns::rd16(p + 4) != 1)
        return;
    std::string qname;
    size_t at = dns::header_len;
    while (at < n && p[at] != 0)
    {
        const size_t len = p[at];
        if (len > dns::max_label || at + 1 + len >= n)
            return;
        qname += static_cast<char>(len);
        for (size_t i = 0; i < len; ++i)
            qname += static_cast<char>(dns::lower(p[at + 1 + i]));
        at += 1 + len;
    }
    qname += '\0';
    at += 1 + 4;
    const app_name* app = app_of(qname);
    if (!app || !app->self)
        return;
    for (uint16_t left = dns::rd16(p + 6); left > 0 && at < n; --left)
    {
        // The record's name: labels to a zero, or a pointer, which ends it.
        while (at < n && p[at] != 0 && (p[at] & 0xc0) != 0xc0)
            at += 1 + p[at];
        at += at < n && (p[at] & 0xc0) == 0xc0 ? 2 : 1;
        if (at + 10 > n)
            return;
        const uint16_t type = dns::rd16(p + at), rdlen = dns::rd16(p + at + 8);
        at += 10;
        if (at + rdlen > n)
            return;
        ip_block a;
        if ((type == dns::type::A && rdlen == 4) || (type == dns::type::AAAA && rdlen == 16))
        {
            a.family = type == dns::type::A ? AF_INET : AF_INET6;
            a.bits = type == dns::type::A ? 32 : 128;
            std::memcpy(a.addr, p + at, rdlen);
            learned(a);
        }
        at += rdlen;
    }
}

bool stub_dns::server_for(std::string_view name, dns::server& out)
{
    // An app's name is asked of its connector, which resolves it where the app's addresses are the right ones.
    if (const app_name* app = app_of(name); app && !app->self)
    {
        out = dns::server{};
        out.addr = app->via;
        out.len = len_of(app->via);
        return true;
    }
    const dns::forward_rule* best = nullptr;
    for (const dns::forward_rule& r : m_rules)
        if (!r.to.empty() && (r.zone.size() <= 1 || dns::is_subdomain(name, r.zone)) && (!best || r.zone.size() > best->zone.size()))
            best = &r;
    if (best)
    {
        out = best->to[m_next % best->to.size()];
        return true;
    }
    if (m_forwarders.empty())
        return false;
    out = dns::server{};
    out.addr = m_forwarders[m_next % m_forwarders.size()];
    out.len = len_of(out.addr);
    return true;
}

dns::upstream_pool& stub_dns::pool()
{
    if (!m_pool)
        m_pool = std::make_unique<dns::upstream_pool>(
            m_loop, m_handler, [this](uint64_t ticket, std::string_view answer) { tcp_answered(ticket, answer); });
    return *m_pool;
}

void stub_dns::query(net::udp_port& from, std::string_view bytes)
{
    uint8_t buf[512];
    bool pass = false;
    const size_t n = answer(bytes, buf, sizeof buf, pass);
    if (pass)
        forward(from, bytes);
    else if (n && ::sendto(from.fd, buf, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&from.from),
                           len_of(from.from)) < 0) {}
}

size_t stub_dns::answer(std::string_view bytes, uint8_t* buf, size_t cap, bool& pass)
{
    const auto* q = reinterpret_cast<const uint8_t*>(bytes.data());
    dns::query_view v;
    const dns::query_verdict verdict = dns::read_query(q, bytes.size(), v);
    if (verdict == dns::query_verdict::drop)
        return 0;
    const std::string_view name = v.name();
    const bool ours = !m_suffix.empty() && dns::is_subdomain(name, m_suffix);
    const auto rev = m_reverse.find(std::string(name));
    if (verdict == dns::query_verdict::ok && !ours && rev == m_reverse.end())
    {
        pass = true;
        return 0;
    }
    dns::writer w(buf, cap);
    // The header and the question as asked, then the answers.
    w.put(q, v.question_end > cap ? 0 : v.question_end);
    if (w.size() != v.question_end || verdict != dns::query_verdict::ok)
    {
        ++c.refused;
        w.resume(0);
        w.put(q, 12);
        if (w.size() < 12)
            return 0;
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
    return w.overflowed() ? 0 : w.size();
}

void stub_dns::forward(net::udp_port& from, std::string_view bytes)
{
    dns::query_view v;
    dns::server chosen;
    if (m_pending.size() >= most_pending || bytes.size() < dns::header_len ||
        dns::read_query(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), v) != dns::query_verdict::ok ||
        !server_for(v.name(), chosen))
    {
        ++c.forward_failed;
        return;
    }
    if (chosen.kind != dns::upstream_kind::plain)
    {
        // A server asked over TLS or HTTPS: the question goes on the pool's connection, the answer back as a datagram.
        if (m_tcp_pending.size() >= most_pending)
        {
            ++c.forward_failed;
            return;
        }
        std::string q(bytes);
        for (int tries = 0; tries < 4; ++tries)
        {
            uint16_t own = 0;
            if (!random_bytes(&own, sizeof own))
                break;
            dns::wr16(reinterpret_cast<uint8_t*>(q.data()), own);
            const uint64_t ticket = m_next++;
            if (!pool().send(ticket, chosen, reinterpret_cast<const uint8_t*>(q.data()), q.size()))
                continue;
            tcp_pending& p = m_tcp_pending[ticket];
            p.client_id = dns::rd16(reinterpret_cast<const uint8_t*>(bytes.data()));
            p.asked_ms = wall::now_ms();
            p.query = std::string(bytes);
            p.listen = &from;
            p.from = from.from;
            return;
        }
        ++c.forward_failed;
        return;
    }
    const sockaddr_storage& to = chosen.addr;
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
        harvest(back);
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
    // The same three seconds for a question passed on over TCP, which is answered that the server failed.
    for (auto it = m_tcp_pending.begin(); it != m_tcp_pending.end();)
        if (now_ms - it->second.asked_ms > forward_limit_ms)
        {
            ++c.forward_failed;
            m_pool->cancel(it->first);
            if (const auto cit = m_clients.find(it->second.client); !it->second.listen && cit != m_clients.end())
            {
                if (cit->second->asked)
                    --cit->second->asked;
                servfail(*cit->second, it->second.query);
            }
            it = m_tcp_pending.erase(it);
        }
        else
            ++it;
    if (m_pool)
        m_pool->tick(now_ms);
    // A client with nothing asked for ten seconds, and a listener the kernel refused a connection on, armed again.
    std::vector<uint64_t> ids;
    for (auto& [id, cl] : m_clients)
    {
        if (!cl->asked && now_ms - cl->heard_ms > client_idle_ms)
            drop(*cl);
        ids.push_back(id);
    }
    for (const uint64_t id : ids)
        reap(id);
    for (auto& l : m_tcp)
        arm_accept(*l);
}

}   // namespace socketley::mesh
