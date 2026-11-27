#include "dns_upstream.h"

#include "../../shared/crypto/tls_context.h"
#include "../../shared/dns/wire.h"
#include "../../shared/http/doh.h"
#include "../../shared/http/h2_client.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace socketley::dns
{

namespace
{

// A connection asked nothing for this long is closed; the next question opens another.
constexpr int64_t idle_ms = 30000;
// A plain TCP connection to an authority, sooner: servers close theirs after a few seconds (RFC 7766 6.2.3), and one
// closed under a question costs that question a try.
constexpr int64_t idle_plain_ms = 10000;
// What a server may hold this side waiting before it is no server to keep.
constexpr size_t in_max = 1u << 20;
// Connections kept at once, each a descriptor for ten seconds or more: a zone that lists hundreds of addresses and
// answers TC, or never, would otherwise have one opened to each for every name asked of it.
constexpr size_t max_links = 256;

std::string key_of(const server& to)
{
    std::string k(reinterpret_cast<const char*>(&to.addr), to.len);
    k += static_cast<char>(to.kind);
    k += to.name;
    k += to.unauthenticated ? '?' : '!';
    return k;
}

}   // namespace

struct upstream_pool::link
{
    server to;
    std::string key;
    int fd{-1};
    SSL* ssl{nullptr};
    bool connected{false}, handshaken{false}, dying{false};
    io_request rd{}, wr{};
    bool rd_armed{false}, wr_armed{false};
    // Encrypted bytes the socket would not take yet.
    std::string wire_out;
    // DoT: a message spanning reads; HTTP/1.1: a response spanning them.
    std::string in;
    // Questions made before the handshake ended, sent once it has.
    std::deque<std::pair<uint64_t, std::string>> waiting;
    std::unordered_map<uint16_t, uint64_t> by_id;                // DoT
    std::unique_ptr<socketley::h2::client> h2;                    // DoH over HTTP/2
    std::unordered_map<uint32_t, uint64_t> by_sid;
    bool h1{false};                                               // DoH over HTTP/1.1: answers in order
    std::deque<uint64_t> h1_order;
    int64_t last_ms{0};
    size_t pending() const { return by_id.size() + by_sid.size() + h1_order.size() + waiting.size(); }
};

upstream_pool::upstream_pool(event_loop& loop, io_handler* handler, answer_fn answer)
    : m_loop(loop), m_handler(handler), m_answer(std::move(answer))
{
}

upstream_pool::~upstream_pool()
{
    for (auto& [k, l] : m_links)
        if (l->ssl)
            tls_context::free_ssl(l->ssl);
}

upstream_pool::link* upstream_pool::link_for(const server& to)
{
    const std::string key = key_of(to);
    if (auto it = m_links.find(key); it != m_links.end() && !it->second->dying)
    {
        ++m_c.reused;
        return it->second.get();
    }
    const bool plain = to.kind == upstream_kind::plain;
    if (!plain && !m_tls_tried)
    {
        m_tls_tried = true;
        // The system's roots, or a test's CA.
        auto t = std::make_unique<tls_context>();
        const char* ca = settings::text("SOCKETLEY_DNS_UPSTREAM_CA");
        if (t->init_client(ca ? std::string_view(ca) : std::string_view{}))
            m_tls = std::move(t);
        else
            LOG_WARN("dns: no TLS client context, so tls:// and https:// upstreams are not asked");
    }
    if (!plain && !m_tls)
        return nullptr;
    if (m_links.size() >= max_links)
    {
        // The one longest unasked gives its place; where every one is waited on, the question is asked another way.
        link* quiet = nullptr;
        for (auto& [k, l] : m_links)
            if (!l->dying && l->pending() == 0 && (!quiet || (l->last_ms != 0 && (quiet->last_ms == 0 || l->last_ms < quiet->last_ms))))
                quiet = l.get();
        if (!quiet)
            return nullptr;
        drop(*quiet);
    }
    auto l = std::make_unique<link>();
    l->to = to;
    l->key = key;
    l->fd = ::socket(to.addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (l->fd < 0)
        return nullptr;
    if (::connect(l->fd, reinterpret_cast<const sockaddr*>(&to.addr), to.len) != 0 && errno != EINPROGRESS)
    {
        ::close(l->fd);
        return nullptr;
    }
    if (!plain)
    {
        l->ssl = to.unauthenticated ? m_tls->create_ssl_unauthenticated() : m_tls->create_ssl_client(to.name);
        if (!l->ssl)
        {
            ::close(l->fd);
            return nullptr;
        }
        if (to.kind == upstream_kind::https)
            tls_context::offer_alpn(l->ssl, std::string_view("\x02h2\x08http/1.1", 12));
        else
            tls_context::offer_alpn(l->ssl, std::string_view("\x03" "dot", 4));
        ++m_c.connects;
    }
    else
        ++m_c.tcp_connects;
    link* raw = l.get();
    m_links[key] = std::move(l);
    arm_write(*raw);   // writable once connected
    return raw;
}

bool upstream_pool::send(uint64_t ticket, const server& to, const uint8_t* query, size_t len)
{
    if (m_stopped || len < header_len || len > max_message)
        return false;
    link* l = link_for(to);
    if (!l)
        return false;
    const uint16_t id = rd16(query);
    const bool framed = to.kind == upstream_kind::tls || to.kind == upstream_kind::plain;
    if (framed && (l->by_id.count(id) || std::any_of(l->waiting.begin(), l->waiting.end(), [&](const auto& w) {
            return rd16(reinterpret_cast<const uint8_t*>(w.second.data())) == id; })))
        return false;   // another question out on it under the same ID: asked elsewhere
    l->last_ms = 0;
    m_ticket[ticket] = l;
    (to.kind == upstream_kind::tls ? m_c.dot_sent : to.kind == upstream_kind::plain ? m_c.tcp_sent : m_c.doh_sent) += 1;
    std::string q(reinterpret_cast<const char*>(query), len);
    if (!l->handshaken)
    {
        l->waiting.emplace_back(ticket, std::move(q));
        return true;
    }
    if (!put(*l, ticket, q))
    {
        m_ticket.erase(ticket);
        return false;
    }
    // Not handed on from here: the resolver is inside its own send. A failure of the others waits for the next event.
    if (!flush(*l))
        drop(*l);
    return true;
}

bool upstream_pool::put(link& l, uint64_t ticket, const std::string& query)
{
    if (l.to.kind == upstream_kind::tls || l.to.kind == upstream_kind::plain)
    {
        l.by_id[rd16(reinterpret_cast<const uint8_t*>(query.data()))] = ticket;
        std::string framed(2, '\0');
        wr16(reinterpret_cast<uint8_t*>(framed.data()), static_cast<uint16_t>(query.size()));
        framed += query;
        if (!write_plain(l, framed))
            l.dying = true;
        return true;
    }
    const std::string path = l.to.path.empty() ? std::string(socketley::http::doh::path) : l.to.path;
    if (l.h2)
    {
        const std::string clen = std::to_string(query.size());
        const uint32_t sid = l.h2->request("POST", l.to.name, path,
                                           {{"content-type", socketley::http::doh::media_type},
                                            {"accept", socketley::http::doh::media_type},
                                            {"content-length", clen}},
                                           query);
        if (sid == 0)
            return false;
        l.by_sid[sid] = ticket;
        if (!write_plain(l, l.h2->take_out()))
            l.dying = true;
        return true;
    }
    std::string req = "POST " + path + " HTTP/1.1\r\nHost: " + l.to.name +
                      "\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: " +
                      std::to_string(query.size()) + "\r\n\r\n";
    req += query;
    l.h1_order.push_back(ticket);
    if (!write_plain(l, req))
        l.dying = true;
    return true;
}

bool upstream_pool::write_plain(link& l, std::string_view plain)
{
    // Plain TCP: the bytes themselves go out.
    if (!l.ssl)
    {
        l.wire_out.append(plain);
        return true;
    }
    for (size_t done = 0; done < plain.size();)
    {
        const int w = tls_context::ssl_write(l.ssl, plain.data() + done,
                                             static_cast<int>(std::min<size_t>(plain.size() - done, 16384)));
        if (w <= 0)
            return false;
        done += static_cast<size_t>(w);
    }
    return true;
}

bool upstream_pool::flush(link& l)
{
    if (l.dying)
        return false;
    if (l.ssl)
        tls_context::take_out(l.ssl, l.wire_out);
    while (!l.wire_out.empty())
    {
        const ssize_t n = ::send(l.fd, l.wire_out.data(), l.wire_out.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0)
        {
            l.wire_out.erase(0, static_cast<size_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            arm_write(l);
            return true;
        }
        return false;
    }
    return true;
}

void upstream_pool::arm_read(link& l)
{
    if (l.rd_armed || l.fd < 0 || m_stopped)
        return;
    l.rd = io_request{};
    l.rd.owner = m_handler;
    l.rd.fd = l.fd;
    l.rd.type = op_poll;
    if ((l.rd_armed = m_loop.submit_poll_add(l.fd, POLLIN, &l.rd)))
        m_reqs[&l.rd] = &l;
    else
        l.dying = true;
}

void upstream_pool::arm_write(link& l)
{
    if (l.wr_armed || l.fd < 0 || m_stopped)
        return;
    l.wr = io_request{};
    l.wr.owner = m_handler;
    l.wr.fd = l.fd;
    l.wr.type = op_poll;
    if ((l.wr_armed = m_loop.submit_poll_add(l.fd, POLLOUT, &l.wr)))
        m_reqs[&l.wr] = &l;
    else
        l.dying = true;
}

bool upstream_pool::handshake(link& l)
{
    // Plain TCP has none: connected is ready.
    if (!l.ssl)
    {
        l.handshaken = true;
        begin(l);
        return true;
    }
    const int r = tls_context::do_handshake(l.ssl);
    if (r < 0)
    {
        LOG_WARN(("dns: the TLS handshake with upstream " + l.to.name + " failed").c_str());
        return false;
    }
    if (!flush(l))
        return false;
    if (r == 0)
        return true;
    l.handshaken = true;
    begin(l);
    return true;
}

void upstream_pool::begin(link& l)
{
    if (l.to.kind == upstream_kind::https)
    {
        if (tls_context::negotiated_alpn(l.ssl) == "h2")
        {
            l.h2 = std::make_unique<socketley::h2::client>();
            ++m_c.h2;
            if (!write_plain(l, l.h2->take_out()))
                l.dying = true;
        }
        else
        {
            l.h1 = true;
            ++m_c.h1;
        }
    }
    auto waiting = std::move(l.waiting);
    l.waiting.clear();
    for (auto& [ticket, q] : waiting)
        if (m_ticket.count(ticket) && !put(l, ticket, q) && m_ticket.erase(ticket))
            m_ready.emplace_back(ticket, std::string());
    if (!flush(l))
        l.dying = true;
}

void upstream_pool::connected(link& l, int res)
{
    int err = 0;
    socklen_t len = sizeof err;
    if (res < 0 || ::getsockopt(l.fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0)
    {
        drop(l);
        return;
    }
    l.connected = true;
    if (!handshake(l))
    {
        drop(l);
        return;
    }
    arm_read(l);
}

void upstream_pool::writable(link& l, int res)
{
    if (!l.connected)
    {
        connected(l, res);
        return;
    }
    if (res < 0 || !flush(l))
        drop(l);
}

void upstream_pool::readable(link& l, int res)
{
    if (res < 0)
    {
        drop(l);
        return;
    }
    char buf[16384];
    bool eof = false;
    for (;;)
    {
        const ssize_t n = ::recv(l.fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0)
        {
            if (!l.ssl)
            {
                take_plain(l, std::string_view(buf, static_cast<size_t>(n)));
                continue;
            }
            if (tls_context::bio_write_in(l.ssl, buf, static_cast<int>(n)) < 0)
            {
                drop(l);
                return;
            }
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        eof = n == 0;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
        {
            drop(l);
            return;
        }
        break;
    }
    if (!l.handshaken && !handshake(l))
    {
        drop(l);
        return;
    }
    if (l.handshaken && l.ssl)
    {
        std::string plain;
        for (;;)
        {
            const int r = tls_context::ssl_read(l.ssl, buf, sizeof buf);
            if (r > 0)
            {
                plain.append(buf, static_cast<size_t>(r));
                continue;
            }
            if (r < 0)
                eof = true;
            break;
        }
        if (!plain.empty())
            take_plain(l, plain);
    }
    if (eof || l.dying || !flush(l))
    {
        drop(l);
        deliver();
        return;
    }
    arm_read(l);
    deliver();
}

void upstream_pool::take_plain(link& l, std::string_view plain)
{
    if (l.to.kind == upstream_kind::tls || l.to.kind == upstream_kind::plain)
    {
        l.in.append(plain);
        size_t at = 0;
        while (l.in.size() - at >= 2)
        {
            const size_t n = rd16(reinterpret_cast<const uint8_t*>(l.in.data() + at));
            if (l.in.size() - at - 2 < n)
                break;
            const std::string_view msg(l.in.data() + at + 2, n);
            at += 2 + n;
            if (n < header_len)
                continue;
            const auto it = l.by_id.find(rd16(reinterpret_cast<const uint8_t*>(msg.data())));
            if (it == l.by_id.end())
                continue;   // a question given up on
            m_ready.emplace_back(it->second, std::string(msg));
            m_ticket.erase(it->second);
            l.by_id.erase(it);
        }
        l.in.erase(0, at);
        if (l.in.size() > in_max)
            l.dying = true;
        return;
    }
    if (l.h2)
    {
        if (!l.h2->feed(plain))
            l.dying = true;
        for (auto& d : l.h2->take_done())
        {
            const auto it = l.by_sid.find(d.sid);
            if (it == l.by_sid.end())
                continue;
            const uint64_t ticket = it->second;
            l.by_sid.erase(it);
            m_ticket.erase(ticket);
            m_ready.emplace_back(ticket, d.status == 200 ? std::move(d.body) : std::string());
        }
        if (!l.dying && !write_plain(l, l.h2->take_out()))
            l.dying = true;
        return;
    }
    // HTTP/1.1: responses in the order asked, each with a Content-Length.
    l.in.append(plain);
    while (!l.h1_order.empty())
    {
        const size_t end = l.in.find("\r\n\r\n");
        if (end == std::string::npos)
            break;
        const std::string_view head(l.in.data(), end);
        int status = 0;
        if (head.size() > 12 && head.substr(0, 5) == "HTTP/")
            std::from_chars(head.data() + 9, head.data() + 12, status);
        size_t clen = std::string::npos;
        for (size_t p = head.find("\r\n"); p != std::string_view::npos; p = head.find("\r\n", p + 2))
        {
            const std::string_view line = head.substr(p + 2, head.find("\r\n", p + 2) - (p + 2));
            if (line.size() > 15 && (line[0] | 0x20) == 'c' && std::string_view(line).substr(0, 15).find(':') == 14)
            {
                std::string lower(line.substr(0, 14));
                for (char& c : lower)
                    c = static_cast<char>(c >= 'A' && c <= 'Z' ? c | 0x20 : c);
                if (lower == "content-length")
                {
                    size_t v = 0;
                    const std::string_view num = line.substr(15 + (line.size() > 15 && line[15] == ' ' ? 1 : 0));
                    std::from_chars(num.data(), num.data() + num.size(), v);
                    clen = v;
                }
            }
        }
        if (clen == std::string::npos || clen > max_message)
        {
            l.dying = true;
            return;
        }
        if (l.in.size() < end + 4 + clen)
            break;
        const uint64_t ticket = l.h1_order.front();
        l.h1_order.pop_front();
        if (m_ticket.erase(ticket))
            m_ready.emplace_back(ticket, status == 200 ? l.in.substr(end + 4, clen) : std::string());
        l.in.erase(0, end + 4 + clen);
    }
    if (l.in.size() > in_max)
        l.dying = true;
}

void upstream_pool::deliver()
{
    while (!m_ready.empty())
    {
        auto [ticket, msg] = std::move(m_ready.front());
        m_ready.pop_front();
        if (msg.empty())
            ++m_c.failed;
        m_answer(ticket, msg);
    }
}

void upstream_pool::drop(link& l)
{
    if (l.fd < 0)
        return;
    // Every question still out on it failed, after this returns.
    for (auto& [id, t] : l.by_id)
        if (m_ticket.erase(t))
            m_ready.emplace_back(t, std::string());
    for (auto& [sid, t] : l.by_sid)
        if (m_ticket.erase(t))
            m_ready.emplace_back(t, std::string());
    for (uint64_t t : l.h1_order)
        if (m_ticket.erase(t))
            m_ready.emplace_back(t, std::string());
    for (auto& [t, q] : l.waiting)
        if (m_ticket.erase(t))
            m_ready.emplace_back(t, std::string());
    l.by_id.clear();
    l.by_sid.clear();
    l.h1_order.clear();
    l.waiting.clear();
    if (l.rd_armed && !m_loop.submit_cancel_request(&l.rd)) {}
    if (l.wr_armed && !m_loop.submit_cancel_request(&l.wr)) {}
    m_loop.close_fd(l.fd);
    l.fd = -1;
    l.dying = true;
    if (l.ssl)
    {
        tls_context::free_ssl(l.ssl);
        l.ssl = nullptr;
    }
    // Kept until the ring has given back both its polls.
    if (auto it = m_links.find(l.key); it != m_links.end() && it->second.get() == &l)
    {
        if (l.rd_armed || l.wr_armed)
            m_dead.push_back(std::move(it->second));
        m_links.erase(it);
    }
}

void upstream_pool::cancel(uint64_t ticket)
{
    const auto it = m_ticket.find(ticket);
    if (it == m_ticket.end())
        return;
    link& l = *it->second;
    m_ticket.erase(it);
    for (auto i = l.by_id.begin(); i != l.by_id.end(); ++i)
        if (i->second == ticket)
        {
            l.by_id.erase(i);
            break;
        }
    for (auto i = l.by_sid.begin(); i != l.by_sid.end(); ++i)
        if (i->second == ticket)
        {
            if (l.h2)
            {
                l.h2->cancel(i->first);
                if (!write_plain(l, l.h2->take_out()))
                    l.dying = true;
            }
            l.by_sid.erase(i);
            break;
        }
    // Over HTTP/1.1 the answer still comes, in its place, and is let go then.
    std::erase_if(l.waiting, [&](const auto& w) { return w.first == ticket; });
}

bool upstream_pool::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    const auto it = m_reqs.find(req);
    if (it == m_reqs.end())
        return false;
    link* l = it->second;
    m_reqs.erase(it);
    const bool read = req == &l->rd;
    (read ? l->rd_armed : l->wr_armed) = false;
    if (l->fd < 0 || m_stopped)
    {
        // A link let go: freed once neither poll is out.
        if (!l->rd_armed && !l->wr_armed)
            std::erase_if(m_dead, [l](const auto& d) { return d.get() == l; });
        return true;
    }
    if (cqe->res == -ECANCELED)
        return true;
    if (read)
        readable(*l, cqe->res);
    else
        writable(*l, cqe->res);
    deliver();
    return true;
}

void upstream_pool::tick(int64_t now_ms)
{
    std::vector<link*> quiet;
    for (auto& [k, l] : m_links)
    {
        if (l->pending() > 0)
            l->last_ms = 0;
        else if (l->last_ms == 0)
            l->last_ms = now_ms;
        else if (now_ms - l->last_ms > (l->ssl ? idle_ms : idle_plain_ms))
            quiet.push_back(l.get());
    }
    for (link* l : quiet)
        drop(*l);
    deliver();
}

void upstream_pool::stop()
{
    m_stopped = true;
    std::vector<link*> all;
    for (auto& [k, l] : m_links)
        all.push_back(l.get());
    for (link* l : all)
        drop(*l);
    m_ready.clear();
}

}   // namespace socketley::dns
