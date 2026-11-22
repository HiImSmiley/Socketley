// An entrance's DoH fast path: a request to a resolver's name at /dns-query (RFC 8484) whose DNS message is in hand --
// a GET's dns=, a POST's body of application/dns-message once it is whole -- goes to one of the resolver's DoH
// mailboxes as one message on a SOCK_SEQPACKET connection (shared/dns/doh_box.h), with the client's address and the
// device its path names, and the answer that comes back is written here as the HTTP answer, over HTTP/1.1, /2 or /3. No connection to the
// resolver's listener and no HTTP/1.1 between the two processes: those cost the most of a DoH answer the cache holds.
//
// Everything else is relayed to the route as before, which answers it the same: a request this cannot take apart
// (another method, a body of another type or of no stated length, one that does not decode), and any request while a
// mailbox is not there to take it -- a question that cannot be handed over goes the other way, so nothing is lost by it.

#include "proxy_instance.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "../../shared/dns/doh_box.h"
#include "../../shared/http/doh.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/net/dns_client.h"
#include "../../shared/ipc/daemon_client.h"
#include "../../shared/persist/paths.h"
#include "../../shared/loop/turn_clock.h"
#include "../../shared/lua/lua_context.h"
#include "../../shared/net/tls_hello.h"

namespace box = socketley::dns::doh_box;


namespace
{

// How long an answer is waited for before the client hears 504: a resolver answers every question it takes, if only
// with SERVFAIL, well within this; one whose answer is never coming has gone away under it.
constexpr std::chrono::seconds doh_wait_bound{30};

bool lower_equal(std::string_view a, std::string_view lower)
{
    if (a.size() != lower.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        const char c = a[i] >= 'A' && a[i] <= 'Z' ? static_cast<char>(a[i] | 0x20) : a[i];
        if (c != lower[i])
            return false;
    }
    return true;
}

// One field of a request head, without the field list a parse would make.
std::string_view head_field(std::string_view head, std::string_view lower)
{
    for (size_t at = head.find("\r\n"); at != std::string_view::npos && at + 2 < head.size();)
    {
        const size_t from = at + 2, e = head.find("\r\n", from);
        const std::string_view f = head.substr(from, e == std::string_view::npos ? std::string_view::npos : e - from);
        if (f.size() > lower.size() && f[lower.size()] == ':' && lower_equal(f.substr(0, lower.size()), lower))
        {
            std::string_view v = f.substr(lower.size() + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
                v.remove_prefix(1);
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t'))
                v.remove_suffix(1);
            return v;
        }
        at = e;
    }
    return {};
}

}   // namespace

bool proxy_instance::doh_open()
{
    if (!m_loop)
        return false;
    if (!m_doh_pump)
    {
        m_doh_pump = std::make_unique<proxy_doh_pump>(*m_loop);
        m_doh_in.resize(box::answer_head + 65535);
    }
    return true;
}

void proxy_instance::doh_close()
{
    for (auto& l : m_doh_links)
        if (l.fd >= 0)
            ::close(l.fd);
    m_doh_links.clear();
    m_doh_dirty.clear();
    m_doh_waiting.clear();
    m_doh_sweep_armed = false;
    // A wait still owed names the pump, so a pump with one is kept for the process's life, where it stays reachable:
    // each connection's read wait is always armed, and a pump let go of every stop was a leak a stop.
    if (m_doh_pump && m_loop)
    {
        m_loop->deregister_owner(m_doh_pump.get());
        if (m_doh_pump->io.inflight() > 0)
        {
            static auto* const kept = new std::vector<std::unique_ptr<proxy_doh_pump>>();
            kept->push_back(std::move(m_doh_pump));
        }
    }
    m_doh_pump.reset();
}

// The connection to the mailbox at `path`, made now if there is none: a SOCK_SEQPACKET socket, so each question and
// answer is one message, and the mailbox's room is what POLLOUT says. Only a mailbox whose process runs as this user,
// root or the daemon's account is spoken to (SO_PEERCRED). Null, and not tried again for a second, when it is not there.
proxy_instance::doh_link* proxy_instance::doh_link_for(const std::string& path, uint32_t& index)
{
    for (uint32_t i = 0; i < m_doh_links.size(); ++i)
        if (m_doh_links[i].path == path)
        {
            index = i;
            break;
        }
    if (index == UINT32_MAX)
    {
        index = static_cast<uint32_t>(m_doh_links.size());
        m_doh_links.push_back(doh_link{});
        m_doh_links.back().path = path;
    }
    doh_link& l = m_doh_links[index];
    if (l.fd >= 0)
        return &l;
    const auto now = std::chrono::steady_clock::now();
    if (now < l.retry_at)
        return nullptr;
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (path.size() >= sizeof a.sun_path)
        return nullptr;
    std::memcpy(a.sun_path, path.c_str(), path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ucred cr{};
    socklen_t len = sizeof cr;
    if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
        ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || !socketley::peer_trusted(cr.uid))
    {
        if (fd >= 0)
            ::close(fd);
        l.retry_at = now + std::chrono::seconds(1);
        return nullptr;
    }
    // Questions wait in this socket's send buffer until the resolver reads them.
    const int big = 4 << 20;
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
    l.fd = fd;
    doh_link_arm(index);
    return l.fd >= 0 ? &l : nullptr;
}

void proxy_instance::doh_link_arm(uint32_t index)
{
    doh_link& l = m_doh_links[index];
    if (l.armed || l.fd < 0 || !m_doh_pump)
        return;
    const int fd = l.fd;
    l.armed = m_doh_pump->io.poll(fd, POLLIN, [this, index, fd](int64_t) {
        if (index >= m_doh_links.size() || m_doh_links[index].fd != fd)
            return;
        m_doh_links[index].armed = false;
        doh_link_ready(index);
    });
    if (!l.armed)
        doh_link_lost(index);
}

void proxy_instance::doh_link_ready(uint32_t index)
{
    // A batch a wake, so a flood of answers lets the connections' own work have its turn between batches.
    for (int k = 0; k < 64; ++k)
    {
        if (index >= m_doh_links.size() || m_doh_links[index].fd < 0)
            return;
        const ssize_t n = ::recv(m_doh_links[index].fd, m_doh_in.data(), m_doh_in.size(), MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
        {
            doh_link_lost(index);
            return;
        }
        if (n < 0)
            break;
        if (box::says_takes_connections(m_doh_in.data(), static_cast<size_t>(n)))
        {
            m_doh_links[index].takes = true;
            continue;
        }
        doh_answer(m_doh_in.data(), static_cast<size_t>(n));
    }
    doh_link_arm(index);
}

void proxy_instance::doh_link_flush(uint32_t index)
{
    if (index >= m_doh_links.size())
        return;
    doh_link& l = m_doh_links[index];
    l.dirty = false;
    // What waits goes out a batch at a time, one sendmmsg for as many questions as a turn made (each its own message
    // on the SOCK_SEQPACKET connection): the resolver then wakes once for them, not once for each.
    while (l.fd >= 0 && !l.owed.empty())
    {
        constexpr size_t batch = 64;
        mmsghdr mm[batch];
        iovec iov[batch];
        size_t n = 0;
        for (auto it = l.owed.begin(); it != l.owed.end() && n < batch; ++it, ++n)
        {
            iov[n] = {it->data(), it->size()};
            mm[n] = {};
            mm[n].msg_hdr.msg_iov = &iov[n];
            mm[n].msg_hdr.msg_iovlen = 1;
        }
        const int sent = ::sendmmsg(l.fd, mm, static_cast<unsigned>(n), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0)
        {
            if (errno == EAGAIN || errno == ENOBUFS)
                break;
            doh_link_lost(index);
            return;
        }
        l.owed.erase(l.owed.begin(), l.owed.begin() + sent);
        if (static_cast<size_t>(sent) < n)
            break;
    }
    if (l.fd >= 0 && !l.owed.empty() && !l.out_armed && m_doh_pump)
    {
        const int fd = l.fd;
        l.out_armed = m_doh_pump->io.poll(fd, POLLOUT, [this, index, fd](int64_t) {
            if (index >= m_doh_links.size() || m_doh_links[index].fd != fd)
                return;
            m_doh_links[index].out_armed = false;
            doh_link_flush(index);
        });
    }
}

void proxy_instance::doh_flush_turn()
{
    std::vector<uint32_t> due;
    due.swap(m_doh_dirty);
    for (const uint32_t i : due)
        if (i < m_doh_links.size() && m_doh_links[i].dirty)
            doh_link_flush(i);
}

// The resolver went away (a restart, a stop): what waited on this connection is answered 502 now rather than at the
// bound, and the next question connects afresh.
void proxy_instance::doh_link_lost(uint32_t index)
{
    doh_link& l = m_doh_links[index];
    if (l.fd >= 0)
        ::close(l.fd);
    l.fd = -1;
    l.armed = l.out_armed = l.dirty = l.takes = false;
    l.owed.clear();
    std::vector<std::pair<uint32_t, doh_waiting>> lost;
    for (auto it = m_doh_waiting.begin(); it != m_doh_waiting.end();)
    {
        if (it->second.link == index)
        {
            lost.emplace_back(it->first, it->second);
            it = m_doh_waiting.erase(it);
        }
        else
            ++it;
    }
    for (const auto& [ticket, w] : lost)
    {
        if (w.fd < 0 || w.fd >= MAX_FDS || m_conn_idx[w.fd].side != conn_client)
            continue;
        proxy_client_connection* conn = m_conn_idx[w.fd].client;
        if (conn->generation == w.generation && conn->ex.doh_ticket == ticket && !conn->closing)
            doh_respond(conn, "502 Bad Gateway", "text/plain", "the resolver went away\n", -1);
    }
}

// What of a request the mailbox is handed, read from its head; `ok` false for a request that is no DoH question.
struct doh_parts
{
    bool ok{false};
    bool post{false};
    std::string_view head;
    std::string_view query;
    std::string_view device;
    size_t whole{0};   // the head and the body, the request's bytes in the buffer
};

static doh_parts doh_read(const proxy_client_connection* conn)
{
    doh_parts r;
    const std::string_view full = conn->ex.path;
    const size_t qm = full.find('?');
    const std::string_view path = full.substr(0, qm);
    r.query = qm == std::string_view::npos ? std::string_view{} : full.substr(qm + 1);
    const std::string_view dq = socketley::http::doh::path;
    if (!(path == dq || (path.size() > dq.size() + 1 && path.starts_with(dq) && path[dq.size()] == '/')))
        return r;
    r.device = path.size() > dq.size() ? path.substr(dq.size() + 1) : std::string_view{};
    r.post = conn->ex.method == "POST";
    if (!r.post && conn->ex.method != "GET")
        return r;
    const size_t end = conn->partial.find("\r\n\r\n");
    if (end == std::string::npos)
        return r;
    r.head = std::string_view(conn->partial.data(), end + 4);
    // A body of no stated length, one larger or smaller than a DNS message, or a GET's, is the listener's to refuse.
    if (conn->ex.declared_body_chunked || conn->ex.body_unbounded ||
        (r.post ? conn->ex.declared_body_len > 65535 || conn->ex.declared_body_len < 12
                : conn->ex.declared_body_len > 0))
        return r;
    r.whole = end + 4 + conn->ex.declared_body_len;
    r.ok = true;
    return r;
}

bool proxy_instance::doh_direct(proxy_client_connection* conn)
{
    const auto it = m_entrance_doh.find(conn->ex.host);
    if (it == m_entrance_doh.end() || it->second.boxes.empty())
        return false;
    const doh_parts r = doh_read(conn);
    if (!r.ok)
        return false;
    std::string msg;
    if (r.post)
    {
        // The body's type is known before the body: one of another type is the listener's 415.
        static constexpr char header_only[12] = {};
        if (socketley::http::doh::take_query("POST", {}, head_field(r.head, "content-type"),
                                             std::string_view(header_only, sizeof header_only), msg) != 0)
            return false;
    }
    else if (socketley::http::doh::take_query("GET", r.query, {}, {}, msg) != 0)
        return false;   // the listener says what is wrong with it, as it always has
    if (!doh_open())
        return false;
    if (r.post && conn->partial.size() < r.whole)
    {
        // A client that waits for 100 Continue before its body (RFC 9110 10.1.1) is told to go on, on HTTP/1.1, where
        // it would otherwise wait a second for nothing; on a stream, or with an expectation this does not know, the
        // request is the relay's.
        if (const std::string_view expect = head_field(r.head, "expect"); !expect.empty())
        {
            if (conn->h2_parent != nullptr || conn->h3s != nullptr || !lower_equal(expect, "100-continue"))
                return false;
            conn->write_queue.push(std::string("HTTP/1.1 100 Continue\r\n\r\n"));
            if (!conn->write_pending && !flush_client_write_queue(conn))
            {
                close_pair(conn->fd, conn->ex.backend_fd);
                return true;
            }
        }
        // Handed over once the rest of the body has come (doh_more), within the bound a head is given.
        conn->ex.doh_body = true;
        arm_header_deadline(conn);
        if (!conn->closing && !conn->read_pending && !arm_read(conn->fd, conn))
            close_pair(conn->fd, conn->ex.backend_fd);
        return true;
    }
    if (r.post)
        msg.assign(conn->partial, r.head.size(), r.whole - r.head.size());
    return doh_send(conn, it->second, r, msg);
}

void proxy_instance::doh_more(proxy_client_connection* conn)
{
    const doh_parts r = doh_read(conn);
    const auto it = m_entrance_doh.find(conn->ex.host);
    if (r.ok && conn->partial.size() < r.whole)
    {
        if (!conn->closing && !conn->read_pending && !arm_read(conn->fd, conn))
            close_pair(conn->fd, conn->ex.backend_fd);
        return;
    }
    conn->ex.doh_body = false;
    conn->ex.awaiting_headers = false;
    // The table changed under the wait, or no mailbox takes it now: the client hears so, as from a route with none.
    if (!r.ok || it == m_entrance_doh.end() || it->second.boxes.empty() ||
        !doh_send(conn, it->second, r, conn->partial.substr(r.head.size(), r.whole - r.head.size())))
        send_error(conn, "503 Service Unavailable", "Service Unavailable\n");
}

bool proxy_instance::doh_send(proxy_client_connection* conn, entrance_doh& d, const doh_parts& r, std::string_view msg)
{
    uint32_t ticket = ++m_doh_next_ticket;
    if (ticket == 0)
        ticket = ++m_doh_next_ticket;
    m_doh_frame.clear();
    if (!box::put_question(m_doh_frame, ticket, r.post ? box::flag_post : 0, conn->peer_addr, r.device))
        return false;
    m_doh_frame.append(msg);
    // The resolver's shards in turn; a mailbox that is not there hands the question to the next, and with none there
    // the request is relayed. One busy past its socket's room keeps the question until it has room (doh_link_flush),
    // up to a bound past which the request is relayed instead.
    uint32_t link = UINT32_MAX;
    bool sent = false;
    for (size_t k = 0; k < d.boxes.size() && !sent; ++k)
    {
        uint32_t idx = UINT32_MAX;
        doh_link* l = doh_link_for(d.boxes[(d.next + k) % d.boxes.size()], idx);
        if (!l)
            continue;
        // Kept for the end of the turn (doh_flush_turn), which sends what the turn made together.
        if (l->owed.size() < 4096)
        {
            l->owed.push_back(m_doh_frame);
            if (!l->dirty)
            {
                l->dirty = true;
                m_doh_dirty.push_back(idx);
            }
            sent = true;
        }
        if (sent)
            link = idx;
    }
    d.next = (d.next + 1) % static_cast<uint32_t>(d.boxes.size());
    if (!sent)
        return false;

    // The request is taken: its head and body out of the buffer, what follows it a pipelined request for after this
    // one's answer. The client's own word on the connection is read here, as the relay's rewrite would have read it.
    bool asked_close = false, asked_keep = false;
    if (const std::string_view connection = head_field(r.head, "connection"); !connection.empty())
    {
        asked_close = http_list_has_token(connection, "close", 5);
        asked_keep = http_list_has_token(connection, "keep-alive", 10);
    }
    if (asked_close || (conn->ex.version == "HTTP/1.0" && !asked_keep))
        conn->ex.client_conn_close = true;
    conn->partial.erase(0, r.whole);
    conn->ex.body_remaining = 0;
    conn->ex.declared_body_len = 0;
    conn->ex.awaiting_headers = false;
    conn->ex.doh_ticket = ticket;
    m_doh_waiting[ticket] = doh_waiting{conn->fd, conn->generation, link, std::chrono::steady_clock::now() + doh_wait_bound};
    doh_arm_sweep();
    // The next request is read while this one waits, as it is behind a backend's answer.
    if (!conn->closing && !conn->read_pending && !arm_read(conn->fd, conn))
        close_pair(conn->fd, conn->ex.backend_fd);
    return true;
}

void proxy_instance::doh_answer(const uint8_t* d, size_t n)
{
    uint32_t ticket = 0;
    box::verdict v{};
    if (!box::take_answer(d, n, ticket, v))
        return;
    const auto it = m_doh_waiting.find(ticket);
    if (it == m_doh_waiting.end())
        return;
    const doh_waiting w = it->second;
    m_doh_waiting.erase(it);
    if (w.fd < 0 || w.fd >= MAX_FDS || m_conn_idx[w.fd].side != conn_client)
        return;
    proxy_client_connection* conn = m_conn_idx[w.fd].client;
    if (conn->generation != w.generation || conn->ex.doh_ticket != ticket || conn->closing)
        return;
    const uint8_t* msg = d + box::answer_head;
    const size_t len = n - box::answer_head;
    switch (v)
    {
        case box::verdict::answered:
            doh_respond(conn, "200 OK", socketley::http::doh::media_type,
                        std::string_view(reinterpret_cast<const char*>(msg), len),
                        socketley::http::doh::max_age(msg, len));
            break;
        case box::verdict::forbidden:
            doh_respond(conn, "403 Forbidden", "text/plain", "this resolver does not answer this client\n", -1);
            break;
        case box::verdict::not_a_query:
            doh_respond(conn, "400 Bad Request", "text/plain", "the DNS message is not a query\n", -1);
            break;
        case box::verdict::no_answer:
            doh_respond(conn, "502 Bad Gateway", "text/plain", "no answer was found\n", -1);
            break;
    }
}

// The answer as the resolver's listener writes it (Cache-Control from the records' TTL, RFC 8484 5.1), with what the
// entrance adds to any answer it relays: HSTS over TLS, Alt-Svc where HTTP/3 is offered, and close where asked.
void proxy_instance::doh_respond(proxy_client_connection* conn, std::string_view status, std::string_view type,
                                 std::string_view body, int64_t max_age)
{
    conn->ex.doh_ticket = 0;
    std::string out;
    out.reserve(256 + body.size());
    out += "HTTP/1.1 ";
    out += status;
    out += "\r\nContent-Type: ";
    out += type;
    out += "\r\nContent-Length: ";
    out += std::to_string(body.size());
    if (max_age >= 0)
    {
        out += "\r\nCache-Control: max-age=";
        out += std::to_string(max_age);
    }
    else
        out += "\r\nCache-Control: no-store";
    if (get_tls())
        out += "\r\nStrict-Transport-Security: max-age=31536000";
    if (!m_alt_svc.empty() && conn->h3s == nullptr)
    {
        out += "\r\nAlt-Svc: ";
        out += m_alt_svc;
    }
    if (conn->ex.client_conn_close && conn->h2_parent == nullptr && conn->h3s == nullptr)
        out += "\r\nConnection: close";
    out += "\r\n\r\n";
    out += body;
    m_lat_request.observe(conn->ex.began_ns, socketley::turn_clock::now_ns());
    conn->ex.response_started = true;
    conn->write_queue.push(std::move(out));
    if (!conn->write_pending && !flush_client_write_queue(conn))
    {
        close_pair(conn->fd, conn->ex.backend_fd);
        return;
    }
    // The exchange ends after the write that carries the answer, as a served file's does, so a pipelined request
    // behind it is never parsed from inside this call.
    conn->file = std::make_shared<fcgi_file>();
    fcgi_file_next(conn, true);
}

void proxy_instance::doh_arm_sweep()
{
    if (m_doh_sweep_armed || m_doh_waiting.empty() || !m_doh_pump)
        return;
    m_doh_sweep_armed = m_doh_pump->io.after(std::chrono::seconds(1), [this](int64_t) {
        m_doh_sweep_armed = false;
        doh_sweep();
    });
}

void proxy_instance::doh_sweep()
{
    // Those past their bound gathered first: an answer written may start the next request on its connection, which
    // adds a wait to the map being walked.
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::pair<uint32_t, doh_waiting>> late;
    for (auto it = m_doh_waiting.begin(); it != m_doh_waiting.end();)
    {
        if (now < it->second.deadline)
            ++it;
        else
        {
            late.emplace_back(it->first, it->second);
            it = m_doh_waiting.erase(it);
        }
    }
    for (const auto& [ticket, w] : late)
    {
        if (w.fd < 0 || w.fd >= MAX_FDS || m_conn_idx[w.fd].side != conn_client)
            continue;
        proxy_client_connection* conn = m_conn_idx[w.fd].client;
        if (conn->generation == w.generation && conn->ex.doh_ticket == ticket && !conn->closing)
            doh_respond(conn, "504 Gateway Timeout", "text/plain", "the resolver did not answer\n", -1);
    }
    doh_arm_sweep();
}

// ─── A connection handed over whole ─────────────────────────────────────────
//
// A client that asks for a resolver's name in its ClientHello is the resolver's from its first byte: the socket and
// that hello go to one of the resolver's mailboxes that takes connections, and its TLS, HTTP/2 and every answer are
// the resolver's from there -- no request of it crosses back here. Only before anything of it was read into OpenSSL,
// only while nothing is armed on it, and not for a CA's TLS-ALPN-01 validation, which is this side's certificate's;
// otherwise it is answered here as before.

bool proxy_instance::doh_hand_over(proxy_client_connection* conn, int fd, const char* data, size_t n)
{
    if (m_protocol != protocol_http || !m_routes.empty() || (lua() && lua()->has_filters()) || !m_loop ||
        conn->read_pending || conn->write_pending || conn->splice_in_pending || conn->splice_out_pending ||
        conn->h2_parent != nullptr || conn->h3s != nullptr)
        return false;
    socketley::tls_hello::hello h;
    if (!socketley::tls_hello::read(reinterpret_cast<const uint8_t*>(data), n, h) || h.sni.empty() || h.acme ||
        h.sni.size() > 253)
        return false;
    char lower[253];
    for (size_t i = 0; i < h.sni.size(); ++i)
        lower[i] = (h.sni[i] >= 'A' && h.sni[i] <= 'Z') ? static_cast<char>(h.sni[i] | 0x20) : h.sni[i];
    const auto it = m_entrance_doh.find(std::string_view(lower, h.sni.size()));
    if (it == m_entrance_doh.end() || it->second.boxes.empty())
        return false;
    // The links' waits are the pump's: a link connected before it is made is never read, and every answer on it lost.
    if (!doh_open())
        return false;
    entrance_doh& d = it->second;
    const uint32_t count = static_cast<uint32_t>(d.boxes.size());
    std::string msg;
    for (uint32_t k = 0; k < count; ++k)
    {
        const uint32_t at = (d.next + k) % count;
        uint32_t index = UINT32_MAX;
        doh_link* l = doh_link_for(d.boxes[at], index);
        if (l == nullptr || !l->takes)
            continue;
        if (msg.empty())
        {
            box::put_connection_head(msg, m_alt_svc);
            msg.append(data, n);
        }
        iovec iov{msg.data(), msg.size()};
        alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))] = {};
        msghdr mh{};
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl;
        mh.msg_controllen = sizeof ctl;
        cmsghdr* cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(cm), &fd, sizeof fd);
        // A mailbox with no room now is passed over; with none that has, the connection is answered here.
        if (::sendmsg(l->fd, &mh, MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(msg.size()))
            continue;
        d.next = (at + 1) % count;
        ++m_doh_handed;
        doh_let_go(conn, fd);
        return true;
    }
    return false;
}

// The connection is the resolver's now: this side's descriptor is closed and its slot let go of, with no shutdown, no
// close_notify and no reset, any of which would reach the socket the resolver holds.
void proxy_instance::doh_let_go(proxy_client_connection* conn, int fd)
{
    conn->closing = true;
    conn->reset_on_close = false;
    invoke_on_disconnect(fd);
    m_loop->close_fd(fd);
    m_conn_idx[fd] = {};
    if (m_client_slots[fd])
    {
        client_pool_release(std::unique_ptr<proxy_client_connection>(std::exchange(m_client_slots[fd], nullptr)));
        m_client_count--;
    }
}
