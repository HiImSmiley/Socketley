#include "quic_relay.h"

#if SOCKETLEY_HTTP3

#include <cerrno>
#include <cstring>
#include <deque>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <liburing.h>

#include "../crypto/tls_context.h"
#include "../util/logging.h"

namespace socketley::quic
{

namespace
{

// An application code that stops a stream the conversation is not on.
constexpr uint64_t stream_refused = 1;
// A recv into the socket's side of a leg: what the client is sent in one go at most.
constexpr size_t read_size = 256 * 1024;

std::string address_text(const sockaddr_storage& ss)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf);
        return std::string(buf) + ":" + std::to_string(ntohs(a->sin_port));
    }
    if (ss.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
        return "[" + std::string(buf) + "]:" + std::to_string(ntohs(a->sin6_port));
    }
    return "-";
}

}   // namespace

// One relayed connection: its QUIC side, while it lives, and its socket, until the ring has answered every operation
// that names it.
struct relay::leg final
{
    relay*   owner{nullptr};
    conn*    q{nullptr};
    int      fd{-1};
    int64_t  sid{-1};
    // The stream's bytes for the socket, the front one `sent` bytes in, and the window owed for what is held here.
    std::deque<std::string> to_sock;
    size_t   sent{0}, held_in{0};
    uint64_t owed{0};
    bool     fin_in{false};
    // The socket's bytes for the stream: whole recvs, `given` of them handed to QUIC, `acked` of the front one
    // acknowledged by the client.
    std::deque<std::string> to_quic;
    uint64_t given{0}, acked{0};
    size_t   held_out{0};
    bool     blocked{false}, shut{false}, sock_eof{false};
    // The ring's operations on the socket.
    io_request rd{}, wr{};
    bool     reading{false}, writing{false}, closing{false};
    // A completion of it is being handled, which frees it only once it has returned.
    bool     handling{false};
    std::string rbuf;
};

namespace
{

// What the QUIC connection keeps: which leg is its.
struct relay_conn final : app_conn
{
    relay::leg* l{nullptr};
};

}   // namespace

relay::relay(event_loop& loop, std::string alpn, pick_fn pick)
    : m_loop(loop), m_alpn(std::move(alpn)), m_pick(std::move(pick))
{
    m_loop.register_owner(this);
}

relay::~relay()
{
    // A leg whose read or write the ring still holds outlives the relay, for the life of the process: the kernel
    // writes into its buffer and the loop reads its request when the completion comes, with no owner left to take it.
    static std::vector<std::unique_ptr<leg>> outliving;
    for (auto& [l, own] : m_legs)
    {
        const bool in_ring = own->reading || own->writing;
        if (own->fd >= 0)
        {
            if (in_ring)
                m_loop.submit_cancel_fd(own->fd);
            m_loop.close_fd(own->fd);
            own->fd = -1;
        }
        if (in_ring)
            outliving.push_back(std::move(own));
    }
    m_loop.deregister_owner(this);
}

relay::leg* relay::of(conn& c) const
{
    auto* rc = static_cast<relay_conn*>(c.app.get());
    return rc ? rc->l : nullptr;
}

bool relay::ready(conn& c)
{
    if (c.app)
        return true;
    std::string path;
    if (!m_pick || !m_pick(c, path))
        return false;
    sockaddr_un a{};
    if (path.size() >= sizeof a.sun_path)
        return false;
    // A Unix socket on this machine connects at once or not at all: a full backlog is a runtime that cannot take
    // the client now, and the connection ends rather than waiting.
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0)
    {
        LOG_WARN(("quic relay: " + path + " cannot be reached: " + std::strerror(errno)).c_str());
        ::close(fd);
        return false;
    }
    auto own = std::make_unique<leg>();
    leg* l = own.get();
    l->owner = this;
    l->q = &c;
    l->fd = fd;
    const char* sni = c.ssl ? tls_context::server_name(c.ssl) : nullptr;
    l->to_sock.push_back(relay_preamble(address_text(c.remote), sni ? sni : ""));
    l->held_in = l->to_sock.back().size();
    m_reqs[&l->rd] = l;
    m_reqs[&l->wr] = l;
    m_legs.emplace(l, std::move(own));
    auto rc = std::make_unique<relay_conn>();
    rc->l = l;
    c.app = std::move(rc);
    ++m_relayed;
    arm_write(*l);
    arm_read(*l);
    return true;
}

int64_t relay::data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin)
{
    leg* l = of(c);
    if (!l || c.closing)
        return static_cast<int64_t>(n);
    if ((sid & 0x3) != 0 || (l->sid >= 0 && sid != l->sid))
    {
        ngtcp2_conn_shutdown_stream(c.q, 0, sid, stream_refused);
        touch(c);
        return static_cast<int64_t>(n);
    }
    l->sid = sid;
    if (n)
    {
        l->to_sock.emplace_back(reinterpret_cast<const char*>(d), n);
        l->held_in += n;
    }
    if (fin)
        l->fin_in = true;
    arm_write(*l);
    // The client's end with nothing left to send: the socket's write side ends with it.
    if (l->fin_in && l->to_sock.empty() && !l->writing && l->fd >= 0)
        ::shutdown(l->fd, SHUT_WR);
    // Past the bound, the window stays owed until the socket has taken its bytes.
    if (l->held_in > hold_max)
    {
        l->owed += n;
        return 0;
    }
    return static_cast<int64_t>(n);
}

int relay::acked(conn& c, int64_t sid, uint64_t n)
{
    leg* l = of(c);
    if (!l || sid != l->sid)
        return 0;
    l->acked += n;
    while (!l->to_quic.empty() && l->acked >= l->to_quic.front().size())
    {
        const size_t len = l->to_quic.front().size();
        l->acked -= len;
        l->given -= len;
        l->held_out -= len;
        l->to_quic.pop_front();
    }
    arm_read(*l);
    maybe_close(*l);
    return 0;
}

int relay::closed(conn& c, int64_t sid, bool, uint64_t, bool, uint64_t)
{
    if (leg* l = of(c); l && sid == l->sid && !c.closing)
        close(c, no_error());
    return 0;
}

int relay::stopped(conn& c, int64_t sid)
{
    if (leg* l = of(c); l && sid == l->sid && !c.closing)
        close(c, no_error());
    return 0;
}

int relay::unblocked(conn& c, int64_t sid)
{
    if (leg* l = of(c); l && sid == l->sid)
        l->blocked = false;
    return 0;
}

int64_t relay::next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n)
{
    leg* l = of(c);
    if (!l || l->sid < 0 || l->blocked || l->shut || n == 0)
        return 0;
    size_t skip = l->given, cnt = 0;
    for (std::string& s : l->to_quic)
    {
        if (skip >= s.size())
        {
            skip -= s.size();
            continue;
        }
        v[cnt].base = reinterpret_cast<uint8_t*>(s.data()) + skip;
        v[cnt].len = s.size() - skip;
        skip = 0;
        if (++cnt == n)
            break;
    }
    sid = l->sid;
    // The socket's end is the stream's, once everything before it has been handed over.
    fin = l->sock_eof && cnt == 0 && l->given == l->held_out;
    if (cnt == 0 && !fin)
        return 0;
    return static_cast<int64_t>(cnt);
}

void relay::blocked(conn& c, int64_t sid)
{
    if (leg* l = of(c); l && sid == l->sid)
        l->blocked = true;
}

void relay::shut_write(conn& c, int64_t sid)
{
    if (leg* l = of(c); l && sid == l->sid)
        l->shut = true;
}

int relay::wrote(conn& c, int64_t sid, uint64_t n)
{
    if (leg* l = of(c); l && sid == l->sid)
        l->given += n;
    return 0;
}

bool relay::open_streams(const conn& c) const
{
    const auto* rc = static_cast<const relay_conn*>(c.app.get());
    return rc && rc->l && rc->l->sid >= 0;
}

void relay::gone(conn& c)
{
    auto* rc = static_cast<relay_conn*>(c.app.get());
    leg* l = rc ? rc->l : nullptr;
    if (!l)
        return;
    rc->l = nullptr;
    l->q = nullptr;
    l->to_quic.clear();
    end_socket(*l);
}

// ─── The socket's side ──────────────────────────────────────────────────────

void relay::arm_read(leg& l)
{
    if (l.reading || l.closing || l.sock_eof || l.fd < 0 || !l.q || l.held_out > hold_max)
        return;
    l.rbuf.resize(read_size);
    l.rd = {this, l.rbuf.data(), l.fd, static_cast<uint32_t>(read_size), op_read};
    l.reading = m_loop.submit_read(l.fd, l.rbuf.data(), static_cast<uint32_t>(read_size), &l.rd);
}

void relay::arm_write(leg& l)
{
    if (l.writing || l.closing || l.fd < 0 || l.to_sock.empty())
        return;
    const std::string& s = l.to_sock.front();
    l.wr = {this, const_cast<char*>(s.data()) + l.sent, l.fd, static_cast<uint32_t>(s.size() - l.sent), op_write};
    l.writing = m_loop.submit_write(l.fd, s.data() + l.sent, static_cast<uint32_t>(s.size() - l.sent), &l.wr);
}

void relay::give_window(leg& l)
{
    if (!l.q || l.owed == 0 || l.held_in > hold_max / 2 || l.sid < 0)
        return;
    ngtcp2_conn_extend_max_stream_offset(l.q->q, l.sid, l.owed);
    ngtcp2_conn_extend_max_offset(l.q->q, l.owed);
    l.owed = 0;
    touch(*l.q);
}

void relay::maybe_close(leg& l)
{
    // The runtime ended its side and the client has everything it said: the connection is over.
    if (l.q && l.sock_eof && l.to_quic.empty() && !l.q->closing && !l.q->dead)
        close(*l.q, no_error());
}

void relay::end_socket(leg& l)
{
    if (!l.closing)
    {
        l.closing = true;
        if (l.fd >= 0 && (l.reading || l.writing))
            m_loop.submit_cancel_fd(l.fd);
    }
    maybe_free(l);
}

void relay::maybe_free(leg& l)
{
    if (!l.closing || l.reading || l.writing || l.q || l.handling)
        return;
    if (l.fd >= 0)
        m_loop.close_fd(l.fd);
    l.fd = -1;
    m_reqs.erase(&l.rd);
    m_reqs.erase(&l.wr);
    m_legs.erase(&l);
}

void relay::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    const auto it = m_reqs.find(req);
    if (it == m_reqs.end())
        return;
    leg* l = it->second;
    // The completion holds its leg: a close it leads to (the client's connection, then the socket) frees the leg once
    // it has returned, never under it, as nothing I/O still holds is freed.
    l->handling = true;
    if (req == &l->rd)
        read_done(*l, cqe->res);
    else
        write_done(*l, cqe->res);
    l->handling = false;
    maybe_free(*l);
}

void relay::read_done(leg& l, int res)
{
    l.reading = false;
    if (l.closing)
        return;
    if (res <= 0)
    {
        // The runtime's end, or an error: what it sent goes on, then the stream's end.
        l.sock_eof = true;
        if (l.q)
        {
            maybe_close(l);
            if (l.q && !l.q->dead)
                touch(*l.q);
        }
        if (!l.q)
            end_socket(l);
        return;
    }
    if (!l.q)
        return end_socket(l);
    std::string got(l.rbuf.data(), static_cast<size_t>(res));
    l.held_out += got.size();
    l.to_quic.push_back(std::move(got));
    touch(*l.q);
    arm_read(l);
}

void relay::write_done(leg& l, int res)
{
    l.writing = false;
    if (l.closing)
        return;
    if (res <= 0)
    {
        // The runtime is gone: so is the client's connection.
        if (l.q && !l.q->closing && !l.q->dead)
            close(*l.q, no_error());
        return end_socket(l);
    }
    l.sent += static_cast<size_t>(res);
    if (l.sent == l.to_sock.front().size())
    {
        l.held_in -= l.to_sock.front().size();
        l.to_sock.pop_front();
        l.sent = 0;
    }
    if (!l.to_sock.empty())
        arm_write(l);
    else if (l.fin_in)
        ::shutdown(l.fd, SHUT_WR);
    give_window(l);
}

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
