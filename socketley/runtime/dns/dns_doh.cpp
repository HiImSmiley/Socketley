#include "dns_doh.h"
#include "dns_instance.h"
#include "dns_resolve.h"

#include "../../shared/dns/doh_box.h"
#include "../../shared/dns/wire.h"
#include "../../shared/http/doh.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/status.h"
#include "../../shared/ipc/daemon_client.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/net/dns_client.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/peer_uid.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/thread_buffer.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>

namespace socketley::dns
{

namespace
{

constexpr size_t max_head = 8192;
// A GET's query string and a POST's body: a DNS message of 65535 bytes, in base64url for a GET.
constexpr size_t max_body = 65535;
constexpr int64_t idle_secs = 30;

// The address the entrance last put in X-Forwarded-For, the one it saw the client connect from.
bool forwarded_client(std::string_view xff, sockaddr_storage& out)
{
    const std::string_view last = http_last_forwarded_hop(xff);
    if (last.empty() || last.size() >= INET6_ADDRSTRLEN)
        return false;
    const std::string s(last);
    out = sockaddr_storage{};
    if (auto* a4 = reinterpret_cast<sockaddr_in*>(&out); ::inet_pton(AF_INET, s.c_str(), &a4->sin_addr) == 1)
    {
        a4->sin_family = AF_INET;
        return true;
    }
    if (auto* a6 = reinterpret_cast<sockaddr_in6*>(&out); ::inet_pton(AF_INET6, s.c_str(), &a6->sin6_addr) == 1)
    {
        a6->sin6_family = AF_INET6;
        return true;
    }
    return false;
}

}   // namespace

struct doh_server::conn : socketley::http::server_conn
{
    // Inside serve(), where an answer found at once is written in order and the loop goes on.
    bool in_serve{false};
    // Whether the far end is the entrance, or another process of this user, root or the daemon's account, whose
    // X-Forwarded-For is believed: -1 until a request carries the field, then learnt once for the connection.
    int8_t forwards{-1};

    // Any local user may connect to a DoH port on 127.0.0.1 and name any address in the field, and with it another
    // group's views and rules; the peer's own socket says whose process it is (peer_uid.h), as the mailbox's does.
    bool believes_forwarded()
    {
        if (forwards < 0)
        {
            uid_t uid = 0;
            forwards = socketley::local_peer_uid(fd, peer, uid) && socketley::peer_trusted(uid) ? 1 : 0;
        }
        return forwards == 1;
    }
};

namespace
{

// The connections the DoH listener takes: as many as its client, the entrance, opens -- one a request under way, and
// those it keeps pooled -- up to half the descriptors the process may open. A fixed 256 was passed by 128 HTTP/2
// clients, and a connection past it was accepted and closed at once, which the entrance did not answer for.
size_t doh_connections()
{
    rlimit nofile{};
    if (::getrlimit(RLIMIT_NOFILE, &nofile) != 0 || nofile.rlim_cur == RLIM_INFINITY)
        return 16384;
    return std::max<size_t>(256, nofile.rlim_cur / 2);
}

}   // namespace

// The DoH mailbox's waits on the ring, under an owner of their own, so the runtime's dispatch never sees them.
struct doh_server::box_pump final : io_handler
{
    explicit box_pump(event_loop& l) : loop(l), io(l, this) {}
    void on_cqe(struct io_uring_cqe* cqe) override { io.on_cqe(cqe); }
    event_loop& loop;
    socketley::file_io io;
};

doh_server::doh_server(dns_instance& owner, event_loop& loop, io_handler* handler, resolve_role& role)
    : m_owner(owner), m_role(role), m_http(loop, handler, owner, *this, doh_connections()),
      m_box(std::make_unique<box_pump>(loop))
{
}

doh_server::~doh_server()
{
    close_box();
}

bool doh_server::start(uint16_t port, uint32_t shards, std::string& why)
{
    // Loopback alone: the entrance reaches it there, and only a client of this machine may speak to it unencrypted.
    const bool ok = port ? m_http.listen_tcp(htonl(INADDR_LOOPBACK), port, shards > 1, why)
                         : m_http.listen_unix(dns_instance::doh_socket(m_owner.get_name()), why);
    if (!ok)
    {
        why = "--doh: " + why;
        return false;
    }
    m_http.start_accepting();
    // Without its mailbox the entrance relays every request over HTTP/1.1, as before there was one: slower, not lost.
    if (std::string box_why; !open_box(box_why))
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the DoH mailbox could not be opened, " + box_why +
                  "; the entrance relays DoH over HTTP/1.1").c_str());
    return true;
}

void doh_server::stop()
{
    m_http.stop();
    close_box();
}

void doh_server::close_box()
{
    for (auto& [id, c] : m_box_conns)
        if (c.fd >= 0)
            ::close(c.fd);
    m_box_conns.clear();
    if (m_box_fd >= 0)
    {
        ::close(m_box_fd);
        m_box_fd = -1;
        ::unlink(m_box_path.c_str());
    }
    // A wait still owed names the pump, so a pump with one is kept for the process's life, where it stays reachable:
    // the listener's accept wait is always armed, and a pump let go of every stop was a leak a stop.
    if (m_box)
    {
        m_box->loop.deregister_owner(m_box.get());
        if (m_box->io.inflight() > 0)
        {
            static auto* const kept = new std::vector<std::unique_ptr<box_pump>>();
            kept->push_back(std::move(m_box));
        }
        m_box.reset();
    }
}

bool doh_server::open_box(std::string& why)
{
    if (!m_box)
        return false;
    const std::filesystem::path dir =
        resolver_mailbox_dir(socketley_paths::resolve().socket_path.string(), m_owner.get_name());
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    m_box_path = (dir / socketley::dns::doh_box::socket_name(m_owner.get_shard_index())).string();
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (m_box_path.size() >= sizeof a.sun_path)
    {
        why = m_box_path + " is too long a path for a unix socket";
        return false;
    }
    std::memcpy(a.sun_path, m_box_path.c_str(), m_box_path.size() + 1);
    m_box_fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_box_fd < 0)
    {
        why = std::strerror(errno);
        return false;
    }
    ::unlink(m_box_path.c_str());
    if (::bind(m_box_fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(m_box_fd, 64) != 0)
    {
        why = m_box_path + ": " + std::strerror(errno);
        ::close(m_box_fd);
        m_box_fd = -1;
        return false;
    }
    ::chmod(m_box_path.c_str(), 0660);
    m_box_in.resize(socketley::dns::doh_box::question_head + 255 + max_message);
    m_box_out.resize(socketley::dns::doh_box::answer_head + max_message);
    arm_box();
    return true;
}

void doh_server::arm_box()
{
    if (m_box_armed || m_box_fd < 0 || !m_box)
        return;
    m_box_armed = m_box->io.poll(m_box_fd, POLLIN, [this](int64_t) {
        m_box_armed = false;
        box_accept();
    });
}

void doh_server::box_accept()
{
    if (m_box_fd < 0)
        return;
    for (;;)
    {
        const int fd = ::accept4(m_box_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
            break;
        // Only this user, root and the packaged daemon's account may hand a question over, and name its client: the
        // credentials of the process that connected, which the kernel took at its connect.
        ucred cr{};
        socklen_t len = sizeof cr;
        if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || !socketley::peer_trusted(cr.uid))
        {
            ::close(fd);
            continue;
        }
        // Answers wait in this socket's send buffer until the entrance reads them.
        const int big = 4 << 20;
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        const uint64_t id = ++m_box_next;
        m_box_conns[id].fd = fd;
        arm_conn(id);
    }
    arm_box();
}

void doh_server::arm_conn(uint64_t id)
{
    const auto it = m_box_conns.find(id);
    if (it == m_box_conns.end() || it->second.armed || !m_box)
        return;
    it->second.armed = m_box->io.poll(it->second.fd, POLLIN, [this, id](int64_t) {
        if (const auto c = m_box_conns.find(id); c != m_box_conns.end())
            c->second.armed = false;
        conn_ready(id);
    });
    if (!it->second.armed)
        conn_close(id);
}

void doh_server::conn_close(uint64_t id)
{
    const auto it = m_box_conns.find(id);
    if (it == m_box_conns.end())
        return;
    // A wait still armed on it ends with the close, and finds the connection gone.
    ::close(it->second.fd);
    m_box_conns.erase(it);
}

void doh_server::conn_ready(uint64_t id)
{
    // A batch a wake, so a flood of questions lets the loop's other work have its turn between batches.
    for (int k = 0; k < 64; ++k)
    {
        const auto it = m_box_conns.find(id);
        if (it == m_box_conns.end())
            return;
        const ssize_t n = ::recv(it->second.fd, m_box_in.data(), m_box_in.size(), MSG_DONTWAIT);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
        {
            conn_close(id);
            return;
        }
        if (n < 0)
            break;
        box_question(id, m_box_in.data(), static_cast<size_t>(n));
    }
    arm_conn(id);
}

void doh_server::box_question(uint64_t id, const uint8_t* d, size_t n)
{
    namespace box = socketley::dns::doh_box;
    box::question q;
    if (!box::take_question(d, n, q))
        return;
    ++m_c.requests;
    ++m_c.direct;
    ((q.flags & box::flag_post) ? m_c.post : m_c.get) += 1;
    uint8_t head[box::answer_head];
    const std::string device(q.device);
    if (!m_role.admits(q.client, device))
    {
        ++m_c.forbidden;
        box::put_answer_head(head, q.ticket, box::verdict::forbidden);
        box_send(id, head, nullptr, 0);
        return;
    }
    uint8_t* const out = m_box_out.data() + box::answer_head;
    size_t len = 0;
    const auto o = m_role.serve(q.msg, q.len, q.client, transport::doh, out, max_message, len, device);
    if (o == resolve_role::outcome::answered && len > 0)
    {
        box::put_answer_head(m_box_out.data(), q.ticket, box::verdict::answered);
        box_send(id, m_box_out.data(), out, len);
        return;
    }
    if (o != resolve_role::outcome::miss)
    {
        box::put_answer_head(head, q.ticket, box::verdict::not_a_query);
        box_send(id, head, nullptr, 0);
        return;
    }
    const uint32_t ticket = q.ticket;
    m_role.resolve(q.msg, q.len, q.client, transport::doh, [this, id, ticket](const uint8_t* m, size_t l) {
        uint8_t h[box::answer_head];
        box::put_answer_head(h, ticket, l > 0 ? box::verdict::answered : box::verdict::no_answer);
        box_send(id, h, m, l);
    }, device);
}

void doh_server::box_send(uint64_t id, const uint8_t* head, const uint8_t* msg, size_t len)
{
    namespace box = socketley::dns::doh_box;
    const auto it = m_box_conns.find(id);
    if (it == m_box_conns.end())
        return;   // an entrance gone: nobody to answer
    box_conn& c = it->second;
    // Kept for the end of the turn (on_loop_turn), which sends what the turn answered on this connection together:
    // the entrance then wakes once for them, not once for each.
    std::string w(reinterpret_cast<const char*>(head), box::answer_head);
    if (len > 0)
        w.append(reinterpret_cast<const char*>(msg), len);
    c.owed.push_back(std::move(w));
    if (!c.dirty)
    {
        c.dirty = true;
        m_box_dirty.push_back(id);
    }
}

void doh_server::on_loop_turn()
{
    m_http.on_loop_turn();
    if (m_box_dirty.empty())
        return;
    std::vector<uint64_t> due;
    due.swap(m_box_dirty);
    for (const uint64_t id : due)
        box_flush(id);
}

void doh_server::box_flush(uint64_t id)
{
    const auto it = m_box_conns.find(id);
    if (it == m_box_conns.end())
        return;
    box_conn& c = it->second;
    c.dirty = false;
    while (!c.owed.empty())
    {
        constexpr size_t batch = 64;
        mmsghdr mm[batch];
        iovec iov[batch];
        size_t n = 0;
        for (auto o = c.owed.begin(); o != c.owed.end() && n < batch; ++o, ++n)
        {
            iov[n] = {o->data(), o->size()};
            mm[n] = {};
            mm[n].msg_hdr.msg_iov = &iov[n];
            mm[n].msg_hdr.msg_iovlen = 1;
        }
        const int sent = ::sendmmsg(c.fd, mm, static_cast<unsigned>(n), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0)
        {
            if (errno == EAGAIN || errno == ENOBUFS)
                break;
            conn_close(id);
            return;
        }
        c.owed.erase(c.owed.begin(), c.owed.begin() + sent);
        if (static_cast<size_t>(sent) < n)
            break;
    }
    // The entrance has not read what it was sent yet: the rest goes once the connection has room again.
    if (!c.owed.empty() && !c.out_armed && m_box)
        c.out_armed = m_box->io.poll(c.fd, POLLOUT, [this, id](int64_t) {
            if (const auto f = m_box_conns.find(id); f != m_box_conns.end())
                f->second.out_armed = false;
            box_flush(id);
        });
}

bool doh_server::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    return m_http.on_cqe(req, cqe);
}

void doh_server::tick(int64_t now_sec)
{
    m_http.sweep(now_sec, idle_secs);
}

std::shared_ptr<socketley::http::server_conn> doh_server::make_conn()
{
    return std::make_shared<conn>();
}

void doh_server::respond(conn& c, int status, std::string_view type, std::string_view body, uint32_t max_age)
{
    std::string& o = c.out;
    o += "HTTP/1.1 ";
    o += std::to_string(status);
    o += ' ';
    o += socketley::http::status_text(status);
    o += "\r\nContent-Type: ";
    o += type;
    o += "\r\nContent-Length: ";
    o += std::to_string(body.size());
    if (status == 200)
    {
        // RFC 8484 5.1: an HTTP cache keeps the answer no longer than its records' smallest TTL.
        o += "\r\nCache-Control: max-age=";
        o += std::to_string(max_age);
    }
    else
        o += "\r\nCache-Control: no-store";
    if (!c.keep_alive)
        o += "\r\nConnection: close";
    o += "\r\n\r\n";
    o += body;
}

void doh_server::serve(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<conn>(sc);
    c->in_serve = true;
    struct leaving
    {
        conn& c;
        ~leaving() { c.in_serve = false; }
    } left{*c};
    while (socketley::http::conn_server::takes_more(*c))
    {
        socketley::http::request_view v;
        int refusal = 400;
        std::string content_type, xff;
        const int r = socketley::http::take_request(c->in, max_head, max_body, v, refusal,
                                                    [&](std::string_view f, std::string_view value) {
            if (header_name_equals(f, "content-type", 12))
                content_type.assign(value);
            else if (header_name_equals(f, "x-forwarded-for", 15))
                xff.assign(value);
        });
        if (r == 0)
            return;
        if (r < 0)
        {
            c->keep_alive = false;
            respond(*c, refusal, "text/plain", "the request could not be read\n");
            return;
        }
        ++m_c.requests;
        const std::string method(v.method), query(v.query);
        const std::string body(c->in.view(v.head_len, v.body_len));
        const bool ours = v.path == socketley::http::doh::path ||
                          (v.path.size() > socketley::http::doh::path.size() &&
                           v.path.substr(0, socketley::http::doh::path.size() + 1) == "/dns-query/");
        c->in.consume(v.head_len + v.body_len);
        c->keep_alive = !v.close;
        if (!ours)
        {
            respond(*c, 404, "text/plain", "DNS is asked at /dns-query\n");
            continue;
        }
        std::string msg;
        if (const int status = socketley::http::doh::take_query(method, query, content_type, body, msg); status != 0)
        {
            ++m_c.refused;
            respond(*c, status, "text/plain",
                    status == 415 ? "a POST carries application/dns-message\n"
                    : status == 405 ? "DNS is asked by GET or POST\n"
                                    : "the request carries no DNS message\n");
            continue;
        }
        (method == "GET" ? m_c.get : m_c.post) += 1;
        // The client is the one the entrance saw, when it is the entrance that asks: 127.0.0.1 or ::1, and not the
        // rest of 127/8, from which a tunnel hands its visitors on, or the socket of --doh unix, which is this user's.
        sockaddr_storage client = c->peer;
        if (!xff.empty() && (c->peer.ss_family == AF_UNIX || is_entrance_hop(c->peer)) && c->believes_forwarded())
            if (sockaddr_storage f; forwarded_client(xff, f))
                client = f;
        // /dns-query/<id> names a device of the policy.
        const std::string device(v.path.size() > socketley::http::doh::path.size() + 1
                                     ? v.path.substr(socketley::http::doh::path.size() + 1)
                                     : std::string_view{});
        if (!m_role.admits(client, device))
        {
            ++m_c.forbidden;
            respond(*c, 403, "text/plain", "this resolver does not answer this client\n");
            continue;
        }
        const auto* q = reinterpret_cast<const uint8_t*>(msg.data());
        // The answer written into the thread's scratch and copied into the response: a buffer of max_message made
        // and cleared for each request was 64 KiB of memset an answer of a hundred bytes paid for.
        struct doh_answer_site;
        uint8_t* const out = socketley::thread_buffer<uint8_t, max_message, doh_answer_site>();
        size_t n = 0;
        const auto o = m_role.serve(q, msg.size(), client, transport::doh, out, max_message, n, device);
        if (o == resolve_role::outcome::answered && n > 0)
        {
            respond(*c, 200, socketley::http::doh::media_type,
                    std::string_view(reinterpret_cast<const char*>(out), n), socketley::http::doh::max_age(out, n));
            continue;
        }
        if (o != resolve_role::outcome::miss)
        {
            respond(*c, 400, "text/plain", "the DNS message is not a query\n");
            continue;
        }
        // Found later: this connection's next request waits behind it, as HTTP/1.1 answers in order.
        c->waiting = true;
        std::weak_ptr<conn> weak = c;
        m_role.resolve(q, msg.size(), client, transport::doh, [this, weak](const uint8_t* m, size_t len) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (len > 0)
                respond(*cc, 200, socketley::http::doh::media_type,
                        std::string_view(reinterpret_cast<const char*>(m), len),
                        socketley::http::doh::max_age(m, len));
            else
                respond(*cc, 502, "text/plain", "no answer was found\n");
            cc->waiting = false;
            if (!cc->in_serve)
                m_http.resume(cc);
        }, device);
        if (c->waiting)
            return;
    }
}

}   // namespace socketley::dns
