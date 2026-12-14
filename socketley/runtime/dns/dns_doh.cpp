#include "dns_doh.h"
#include "dns_instance.h"
#include "dns_resolve.h"

#include "../../shared/crypto/tls_context.h"
#include "../../shared/dns/apple_profile.h"
#include "../../shared/dns/doh_box.h"
#include "../../shared/dns/wire.h"
#include "../../shared/http/doh.h"
#include "../../shared/http/doh_h2.h"
#include "../../shared/http/doh_json.h"
#include "../../shared/http/h2_driver.h"
#include "../../shared/http/h2_session.h"
#include "../../shared/http/hpack.h"
#include "../../shared/http/mux_head.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/status.h"
#include "../../shared/ipc/daemon_client.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/net/dns_client.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/peer_uid.h"
#include "../../shared/net/tls_hello.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/thread_buffer.h"
#include "../../shared/util/wall_clock.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ctime>

#include <algorithm>
#include <charconv>
#include <chrono>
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

// An HTTP/2 stream of a connection taken over: its state for the shared driver, the request's head as the driver
// writes it, and a POST's body as its DATA brings it.
struct doh_server::h2_stream
{
    std::unique_ptr<socketley::h2::stream> h2s{std::make_unique<socketley::h2::stream>()};
    std::string head;
    std::string body;
    bool asked{false};
};

struct doh_server::h2_conn
{
    socketley::h2::session<h2_stream*> s;
    // The streams by number, which own what the session holds pointers to.
    std::unordered_map<uint32_t, std::unique_ptr<h2_stream>> owned;
    // A frame cut off by the end of a read.
    std::string frag;
};

struct doh_server::conn : socketley::http::server_conn
{
    // The server it is of: the loopback listener's, or that of the connections the entrance handed over.
    socketley::http::conn_server* srv{nullptr};
    // A connection handed over that chose HTTP/2, and whether its ALPN was looked at yet.
    std::unique_ptr<h2_conn> h2;
    bool alpn_seen{false};
    // What the entrance tells its clients of HTTP/3 (Alt-Svc), which an answer here tells them as the entrance would.
    std::string alt_svc;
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
            forwards = socketley::peer_forwards(fd, peer) ? 1 : 0;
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
      m_https(loop, handler, owner, *this, doh_connections()), m_box(std::make_unique<box_pump>(loop))
{
}

doh_server::~doh_server()
{
    close_box();
}

bool doh_server::start(uint16_t port, uint32_t shards, std::string& why)
{
    // No entrance in front (no --proxy) and a certificate of its own: the port is this runtime's to answer with TLS,
    // HTTP/2 or HTTP/1.1 by ALPN, on --bind's addresses (both families without one), as --dot is. The certificate
    // must load now: a listener that cannot finish a handshake is a port that only resets.
    m_own_tls = port && m_owner.doh_own_tls();
    if (m_own_tls)
    {
        if (!load_tls())
        {
            why = "--doh: the certificate " + std::string(m_owner.get_cert_path()) + " or its key could not be loaded";
            return false;
        }
        m_https.bound_requests();
        if (!m_https.listen_tcp(m_owner.get_bind_address(), port, shards > 1, /*loopback=*/false, why))
        {
            why = "--doh: " + why;
            return false;
        }
        m_https.start_accepting();
        // The mailbox as well, so a proxy runtime that routes the resolver's names still hands it their connections:
        // its port is no reason to turn them away.
        m_tls_wanted = true;
        if (std::string box_why; !open_box(box_why))
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the DoH mailbox could not be opened, " + box_why)
                         .c_str());
        return true;
    }
    // Loopback alone: the entrance reaches it there, and only a client of this machine may speak to it unencrypted.
    m_http.bound_requests();
    const bool ok = port ? m_http.listen_tcp(htonl(INADDR_LOOPBACK), port, shards > 1, why)
                         : m_http.listen_unix(dns_instance::doh_socket(m_owner.get_name()), why);
    if (!ok)
    {
        why = "--doh: " + why;
        return false;
    }
    m_http.start_accepting();
    // A certificate of its own, or the entrance's for its names: client connections are taken over the mailbox, and
    // their TLS, HTTP/2 and answers are this process's. Without one the entrance answers them, as before.
    m_tls_wanted = port && m_owner.get_tls() && !m_owner.get_cert_path().empty();
    if (m_tls_wanted && !load_tls())
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the certificate " +
                  std::string(m_owner.get_cert_path()) +
                  " could not be loaded yet; the entrance answers DoH's connections until it can be").c_str());
    // Without its mailbox the entrance relays every request over HTTP/1.1, as before there was one: slower, not lost.
    if (std::string box_why; !open_box(box_why))
        LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the DoH mailbox could not be opened, " + box_why +
                  "; the entrance relays DoH over HTTP/1.1").c_str());
    return true;
}

void doh_server::say_takes(int fd)
{
    const uint8_t word[socketley::dns::doh_box::answer_head] = {0, 0, 0, 0, socketley::dns::doh_box::takes_connections};
    // The connection's buffer is empty at its accept, and holds 4 MiB of answers later: a word it has no room for is
    // said again at the entrance's next connection.
    if (::send(fd, word, sizeof word, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {}
}

bool doh_server::load_tls()
{
    auto tls = std::make_unique<tls_context>();
    if (!tls->init_server(m_owner.get_cert_path(), m_owner.get_key_path()))
        return false;
    tls->check_names(m_owner.name_gate());
    tls->set_alpn({"h2"});
    m_tls = std::move(tls);
    m_https.use_tls(m_tls.get());
    return true;
}

void doh_server::stop()
{
    m_http.stop();
    m_https.stop();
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
        // An entrance hands this shard client connections only once told it takes them: the first thing it reads.
        if (m_tls)
            say_takes(fd);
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
        // A message may bring a client connection's descriptor with it.
        iovec iov{m_box_in.data(), m_box_in.size()};
        alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))];
        msghdr mh{};
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl;
        mh.msg_controllen = sizeof ctl;
        const ssize_t n = ::recvmsg(it->second.fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        int passed = -1;
        for (cmsghdr* cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm))
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len == CMSG_LEN(sizeof(int)))
                std::memcpy(&passed, CMSG_DATA(cm), sizeof passed);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
        {
            if (passed >= 0)
                ::close(passed);
            conn_close(id);
            return;
        }
        if (n < 0)
            break;
        if (passed >= 0 || (n > 0 && m_box_in[0] == socketley::dns::doh_box::kind_connection))
        {
            std::string_view alt, backlog;
            // A descriptor without its message, or a message without its descriptor, is not a connection to take.
            if (passed >= 0 && socketley::dns::doh_box::take_connection(m_box_in.data(), static_cast<size_t>(n), alt,
                                                                         backlog))
                take_connection(passed, alt, backlog);
            else if (passed >= 0)
                ::close(passed);
            continue;
        }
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
    m_https.on_loop_turn();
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
    return m_http.on_cqe(req, cqe) || m_https.on_cqe(req, cqe);
}

void doh_server::tick(int64_t now_sec)
{
    // On the wall clock a connection's last move is stamped by, not the runtime's steady one `now_sec` is of.
    const int64_t wall_now = socketley::wall::now_sec_coarse();
    m_http.sweep(wall_now, idle_secs);
    // The connections of DoH's clients are quiet for --idle-timeout, as DoT's; the entrance's pooled ones on loopback for
    // the listener's own time.
    m_https.sweep(wall_now, m_owner.get_idle_timeout() ? m_owner.get_idle_timeout() : idle_secs);
    // A certificate the entrance's ACME has still to write is looked for again, and the entrances connected meanwhile
    // are told once it is there; until then they answer DoH's connections themselves.
    if (m_tls_wanted && !m_tls && now_sec >= m_tls_retry)
    {
        m_tls_retry = now_sec + 30;
        if (load_tls())
        {
            LOG_INFO(("dns " + std::string(m_owner.get_name()) +
                      ": the certificate is there; DoH's connections are taken from the entrance").c_str());
            for (const auto& [id, c] : m_box_conns)
                say_takes(c.fd);
        }
    }
}

std::shared_ptr<socketley::http::server_conn> doh_server::make_conn()
{
    auto c = std::make_shared<conn>();
    // With its own TLS the one listener is m_https's, so every connection made is of it.
    c->srv = m_making_handed || m_own_tls ? &m_https : &m_http;
    if (m_making_handed)
        c->alt_svc = m_handed_alt_svc;
    return c;
}

socketley::http::conn_server& doh_server::server_of(const conn& c)
{
    return c.srv ? *c.srv : m_http;
}

bool doh_server::keeps_open(const socketley::http::server_conn& sc) const
{
    // An HTTP/2 session stays open between its streams, until it said GOAWAY for an error.
    const auto& c = static_cast<const conn&>(sc);
    return c.h2 && !c.h2->s.close_when_flushed;
}

bool doh_server::closes_idle(const socketley::http::server_conn& sc) const
{
    // An HTTP/2 session quiet for the idle time is closed as DoT's are, unless the resolver still owes one of its
    // streams an answer; a stream the client opened and never finished does not hold it.
    const auto& c = static_cast<const conn&>(sc);
    if (!c.h2)
        return true;
    for (const auto& [sid, st] : c.h2->owned)
        if (st->asked)
            return false;
    return true;
}

void doh_server::closing(const std::shared_ptr<socketley::http::server_conn>& sc)
{
    // The streams go with their connection; an answer found later finds none to go on.
    auto c = std::static_pointer_cast<conn>(sc);
    c->h2.reset();
}

void doh_server::take_connection(int fd, std::string_view alt_svc, std::string_view backlog)
{
    // Only a connection whose ClientHello asks for a name this resolver's certificate carries is answered: the
    // entrance hands over only those, and a process of this user that hands over another -- a name of another
    // runtime, or none -- is not answered as if it were this resolver's.
    socketley::tls_hello::hello h;
    if (!m_tls || !socketley::tls_hello::read(reinterpret_cast<const uint8_t*>(backlog.data()), backlog.size(), h) ||
        h.acme || !m_tls->certificate_names(h.sni))
    {
        ++m_c.handed_refused;
        ::close(fd);
        return;
    }
    ++m_c.handed;
    m_making_handed = true;
    m_handed_alt_svc.assign(alt_svc);
    m_https.adopt(fd, backlog);
    m_making_handed = false;
}

bool doh_server::take_profile(std::string_view path, std::string& body)
{
    static constexpr std::string_view prefix = "/profile/";
    if (!path.starts_with(prefix))
        return false;
    body.clear();
    const std::string_view token = path.substr(prefix.size());
    // A token is 26 of base32's letters and digits; anything else names no file.
    if (token.size() != 26 || !std::all_of(token.begin(), token.end(), [](char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= '2' && ch <= '7');
        }))
        return true;
    const std::string file = m_role.profiles_dir() + "/" + std::string(token);
    const int fd = ::open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return true;
    struct stat st{};
    char buf[2048];
    ssize_t n = -1;
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < static_cast<off_t>(sizeof buf) &&
        ::time(nullptr) - st.st_mtime < 86400)
        n = ::read(fd, buf, sizeof buf);
    ::close(fd);
    // Gone for every shard at once; one that finds it gone already answers 404.
    if (::unlink(file.c_str()) != 0 || n <= 0)
        return true;
    const std::string_view text(buf, static_cast<size_t>(n));
    const size_t a = text.find('\n'), b = a == std::string_view::npos ? a : text.find('\n', a + 1),
                 c = b == std::string_view::npos ? b : text.find('\n', b + 1);
    if (c == std::string_view::npos)
        return true;
    socketley::dns::apple_profile::spec sp;
    sp.runtime = std::string(m_owner.get_name());
    sp.device = std::string(text.substr(0, a));
    sp.doh = text.substr(a + 1, b - a - 1) == "https";
    sp.server = std::string(text.substr(b + 1, c - b - 1));
    body = socketley::dns::apple_profile::make(sp);
    ++m_c.profiles;
    return true;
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
    // A connection handed over chose HTTP/2 or not in its handshake, which is over by the time it brings a request.
    if (c->ssl && !c->alpn_seen && c->handshaken)
    {
        c->alpn_seen = true;
        if (tls_context::negotiated_h2(c->ssl))
            h2_open(*c);
    }
    if (c->h2)
    {
        h2_serve(c);
        return;
    }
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
        std::string content_type, xff, accept;
        const int r = socketley::http::take_request(*c, max_head, max_body, v, refusal,
                                                    [&](std::string_view f, std::string_view value) {
            if (header_name_equals(f, "content-type", 12))
                content_type.assign(value);
            else if (header_name_equals(f, "accept", 6))
                accept.assign(value);
            else if (header_name_equals(f, "x-forwarded-for", 15))
                xff.assign(value);
        }, [] { return true; });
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
        if (std::string profile; take_profile(v.path, profile))
        {
            c->in.consume(v.head_len + v.body_len);
            c->keep_alive = !v.close;
            if (profile.empty())
                respond(*c, 404, "text/plain", "this link was used already, or is older than a day\n");
            else
                respond(*c, 200, socketley::dns::apple_profile::media_type, profile);
            continue;
        }
        namespace doh_json = socketley::http::doh_json;
        const bool json = method == "GET" && (v.path == doh_json::path || (ours && doh_json::wanted(query, accept)));
        c->in.consume(v.head_len + v.body_len);
        c->keep_alive = !v.close;
        if (!ours && !json)
        {
            respond(*c, 404, "text/plain", "DNS is asked at /dns-query\n");
            continue;
        }
        std::string msg, json_name;
        uint16_t json_type = 0;
        if (const int status = json ? doh_json::take_query(query, msg, json_name, json_type)
                                    : socketley::http::doh::take_query(method, query, content_type, body, msg);
            status != 0)
        {
            ++m_c.refused;
            respond(*c, status, "text/plain",
                    status == 415 ? "a POST carries application/dns-message\n"
                    : status == 405 ? "DNS is asked by GET or POST\n"
                    : json          ? "a JSON question names a name, and a type such as A or 28\n"
                                    : "the request carries no DNS message\n");
            continue;
        }
        (method == "GET" ? m_c.get : m_c.post) += 1;
        if (json)
            ++m_c.json;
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
            if (json)
                respond(*c, 200, doh_json::media_type, doh_json::answer(out, n, json_name, json_type),
                        socketley::http::doh::max_age(out, n));
            else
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
        m_role.resolve(q, msg.size(), client, transport::doh,
                       [this, weak, json, json_name, json_type](const uint8_t* m, size_t len) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (len > 0 && json)
                respond(*cc, 200, socketley::http::doh_json::media_type,
                        socketley::http::doh_json::answer(m, len, json_name, json_type),
                        socketley::http::doh::max_age(m, len));
            else if (len > 0)
                respond(*cc, 200, socketley::http::doh::media_type,
                        std::string_view(reinterpret_cast<const char*>(m), len),
                        socketley::http::doh::max_age(m, len));
            else
                respond(*cc, 502, "text/plain", "no answer was found\n");
            cc->waiting = false;
            if (!cc->in_serve)
                server_of(*cc).resume(cc);
        }, device);
        if (c->waiting)
            return;
    }
}

// ─── HTTP/2 on a connection taken over ──────────────────────────────────────
//
// A stream is answered where its frames are read: its head and body taken as they come, its DNS message asked of the
// resolver as the listener asks it, and the answer framed as this stream's HEADERS and DATA on the connection. A
// stream is a few strings and the driver's state -- no connection of its own, no request written as HTTP/1.1.

void doh_server::h2_open(conn& c)
{
    namespace h2 = socketley::h2;
    c.h2 = std::make_unique<h2_conn>();
    auto& s = c.h2->s;
    h2::fit_to_path(s, c.fd);
    s.began = s.window_start = std::chrono::steady_clock::now();
    // A stream keeps the window it starts with, 65535 bytes, which no DNS message passes; the connection's is opened
    // to what its streams may hold at once.
    h2::put_settings(s.ctl, {{h2::MAX_CONCURRENT_STREAMS, s.max_live},
                             {h2::MAX_HEADER_LIST_SIZE, static_cast<uint32_t>(max_head)},
                             {h2::ENABLE_PUSH, 0}});
    h2::put_window_update(s.ctl, 0, h2::conn_window - h2::default_window);
}

void doh_server::h2_serve(const std::shared_ptr<conn>& c)
{
    namespace h2 = socketley::h2;
    struct host
    {
        doh_server* srv;
        const std::shared_ptr<conn>& c;

        bool gone() const { return c->dead || !c->h2; }
        void close_now()
        {
            // Not HTTP/2 after all: nothing is answered, and the connection ends once what it was sent has gone.
            c->h2->s.dying = true;
            c->h2->s.close_when_flushed = true;
            c->keep_alive = false;
        }
        void want_more() {}
        void conn_error(uint32_t code) { srv->h2_goaway(*c, code); }
        void stream_gone(h2_stream* h) { srv->h2_forget(*c, h->h2s->sid); }
        void body(h2_stream* h, std::string_view d)
        {
            auto& s = c->h2->s;
            h2::give_back(s, static_cast<uint32_t>(d.size()));
            if (h->asked)
                return;
            if (h->body.size() + d.size() > max_body)
            {
                h->asked = true;
                srv->h2_answer(c, h->h2s->sid, 413, "text/plain", "a DNS message is at most 65535 bytes\n", -1);
                return;
            }
            h->body.append(d);
            if (h->h2s->remote_closed)
                srv->h2_ask(c, h->h2s->sid);
        }
        void body_end(h2_stream* h)
        {
            if (!h->asked)
                srv->h2_ask(c, h->h2s->sid);
        }
        h2_stream* make(uint32_t sid)
        {
            auto& slot = c->h2->owned[sid];
            slot = std::make_unique<h2_stream>();
            return slot.get();
        }
        void start(h2_stream* h, socketley::mux::request& mr, int answer_status)
        {
            ++srv->m_c.h2_streams;
            if (answer_status != 0)
            {
                h->asked = true;
                srv->h2_answer(c, h->h2s->sid, answer_status, "text/plain", "the request could not be read\n", -1);
                return;
            }
            h->head = std::move(mr.line);
            if (h->h2s->remote_closed)
                srv->h2_ask(c, h->h2s->sid);
        }
        void count(h2::event) {}
    } h{this, c};

    // Answers found at once are framed as the frames are read and sent once the server's serve() returns.
    c->in_serve = true;
    const std::string_view in = c->in.view();
    h2::feed(c->h2->s, c->h2->frag, in.data(), in.size(), max_head, h);
    // The driver keeps a frame cut off by the end of the bytes in `frag`, so every byte is taken off.
    c->in.consume(in.size());
    if (!c->dead && c->h2)
        h2_schedule(c);
    c->in_serve = false;
}

void doh_server::h2_ask(const std::shared_ptr<conn>& c, uint32_t sid)
{
    namespace doh = socketley::http::doh;
    const auto it = c->h2->owned.find(sid);
    if (it == c->h2->owned.end())
        return;
    h2_stream& st = *it->second;
    st.asked = true;
    ++m_c.requests;
    // "GET /dns-query?dns=... HTTP/1.1", as the driver writes the stream's pseudo-headers (shared/http/doh_h2.h).
    {
        const size_t sp1 = st.head.find(' ');
        const size_t sp2 = sp1 == std::string::npos ? sp1 : st.head.find(' ', sp1 + 1);
        if (sp2 != std::string::npos)
        {
            const std::string_view target = std::string_view(st.head).substr(sp1 + 1, sp2 - sp1 - 1);
            if (std::string profile; take_profile(target.substr(0, target.find('?')), profile))
            {
                if (profile.empty())
                    h2_answer(c, sid, 404, "text/plain", "this link was used already, or is older than a day\n", -1);
                else
                    h2_answer(c, sid, 200, socketley::dns::apple_profile::media_type, profile, -1);
                return;
            }
        }
    }
    doh::stream_question q;
    if (const int status = doh::take_stream(st.head, st.body, q); status != 0)
    {
        if (status != 404)
            ++m_c.refused;
        h2_answer(c, sid, status, "text/plain",
                  status == 404   ? "DNS is asked at /dns-query\n"
                  : status == 415 ? "a POST carries application/dns-message\n"
                  : status == 405 ? "DNS is asked by GET or POST\n"
                  : q.json        ? "a JSON question names a name, and a type such as A or 28\n"
                                  : "the request carries no DNS message\n", -1);
        return;
    }
    (q.get ? m_c.get : m_c.post) += 1;
    if (q.json)
        ++m_c.json;
    std::string().swap(st.body);
    // The client is the connection's own far end: the entrance handed the socket over, so no field has to say who.
    const sockaddr_storage client = c->peer;
    const std::string& device = q.device;
    const std::string& msg = q.msg;
    if (!m_role.admits(client, device))
    {
        ++m_c.forbidden;
        h2_answer(c, sid, 403, "text/plain", "this resolver does not answer this client\n", -1);
        return;
    }
    const auto* qm = reinterpret_cast<const uint8_t*>(msg.data());
    struct doh_h2_answer_site;
    uint8_t* const out = socketley::thread_buffer<uint8_t, max_message, doh_h2_answer_site>();
    size_t len = 0;
    const auto o = m_role.serve(qm, msg.size(), client, transport::doh, out, max_message, len, device);
    if (o == resolve_role::outcome::answered && len > 0)
    {
        if (q.json)
            h2_answer(c, sid, 200, socketley::http::doh_json::media_type,
                      socketley::http::doh_json::answer(out, len, q.json_name, q.json_type), doh::max_age(out, len));
        else
            h2_answer(c, sid, 200, doh::media_type, std::string_view(reinterpret_cast<const char*>(out), len),
                      doh::max_age(out, len));
        return;
    }
    if (o != resolve_role::outcome::miss)
    {
        h2_answer(c, sid, 400, "text/plain", "the DNS message is not a query\n", -1);
        return;
    }
    // Found later: the stream waits, and the session's other streams go on meanwhile.
    std::weak_ptr<conn> weak = c;
    const bool json = q.json;
    std::string json_name = json ? q.json_name : std::string();
    const uint16_t json_type = q.json_type;
    m_role.resolve(qm, msg.size(), client, transport::doh,
                   [this, weak, sid, json, json_name = std::move(json_name), json_type](const uint8_t* m, size_t l) {
        auto cc = weak.lock();
        if (!cc || cc->dead || !cc->h2)
            return;
        if (l > 0 && json)
            h2_answer(cc, sid, 200, socketley::http::doh_json::media_type,
                      socketley::http::doh_json::answer(m, l, json_name, json_type),
                      socketley::http::doh::max_age(m, l));
        else if (l > 0)
            h2_answer(cc, sid, 200, socketley::http::doh::media_type,
                      std::string_view(reinterpret_cast<const char*>(m), l), socketley::http::doh::max_age(m, l));
        else
            h2_answer(cc, sid, 502, "text/plain", "no answer was found\n", -1);
        if (!cc->dead && cc->h2)
            h2_schedule(cc);
    }, device);
}

void doh_server::h2_answer(const std::shared_ptr<conn>& c, uint32_t sid, int status, std::string_view type,
                           std::string_view body, int64_t max_age)
{
    if (!c->h2)
        return;
    auto& s = c->h2->s;
    const auto it = c->h2->owned.find(sid);
    if (it == c->h2->owned.end())
        return;
    socketley::http::doh::frame_stream_answer(s, *it->second->h2s, status, type, body, max_age, c->alt_svc);
}

void doh_server::h2_schedule(const std::shared_ptr<conn>& c)
{
    namespace h2 = socketley::h2;
    if (!c->h2 || c->dead)
        return;
    auto& s = c->h2->s;
    std::vector<uint32_t> ended;
    h2::drain(s, c->out, c->unsent(), s.out_high, [](h2_stream*) {},
              [&](h2_stream* h) { ended.push_back(h->h2s->sid); }, [](h2_stream*) {});
    for (const uint32_t sid : ended)
    {
        s.streams.erase(sid);
        c->h2->owned.erase(sid);
    }
    // Inside serve() the server flushes once it returns; an answer found later is sent now.
    if (!c->in_serve && !c->out.empty())
        server_of(*c).flush(c);
}

void doh_server::h2_goaway(conn& c, uint32_t code)
{
    namespace h2 = socketley::h2;
    if (!c.h2)
        return;
    auto& s = c.h2->s;
    if (!s.goaway_sent)
        h2::put_goaway(s.ctl, s.last_sid, code);
    s.goaway_sent = true;
    if (code != h2::NO_ERROR)
    {
        s.dying = true;
        s.close_when_flushed = true;
        c.keep_alive = false;
    }
}

void doh_server::h2_forget(conn& c, uint32_t sid)
{
    if (!c.h2)
        return;
    c.h2->s.streams.erase(sid);
    c.h2->owned.erase(sid);
}

}   // namespace socketley::dns
