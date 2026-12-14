#include "conn_server.h"
#include "../util/invariants.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <utility>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <netinet/tcp.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../crypto/tls_context.h"
#include "../net/address_key.h"
#include "../net/socket_tuning.h"
#include "../net/tcp_listen.h"
#include "../runtime/runtime_instance.h"
#include "../util/logging.h"
#include "../util/settings.h"
#include "../util/wall_clock.h"

namespace socketley::http
{

// A recv that fills one of the ring's buffers is the read that grows a connection's own buffer.
static_assert(conn_server::ring.bytes == 16384, "the ring's buffer is the first read size of server_conn::rbuf");


conn_server::conn_server(event_loop& loop, io_handler* owner, runtime_instance& rt, conn_hooks& hooks,
                         size_t max_conns)
    : m_loop(loop), m_owner(owner), m_rt(rt), m_hooks(hooks), m_max_conns(max_conns), m_reads(loop, ring)
{
}

void conn_server::bound_requests(size_t unfinished_max)
{
    m_bounded = true;
    m_unfinished_max = unfinished_max;
    m_gate = m_rt.name_gate();
}

bool conn_server::bind_one(int family, const sockaddr* a, socklen_t len, uint16_t port, bool shared, int& out,
                           std::string& why)
{
    return socketley::net::listen_one(m_rt, family, a, len, port, shared, m_freebind, out, why);
}

bool conn_server::listen_tcp(std::string_view bind, uint16_t port, bool shared, bool loopback, std::string& why)
{
    return socketley::net::listen_dual(m_rt, bind, port, shared, loopback, m_freebind, m_listen_fd, m_listen6_fd, why);
}

bool conn_server::listen_tcp(uint32_t addr, uint16_t port, bool shared, std::string& why)
{
    m_listen_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_listen_fd < 0)
    {
        why = std::string("no socket: ") + std::strerror(errno);
        return false;
    }
    int one = 1;
    ::setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    // Every shard binds the port, and the kernel spreads the connections over them.
    if (shared)
        ::setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = addr;
    a.sin_port = htons(port);
    const auto* at = reinterpret_cast<sockaddr*>(&a);
    const int bound = m_rt.get_state() == runtime_running ? ::bind(m_listen_fd, at, sizeof a)
                                                          : socketley::net::bind_waiting(m_listen_fd, at, sizeof a);
    if (bound < 0 || ::listen(m_listen_fd, socket_tuning::listen_backlog) < 0)
    {
        why = "port " + std::to_string(port) + " could not be bound: " + std::strerror(errno);
        ::close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }
    // Nodelay, keepalive and --congestion, which every accepted socket inherits from the listener.
    socket_tuning::tcp_listener_defaults(m_listen_fd, 0, 0);
    if (!m_rt.apply_congestion(m_listen_fd))
    {
        why = "--congestion " + m_rt.get_congestion() + " was refused";
        ::close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }
    return true;
}

bool conn_server::listen_unix(const std::string& path, std::string& why)
{
    sockaddr_un a{};
    if (path.size() >= sizeof a.sun_path)
    {
        why = "the socket path " + path + " is too long";
        return false;
    }
    m_listen_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_listen_fd < 0)
    {
        why = std::string("no socket: ") + std::strerror(errno);
        return false;
    }
    a.sun_family = AF_UNIX;
    std::memcpy(a.sun_path, path.data(), path.size());
    ::unlink(path.c_str());
    if (::bind(m_listen_fd, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0 || ::chmod(path.c_str(), 0660) < 0 ||
        ::listen(m_listen_fd, socket_tuning::listen_backlog) < 0)
    {
        why = path + " could not be bound: " + std::strerror(errno);
        ::close(m_listen_fd);
        m_listen_fd = -1;
        return false;
    }
    m_unix_path = path;
    return true;
}

std::shared_ptr<server_conn> conn_server::dial(const sockaddr_storage& addr, socklen_t len, std::string& why,
                                              uint32_t from_v4)
{
    if (m_stopped)
    {
        why = "stopped";
        return nullptr;
    }
    const int fd = ::socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        why = std::string("no socket: ") + std::strerror(errno);
        return nullptr;
    }
    if (from_v4 != 0 && addr.ss_family == AF_INET)
    {
        // The port is left to the connect, so a source address takes no port of its own from the ephemeral range.
        int one = 1;
        ::setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof one);
        sockaddr_in from{};
        from.sin_family = AF_INET;
        from.sin_addr.s_addr = from_v4;
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&from), sizeof from) < 0)
        {
            why = std::string("no source address: ") + std::strerror(errno);
            ::close(fd);
            return nullptr;
        }
    }
    ensure_ring();
    auto c = m_hooks.make_conn();
    c->id = m_next_id++;
    c->fd = fd;
    c->peer = addr;
    c->last = wall::now_sec_coarse();
    if (addr.ss_family != AF_UNIX)
    {
        int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        // A dialled peer that goes without a FIN is found by the same probes as an accepted one.
        socket_tuning::keepalive_dead_peer(fd);
        // A dialled connection sends as much as an accepted one, so --congestion is its too; a refusal is said once,
        // here when no listener said it at the start.
        if (socket_tuning::congestion(fd, m_rt.get_congestion()) != 0 && m_listen_fd < 0 &&
            !std::exchange(m_congestion_said, true) && !m_rt.apply_congestion(fd)) {}
    }
    c->cn = io_request{};
    c->cn.owner = m_owner;
    c->cn.buffer = reinterpret_cast<char*>(c.get());
    c->cn.fd = fd;
    c->cn.type = op_connect;
    c->cn_pending = m_loop.submit_connect(fd, reinterpret_cast<const sockaddr*>(&c->peer), len, &c->cn);
    if (!c->cn_pending)
    {
        ::close(fd);
        why = "the ring is full";
        return nullptr;
    }
    m_conns.emplace(c->id, c);
    m_rt.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
    return c;
}

void conn_server::connect_done(const std::shared_ptr<server_conn>& c, int res)
{
    c->cn_pending = false;
    if (c->dead)
    {
        forget_if_idle(c);
        return;
    }
    m_hooks.connected(c, res);
    if (res < 0)
    {
        close_conn(c);
        return;
    }
    if (!c->dead)
    {
        arm_read(c);
        flush(c);
    }
}

void conn_server::forget_if_idle(const std::shared_ptr<server_conn>& c)
{
    if (!c->rd.pending && !c->wr_pending && !c->cn_pending && !c->pl_pending)
        std::erase(m_closing, c);
}

void conn_server::start_accepting()
{
    m_accept_started = true;
    ensure_ring();
    arm_accept();
    arm_accept6();
}

void conn_server::ensure_ring()
{
    if (m_ring_asked)
        return;
    m_ring_asked = true;
    m_reads.setup();
}

void conn_server::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (int* fd : {&m_listen_fd, &m_listen6_fd})
        if (*fd >= 0)
        {
            ::shutdown(*fd, SHUT_RDWR);
            m_loop.close_fd(*fd);
            *fd = -1;
        }
    if (!m_unix_path.empty())
        ::unlink(m_unix_path.c_str());
    std::vector<std::shared_ptr<server_conn>> all;
    all.reserve(m_conns.size());
    for (auto& [id, c] : m_conns)
        all.push_back(c);
    for (auto& c : all)
        close_conn(c);
}

void conn_server::stop_accepting()
{
    for (int* fd : {&m_listen_fd, &m_listen6_fd})
        if (*fd >= 0)
        {
            ::shutdown(*fd, SHUT_RDWR);
            m_loop.close_fd(*fd);
            *fd = -1;
        }
}

size_t conn_server::close_answered()
{
    stop_accepting();
    std::vector<std::shared_ptr<server_conn>> done;
    for (auto& [id, c] : m_conns)
        if (!c->dead && c->unsent() == 0 && !m_hooks.owes_answer(*c))
            done.push_back(c);
    for (auto& c : done)
        close_conn(c);
    return m_conns.size();
}

void conn_server::on_loop_turn()
{
    std::erase_if(m_given, [this](int fd)
    {
        if (m_loop.fd_inflight(fd) > 0)
            return false;
        m_loop.close_fd(fd);
        return true;
    });
    if (!m_accept_pending && !m_stopped)
        arm_accept();
    if (!m_accept6_pending && !m_stopped)
        arm_accept6();
}

void conn_server::arm_accept6()
{
    if (m_stopped || !m_accept_started || m_listen6_fd < 0 || m_accept6_pending)
        return;
    m_accept6_req = io_request{};
    m_accept6_req.owner = m_owner;
    m_accept6_req.fd = m_listen6_fd;
    m_accept6_req.type = event_loop::supports_multishot_accept() ? op_multishot_accept : op_accept;
    m_accept6_pending = m_accept6_req.type == op_multishot_accept
                            ? m_loop.submit_multishot_accept(m_listen6_fd, &m_accept6_req)
                            : m_loop.submit_accept(m_listen6_fd, nullptr, nullptr, &m_accept6_req);
}

void conn_server::arm_accept()
{
    if (m_stopped || !m_accept_started || m_listen_fd < 0 || m_accept_pending)
        return;
    m_accept_req = io_request{};
    m_accept_req.owner = m_owner;
    m_accept_req.fd = m_listen_fd;
    m_accept_req.type = event_loop::supports_multishot_accept() ? op_multishot_accept : op_accept;
    m_accept_pending = m_accept_req.type == op_multishot_accept
                           ? m_loop.submit_multishot_accept(m_listen_fd, &m_accept_req)
                           : m_loop.submit_accept(m_listen_fd, nullptr, nullptr, &m_accept_req);
}

std::shared_ptr<server_conn> conn_server::open_conn(int fd)
{
    auto c = m_hooks.make_conn();
    c->id = m_next_id++;
    c->fd = fd;
    socklen_t len = sizeof c->peer;
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&c->peer), &len) < 0) {}
    // Nodelay and keepalive came with the socket from its listener (tcp_listener_defaults), or with one handed over
    // from the listener of the process that accepted it.
    c->last = wall::now_sec_coarse();
    // One address has its share of a bounded server's connections that have yet to finish a request's head, the
    // phase a slow client stays in, and a further one is refused; this machine's own address is the entrance.
    const std::string address = m_bounded ? socketley::address_key(c->peer) : std::string();
    const bool counts = !address.empty() && !socketley::address_is_loopback(address);
    if (counts)
        if (const auto it = m_per_address.find(address); it != m_per_address.end() && it->second >= per_address_cap())
        {
            // The overload gate counted it on admission, and gives its network's count back.
            m_rt.connection_closed(fd);
            m_loop.close_fd(fd);
            return nullptr;
        }
    if (m_tls && !(c->ssl = m_tls->create_ssl_server()))
    {
        m_rt.connection_closed(fd);
        m_loop.close_fd(fd);
        return nullptr;
    }
    // A peer on a socket path is of this machine, which no stranger is.
    c->gate = c->peer.ss_family == AF_UNIX ? nullptr : m_gate.get();
    if (counts)
    {
        ++m_per_address[address];
        c->address_counted = true;
    }
    // The socket the key would go to, told now; a build without kernel TLS turns it off for every connection.
    if (c->ssl && m_ktls && !tls_context::allow_kernel_tls(c->ssl, fd))
        m_ktls = false;
    m_conns.emplace(c->id, c);
    runtime_instance::stat_add(m_rt.m_stat_total_connections, 1);
    m_rt.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
    return c;
}

bool conn_server::adopt(int fd, std::string_view backlog)
{
    const size_t asked = m_rt.get_max_connections();
    if (m_stopped || (asked ? m_rt.connections_full(m_conns.size(), asked) : m_conns.size() >= m_max_conns)
        || !m_rt.admit_connection(fd))
    {
        m_loop.close_fd(fd);
        return false;
    }
    ensure_ring();
    auto c = open_conn(fd);
    if (!c)
        return false;
    m_hooks.accepted(c);
    if (backlog.empty())
    {
        arm_read(c);
        return true;
    }
    // What the giver read is taken as this side's first read would have been.
    runtime_instance::stat_add(m_rt.m_stat_bytes_in, backlog.size());
    c->rd_heard = true;
    if (c->ssl)
    {
        if (!tls_in(c, backlog.data(), backlog.size()))
        {
            close_conn(c);
            return false;
        }
    }
    else
        c->in.append(backlog.data(), backlog.size());
    if (c->dead)
        return false;
    if (c->in.empty())
    {
        arm_read(c);
        return true;
    }
    if (m_bounded)
        c->began = c->last;
    serve(c);
    return true;
}

void conn_server::accept_done(struct io_uring_cqe* cqe, bool v6)
{
    bool& pending = v6 ? m_accept6_pending : m_accept_pending;
    if (!(cqe->flags & IORING_CQE_F_MORE))
        pending = false;
    const int fd = cqe->res;
    if (fd >= 0)
    {
        // The flag's limit is the runtime's, the default this process's own.
        const size_t asked = m_rt.get_max_connections();
        const bool refused = !m_stopped && ((asked ? m_rt.connections_full(m_conns.size(), asked)
                                                   : m_conns.size() >= m_max_conns) ||
                                            !m_rt.admit_connection(fd));
        if (m_stopped || refused)
        {
            if (m_stopped || !answer_refusal(fd))
                m_loop.close_fd(fd);
        }
        else if (auto c = open_conn(fd))
        {
            // The hook first, as for an adopted one: a hook that hands the connection to another process before a
            // byte is read (an SSH client may wait for the server's banner before it sends its own) arms no read here.
            m_hooks.accepted(c);
            if (!c->dead)
                arm_read(c);
        }
    }
    // Out of descriptors, an accept again at once fails again at once, so it waits for a close or the next sweep.
    if (fd == -EMFILE || fd == -ENFILE || fd == -ENOBUFS || fd == -ENOMEM)
    {
        m_accept_starved = !pending;
        return;
    }
    if (!pending && !m_stopped && fd != -ECANCELED)
        v6 ? arm_accept6() : arm_accept();
}

bool conn_server::answer_refusal(int fd)
{
    // A banned address is closed without a word, so it learns nothing from the answer it would get.
    if (!m_hooks.answers_refusal() || m_refusing >= refusing_max ||
        m_rt.last_refusal() == socketley::overload::reason::banned)
        return false;
    const auto why = static_cast<int8_t>(m_rt.last_refusal());
    // open_conn closes the descriptor itself where it fails.
    auto c = open_conn(fd);
    if (!c)
        return true;
    c->refused = why;
    ++m_refusing;
    m_hooks.accepted(c);
    if (!c->dead)
        arm_read(c);
    return true;
}

std::shared_ptr<server_conn> conn_server::conn_of(io_request* req)
{
    auto* raw = reinterpret_cast<server_conn*>(req->buffer);
    if (auto it = m_conns.find(raw->id); it != m_conns.end() && it->second.get() == raw)
        return it->second;
    for (const auto& c : m_closing)
        if (c.get() == raw)
            return c;
    return nullptr;
}

bool conn_server::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (req == &m_accept_req || req == &m_accept6_req)
    {
        accept_done(cqe, req == &m_accept6_req);
        return true;
    }
    if (!is_read_op(req->type) && req->type != op_write && req->type != op_connect && req->type != op_poll)
        return false;
    // Not this server's: an owner with several asks each in turn, and a connection is forgotten only after its last.
    auto c = conn_of(req);
    if (!c)
        return false;
    if (req == &c->rd.req)
        read_done(c, cqe);
    else if (req == &c->wr)
        write_done(c, cqe->res);
    else if (req == &c->cn)
        connect_done(c, cqe->res);
    else if (req == &c->pl)
    {
        c->pl_pending = false;
        if (c->dead)
            forget_if_idle(c);
        else if (cqe->res < 0 || (cqe->res & (POLLERR | POLLHUP)))
            close_conn(c);
        else
            flush(c);
    }
#ifdef SOCKETLEY_INVARIANTS
    check_live(*c);
#endif
    return true;
}

#ifdef SOCKETLEY_INVARIANTS
// (1) and (1b) over a connection: its ring operations one half, the runtime's work for it (an answer made on a later
// turn, one the runtime says it owes) the other, which nothing on the ring stands for.
void conn_server::check_live(const server_conn& c) const
{
    skl_inv::half a{}, b{};
    if (!c.dead)
    {
        a.present   = true;
        a.in_flight = c.rd.pending || c.wr_pending || c.cn_pending || c.pl_pending;
        a.queued    = c.unsent() > 0;
        a.fd        = c.fd;
    }
    skl_inv::exchange x{};
    bool half_closed = false, owed = false;
    if (!c.dead && m_hooks.exchange_of(c, half_closed, owed))
    {
        x.stated      = true;
        x.half_closed = half_closed;
        x.answer_owed = owed;
    }
    if (!c.dead && (c.waiting || owed))
    {
        b.present   = true;
        b.in_flight = true;
    }
    SKL_INV_PAIR_X("conn_server::on_cqe", a, b, x);
}
#endif

void conn_server::arm_read(const std::shared_ptr<server_conn>& c)
{
    if (c->dead || c->rd.pending || c->cn_pending || c->read_eof || c->fd < 0)
        return;
    if (c->eof_seen)
    {
        c->eof_seen = false;
        ended(c);
        return;
    }
    // A connection that streams reads the larger sizes into its own growing buffer, and one reading singly into its
    // own as well; the first read is a single one.
    const socketley::ring_arm how{.ring = c->rbuf.size() == ring.bytes && !c->rd_single, .multishot = c->rd_heard};
    if (!m_reads.arm(c->rd, m_owner, c.get(), c->fd, how,
                     [&] { return std::pair<char*, uint32_t>{c->rbuf.data(), c->rbuf.size()}; }))
        close_conn(c);
}

bool conn_server::wants_read(const server_conn& c) const
{
    return !c.dead && !c.waiting && !c.held && (c.keep_alive || m_hooks.keeps_open(c));
}

void conn_server::ended(const std::shared_ptr<server_conn>& c)
{
    if (m_hooks.read_ended(c))
        c->read_eof = true;
    else
        close_conn(c);
}

bool conn_server::stop_reading(const std::shared_ptr<server_conn>& c)
{
    if (c->dead || !c->rd.pending)
        return false;
    c->stopping_reads = true;
    if (!m_reads.cancel(c->rd)) {}
    return true;
}

void conn_server::read_done(const std::shared_ptr<server_conn>& c, struct io_uring_cqe* cqe)
{
    using kind = socketley::ring_bytes::kind;
    auto got = m_reads.take(c->rd, cqe);
    bool trimmed = false;
    if (!got.more)
    {
        trimmed = c->trimming;
        c->trimming = false;
    }
    if (c->dead)
    {
        got.give_back();
        forget_if_idle(c);
        return;
    }
    if (c->stopping_reads)
    {
        // Its bytes kept and nothing armed again: the runtime takes it up once the read has ended.
        if (got.what == kind::data && !c->ssl)
        {
            runtime_instance::stat_add(m_rt.m_stat_bytes_in, got.size());
            if (c->in_held)
                c->in_side.append(got.data(), got.size());
            else
                c->in.append(got.data(), got.size());
            c->rbuf.took(got.size());
        }
        else if (got.what == kind::data && !tls_in(c, got.data(), got.size()))
        {
            got.give_back();
            close_conn(c);
            return;
        }
        else if (got.what == kind::eof)
            c->eof_seen = true;
        got.give_back();
        if (got.what == kind::failed)
            return close_conn(c);
        if (c->rd.pending)
        {
            if (!m_reads.cancel(c->rd)) {}
            return;
        }
        c->stopping_reads = false;
        return m_hooks.reads_stopped(c);
    }
    switch (got.what)
    {
        case kind::withdrawn:
            // Withdrawn by trim(): armed again on the first read size, with nothing lost, since nothing was read.
            if (trimmed)
                c->rbuf.reset();
            [[fallthrough]];
        case kind::no_buffer:
            // A connection waiting on its requests too, when its runtime reads beside them: withdrawn as it began to
            // stream, it goes on into its own buffer.
            if (wants_read(*c))
                arm_read(c);
            else
                read_beside(c);
            return;
        case kind::eof:
            // The end met while no read was wanted is taken up when one is, as a single read would have met it then.
            if (wants_read(*c))
                ended(c);
            else
                c->eof_seen = true;
            return;
        case kind::failed:
            close_conn(c);
            return;
        case kind::data:
            break;
    }
    const size_t n = got.size();
    runtime_instance::stat_add(m_rt.m_stat_bytes_in, n);
    // What a connection that answers no more requests is sent is read away, not kept.
    if (!c->keep_alive && !m_hooks.keeps_open(*c))
        return;
    c->last = wall::now_sec_coarse();
    // A bounded server's request, or its TLS handshake, began with these bytes unless one is under way.
    if (m_bounded && c->began == 0)
        c->began = c->last;
    // Copied, since every runtime's serve() parses `in`; beside it while a write still reads it.
    if (c->ssl)
    {
        const bool alive = tls_in(c, got.data(), n);
        got.give_back();
        if (!alive)
        {
            close_conn(c);
            return;
        }
    }
    else if (!c->in_held && c->in.empty() && wants_read(*c) && c->need == 0 && m_hooks.takes_reads(*c))
    {
        // Handed over where it lies, at the point serve() would have parsed it, so the bytes are copied only once.
        const bool more = got.more;
        c->rd_heard = true;
        m_hooks.take_read(c, std::string_view(got.data(), n));
        got.give_back();
        if (c->dead)
            return;
        c->rbuf.took(n);
        if (more && c->rbuf.size() != ring.bytes)
            m_reads.withdraw(c->rd);
        if (m_bounded)
        {
            if (c->address_counted)
                uncount_address(*c);
            c->began = c->in.empty() ? 0 : c->last;
            count_unfinished(c);
        }
        if (!holds(*c))
            flush(c);
        after_serve(c);
        return;
    }
    else
    {
        if (c->in_held)
            c->in_side.append(got.data(), n);
        else
            c->in.append(got.data(), n);
        got.give_back();
    }
    count_beside(*c);
    c->rd_heard = true;
    c->rbuf.took(n);
    // A recv that filled the ring's buffer is a stream, which reads the larger sizes into its own buffer.
    if (got.more && c->rbuf.size() != ring.bytes)
        m_reads.withdraw(c->rd);
    if (!wants_read(*c))
    {
        // Kept for the request that is taken next, up to a bound, past which the socket holds the rest.
        if (got.more && waiting_full(*c))
            m_reads.withdraw(c->rd);
        // A read of its own (a connection that streams, or reads singly) is done with these bytes: armed again while
        // the runtime reads beside its waiting requests.
        else if (!got.more)
            read_beside(c);
        count_unfinished(c);
        return;
    }
    // A body still short of the length its head named is waited for, the head not read again for each piece of it.
    if (c->in.size() < c->need && !c->in_held)
    {
        count_unfinished(c);
        after_serve(c);
        return;
    }
    serve(c);
}

void conn_server::serve(const std::shared_ptr<server_conn>& c)
{
    const size_t had = c->in.size();
    c->need = 0;
    m_hooks.serve(c);
    if (m_bounded && !c->dead)
    {
        // A head taken whole is a client that speaks, which its address is no longer charged for.
        if (c->address_counted && (c->in.size() != had || c->need != 0))
            uncount_address(*c);
        front_moved(*c, had);
        count_unfinished(c);
    }
    if (!holds(*c))
        flush(c);
    after_serve(c);
}

bool conn_server::holds(const server_conn& c) const
{
    return c.sent >= c.sending.size() && c.tls_out.empty() && m_hooks.holds_output(c);
}

void conn_server::uncount_address(server_conn& c)
{
    c.address_counted = false;
    if (const auto it = m_per_address.find(socketley::address_key(c.peer)); it != m_per_address.end() && --it->second == 0)
        m_per_address.erase(it);
}

void conn_server::front_moved(server_conn& c, size_t had) const
{
    // Nothing taken: the request at the front is the one that was, or the TLS records brought no request yet.
    if (c.in.size() == had)
        return;
    c.began = c.in.empty() ? 0 : wall::now_sec_coarse();
}

void conn_server::count_unfinished(const std::shared_ptr<server_conn>& c)
{
    if (!m_bounded)
        return;
    const size_t holds = c->dead ? 0 : c->in.size() + c->in_side.size();
    m_unfinished += holds - c->counted;
    c->counted = holds;
    if (m_unfinished <= m_unfinished_max)
        return;
    // The one whose request arrives slowest is who holds memory longest for what it brings.
    const int64_t now = wall::now_sec_coarse();
    std::shared_ptr<server_conn> slowest;
    size_t slowest_rate = 0;
    for (const auto& [id, o] : m_conns)
    {
        if (o->counted == 0 || o->waiting)
            continue;
        const size_t rate = o->counted / static_cast<size_t>(std::max<int64_t>(now - o->began, 0) + 1);
        if (!slowest || rate < slowest_rate)
        {
            slowest = o;
            slowest_rate = rate;
        }
    }
    if (slowest)
        close_conn(slowest);
    if (m_unfinished > m_unfinished_max)
        close_conn(c);
}

bool conn_server::overdue(const server_conn& c, int64_t now) const
{
    // An answer being made or owed is not the client's to hurry, and a stream is past its request.
    if (c.began == 0 || c.waiting || c.held || !c.keep_alive || m_hooks.keeps_open(c))
        return false;
    return now - c.began > http_header_deadline_secs + static_cast<int64_t>(c.in.size() / http_body_min_rate);
}

size_t conn_server::per_address_cap() const
{
    const size_t asked = m_rt.get_max_connections();
    return std::max<size_t>((asked ? asked : m_max_conns) / 16, 64);
}

void conn_server::resume(const std::shared_ptr<server_conn>& c)
{
    // What the connection brought while it waited, then more of it.
    c->waiting = false;
    serve(c);
}

void conn_server::reads_singly(const std::shared_ptr<server_conn>& c)
{
    if (c->rd_single)
        return;
    c->rd_single = true;
    m_reads.withdraw(c->rd);
}

bool conn_server::waiting_full(const server_conn& c) const
{
    const size_t side = m_hooks.waiting_read_max(c);
    if (!side)
        return c.in.size() + c.in_side.size() > in_max;
    const size_t total = m_hooks.waiting_read_total();
    const size_t each = total ? std::min(side, std::max(in_max, total / std::max<size_t>(m_conns.size(), 1))) : side;
    return (c.in_held ? c.in_side.size() : c.in.size()) > each || (total && m_beside > total);
}

void conn_server::read_beside(const std::shared_ptr<server_conn>& c)
{
    if (!c->dead && c->waiting && !c->held && m_hooks.waiting_read_max(*c) && !waiting_full(*c) &&
        (c->keep_alive || m_hooks.keeps_open(*c)))
        arm_read(c);
}

void conn_server::after_serve(const std::shared_ptr<server_conn>& c)
{
    if (c->dead)
        return;
    // What release_in() joined to `in` since is no longer beside it.
    count_beside(*c);
    // A connection that now waits on its requests reads what comes next beside them, if its runtime asks it to.
    if (c->waiting)
        return read_beside(c);
    // A request after one that closes the connection is not answered (RFC 9112 9.6), so none is read.
    if (!c->keep_alive && !m_hooks.keeps_open(*c))
    {
        if (!c->in_held)
            c->in.clear();
        m_reads.withdraw(c->rd);
        return;
    }
    // A client that sends requests faster than it reads the answers is not read from until it has caught up; a stream
    // the runtime keeps open runs its own window.
    if (c->unsent() > out_max && !m_hooks.keeps_open(*c))
    {
        c->held = true;
        m_reads.withdraw(c->rd);
        return;
    }
    arm_read(c);
}

bool conn_server::start_tls(const std::shared_ptr<server_conn>& c, const tls_context& ctx, std::string_view plain,
                            bool cert_optional)
{
    if (c->dead || c->ssl || c->fd < 0 || c->wr_pending || c->pl_pending || c->in_held || c->unsent() != 0)
        return false;
    SSL* ssl = ctx.create_ssl_server();
    if (!ssl)
        return false;
    if (cert_optional)
        tls_context::client_cert_optional(ssl);
    size_t off = 0;
    while (off < plain.size())
    {
        const ssize_t n = ::send(c->fd, plain.data() + off, plain.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            tls_context::free_ssl(ssl);
            // Half an answer on the wire leaves the client nothing to read the rest by.
            if (off != 0)
                close_conn(c);
            return false;
        }
        off += static_cast<size_t>(n);
    }
    runtime_instance::stat_add(m_rt.m_stat_bytes_out, plain.size());
    c->ssl = ssl;
    c->handshaken = false;
    if (m_ktls && !tls_context::allow_kernel_tls(ssl, c->fd))
        m_ktls = false;
    // A client that sent its ClientHello behind its request: those bytes are the handshake's.
    if (!c->in.empty())
    {
        const std::string rest(c->in.view());
        c->in.clear();
        if (!tls_in(c, rest.data(), rest.size()))
            close_conn(c);
    }
    return true;
}

bool conn_server::tls_in(const std::shared_ptr<server_conn>& c, const char* p, size_t n)
{
    if (tls_context::bio_write_in(c->ssl, p, static_cast<int>(n)) < 0)
        return false;
    if (!c->handshaken)
    {
        const int r = tls_context::do_handshake(c->ssl);
        if (r < 0)
        {
            if (tls_context::turned_away(c->ssl))
                m_rt.report_unnamed(c->fd, tls_context::ja4(c->ssl));
            tls_context::send_refusal(c->ssl, c->fd);
            return false;
        }
        if (r == 0)
        {
            // The handshake's own records go out while it waits for the client's next flight.
            flush(c);
            return true;
        }
        c->handshaken = true;
        // A connection opened ahead of its request is idle from here, not late.
        c->began = 0;
    }
    char buf[16384];
    for (;;)
    {
        const int r = tls_context::ssl_read(c->ssl, buf, sizeof buf);
        // The peer's close_notify ends its side as a FIN would, its last records still served.
        if (r < 0 && tls_context::peer_closed(c->ssl))
        {
            c->eof_seen = true;
            break;
        }
        if (r < 0)
            return false;
        if (r == 0)
            break;
        if (c->in_held)
            c->in_side.append(buf, static_cast<size_t>(r));
        else
            c->in.append(buf, static_cast<size_t>(r));
    }
    if (m_bounded && c->began == 0 && !c->in.empty())
        c->began = c->last;
    if (tls_context::has_pending_out(c->ssl))
        flush(c);
    return true;
}

void conn_server::tls_seal(server_conn& c)
{
    if (c.handshaken)
        for (size_t off = 0; off < c.out.size();)
        {
            const int w = tls_context::ssl_write(c.ssl, c.out.data() + off,
                                                 static_cast<int>(std::min<size_t>(c.out.size() - off, 1u << 20)));
            tls_context::take_out(c.ssl, c.tls_out);
            if (w <= 0)
                break;
            off += static_cast<size_t>(w);
        }
    if (c.handshaken)
        c.out.clear();
    tls_context::take_out(c.ssl, c.tls_out);
}

void conn_server::use_kernel_tls(size_t min)
{
    m_ktls = socketley::settings::flag("SOCKETLEY_KERNEL_TLS", true);
    m_ktls_min = min;
}

bool conn_server::kernel_steps(const std::shared_ptr<server_conn>& c)
{
    // Records OpenSSL made before a mark go out the usual way, first.
    switch (tls_context::drain_to_kernel(c->ssl, c->tls_out))
    {
        case tls_context::kernel_drain::cipher:
        case tls_context::kernel_drain::clear:
            return true;
        case tls_context::kernel_drain::wait:
            c->pl = io_request{};
            c->pl.owner = m_owner;
            c->pl.buffer = reinterpret_cast<char*>(c.get());
            c->pl.fd = c->fd;
            c->pl.type = op_poll;
            c->pl_pending = m_loop.submit_poll_add(c->fd, POLLOUT, &c->pl);
            if (!c->pl_pending)
                close_conn(c);
            return false;
        case tls_context::kernel_drain::failed:
            close_conn(c);
            return false;
    }
    return false;
}

bool conn_server::tls_ready(const std::shared_ptr<server_conn>& c)
{
    // The key goes on the socket once every byte before its mark is on the wire, not merely taken from OpenSSL, and a
    // record OpenSSL sends typed under the kernel's key goes after what was written before it: both wait for that.
    const bool on_wire = c->tls_out.empty() && c->sent >= c->sending.size();
    if (c->ktls == 2)
        return !tls_context::has_pending_out(c->ssl) || !on_wire || kernel_steps(c);
    if (c->ktls == 0 && m_ktls && c->handshaken && (c->ktls_wanted || c->out.size() >= m_ktls_min))
    {
        c->ktls_wanted = false;
        switch (tls_context::switch_to_kernel(c->ssl, m_ktls,
                                              "the kernel has no TLS layer to give (modprobe tls), so TLS is encrypted here"))
        {
            case tls_context::kernel_switch::on: c->ktls = 1; break;
            case tls_context::kernel_switch::no:
            case tls_context::kernel_switch::unavailable: break;
            case tls_context::kernel_switch::failed: close_conn(c); return false;
        }
    }
    if (c->ktls == 0)
    {
        tls_seal(*c);
        return true;
    }
    // Handing over: what was written before the key's mark goes first, and `out` waits for the kernel to encrypt it.
    tls_context::take_out(c->ssl, c->tls_out);
    if (!c->tls_out.empty() || c->sent < c->sending.size())
        return true;
    if (!kernel_steps(c))
        return false;
    if (!c->tls_out.empty())
        return true;
    if (!tls_context::kernel_ready(c->ssl))
    {
        close_conn(c);
        return false;
    }
    c->ktls = 2;
    return true;
}

bool conn_server::kernel_tls_both(const std::shared_ptr<server_conn>& c)
{
    if (c->dead || !c->ssl || !c->handshaken || !m_ktls || c->unsent() != 0 || c->wr_pending || c->pl_pending ||
        c->cn_pending || !tls_context::kernel_can_receive(c->ssl))
        return false;
    if (c->ktls == 0)
        switch (tls_context::switch_to_kernel(c->ssl, m_ktls,
                                              "the kernel has no TLS layer to give (modprobe tls), so TLS is encrypted here"))
        {
            case tls_context::kernel_switch::on: c->ktls = 1; break;
            case tls_context::kernel_switch::failed: close_conn(c); return false;
            default: return false;
        }
    if (c->ktls == 1)
    {
        // The key update that moves the send key, written at once, as nothing else of this connection is in flight.
        tls_context::take_out(c->ssl, c->tls_out);
        size_t off = 0;
        while (off < c->tls_out.size())
        {
            const ssize_t n = ::send(c->fd, c->tls_out.data() + off, c->tls_out.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            off += static_cast<size_t>(n);
        }
        runtime_instance::stat_add(m_rt.m_stat_bytes_out, off);
        c->tls_out.erase(0, off);
        // A socket without room for it: the rest goes by flush, and the connection stays here.
        if (!c->tls_out.empty())
            return false;
        if (!tls_context::kernel_ready(c->ssl))
        {
            close_conn(c);
            return false;
        }
        c->ktls = 2;
    }
    if (c->ktls != 2 || tls_context::has_pending_out(c->ssl) || !tls_context::kernel_receives(c->ssl))
        return false;
    tls_context::free_ssl(c->ssl);
    c->ssl = nullptr;
    return true;
}

void conn_server::flush(const std::shared_ptr<server_conn>& c)
{
    if (c->dead || c->wr_pending || c->cn_pending || c->pl_pending)
        return;
    // A request turned away for its name: what was answered after the last whole send goes nowhere.
    if (SOCKETLEY_UNLIKELY(c->turned_away))
    {
        c->out.clear();
        c->out_more.clear();
        c->out_more_bytes = 0;
        close_conn(c);
        return;
    }
    c->take_queued();
    if (c->ssl)
    {
        if (!tls_ready(c))
            return;
    }
    else if (!c->keep_alive && finish_now(c))
        return;
    // What goes out next: the answers themselves, or the records a TLS connection made of them; under kernel TLS the
    // answers again, once no record of OpenSSL's is left before them.
    std::string& next = !c->ssl || (c->ktls == 2 && c->tls_out.empty()) ? c->out : c->tls_out;
    if (c->sent >= c->sending.size())
    {
        // The last send is done with its buffer, which takes what was answered since and keeps its capacity.
        c->sending.clear();
        c->sent = 0;
        if (next.empty())
        {
            if (c->keep_alive || c->waiting || m_hooks.keeps_open(*c) || !c->out.empty())
                return;
            // A TLS connection's close_notify goes ahead of its FIN, so a client that reads to the end (an FTP
            // listing over PROT P, RFC 4217) is told the end is the sender's and not a cut; then the close.
            if (c->ssl && c->ktls == 0 && tls_context::close_notify(c->ssl))
                tls_context::take_out(c->ssl, next);
            if (next.empty())
            {
                close_conn(c);
                return;
            }
        }
        c->sending.swap(next);
    }
    c->wr = io_request{};
    c->wr.owner = m_owner;
    c->wr.buffer = reinterpret_cast<char*>(c.get());
    c->wr.fd = c->fd;
    c->wr.type = op_write;
    const size_t chunk = std::min<size_t>(c->sending.size() - c->sent, 1u << 20);
    c->wr_pending = m_loop.submit_write(c->fd, c->sending.data() + c->sent, static_cast<uint32_t>(chunk), &c->wr);
    if (!c->wr_pending)
        close_conn(c);
}

// A FIN sent from the write's completion loses the race to a client that closes as soon as it has the answer, and its
// TIME-WAIT then makes every connect() of that client search for a port: server_instance::send_final_and_fin measured
// 78% of them on the clients at 32 connections a request.
bool conn_server::finish_now(const std::shared_ptr<server_conn>& c)
{
    if (c->dead || c->keep_alive || c->waiting || c->wr_pending || c->cn_pending || c->sent < c->sending.size() ||
        c->out.empty() || m_hooks.keeps_open(*c) || !m_hooks.fin_at_once(*c))
        return false;
    size_t off = 0;
    while (off < c->out.size())
    {
        const ssize_t n = ::send(c->fd, c->out.data() + off, c->out.size() - off, MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE);
        if (n > 0)
        {
            off += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        break;
    }
    runtime_instance::stat_add(m_rt.m_stat_bytes_out, off);
    c->out.erase(0, off);
    // What the socket did not take goes the usual way, the FIN after it from the write's completion.
    if (!c->out.empty())
        return false;
    close_conn(c);
    return true;
}

void conn_server::write_done(const std::shared_ptr<server_conn>& c, int res)
{
    c->wr_pending = false;
    if (c->dead)
    {
        forget_if_idle(c);
        return;
    }
    if (res <= 0)
    {
        close_conn(c);
        return;
    }
    c->sent += static_cast<size_t>(res);
    c->last = wall::now_sec_coarse();
    runtime_instance::stat_add(m_rt.m_stat_bytes_out, static_cast<uint64_t>(res));
    m_hooks.wrote(c, static_cast<size_t>(res));
    if (c->dead)
        return;
    if (c->unsent() == 0 && m_hooks.written(c))
        return;
    // Half of what held reading up is gone: the requests it brought meanwhile are answered, and reading goes on.
    if (c->held && !c->waiting && c->unsent() <= out_max / 2)
    {
        c->held = false;
        serve(c);
        return;
    }
    if (!holds(*c))
        flush(c);
}

void conn_server::give_away(const std::shared_ptr<server_conn>& c)
{
    if (c->dead)
        return;
    c->dead = true;
    m_hooks.closing(c);
    if (c->ssl)
    {
        tls_context::free_ssl(c->ssl);
        c->ssl = nullptr;
    }
    const int fd = std::exchange(c->fd, -1);
    m_conns.erase(c->id);
    m_rt.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
    if (c->rd.pending || c->wr_pending || c->cn_pending || c->pl_pending)
        m_closing.push_back(c);
    if (fd < 0)
        return;
    // Not close(): an SQE holds the descriptor's number, so it is closed only once nothing of the ring names it.
    if (m_loop.fd_inflight(fd) > 0)
    {
        m_loop.submit_cancel_fd(fd);
        m_given.push_back(fd);
    }
    else
        m_loop.close_fd(fd);
}

void conn_server::close_conn(const std::shared_ptr<server_conn>& c)
{
    if (c->dead)
        return;
    c->dead = true;
    if (c->refused >= 0)
        --m_refusing;
    m_rt.connection_closed(c->fd);
    m_hooks.closing(c);
    m_unfinished -= c->counted;
    c->counted = 0;
    count_beside(*c);
    if (c->address_counted)
        uncount_address(*c);
    if (c->ssl)
    {
        tls_context::free_ssl(c->ssl);
        c->ssl = nullptr;
    }
    // Not shut down here: with our FIN out and the read side shut, a byte the client still sends resets the
    // connection and throws away what the kernel has not delivered of the answer, which orderly_close keeps.
    if (c->fd >= 0)
    {
        m_loop.close_fd_orderly(c->fd);
        c->fd = -1;
    }
    m_conns.erase(c->id);
    m_rt.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
    if (c->rd.pending || c->wr_pending || c->cn_pending || c->pl_pending)
        m_closing.push_back(c);
    // The descriptor just given back is room for the accept that ran out.
    resume_accept();
}

void conn_server::trim(int64_t now, int64_t quiet_secs)
{
    // What a connection keeps past a burst and before the next: more than this is given back.
    constexpr size_t keep = 64 * 1024;
    for (auto& [id, c] : m_conns)
    {
        if (c->dead || now - c->last < quiet_secs)
            continue;
        if (c->in.empty() && c->in.capacity() > keep && !c->in_held)
            c->in.release();
        if (c->in_side.empty() && c->in_side.capacity() > keep)
            std::string().swap(c->in_side);
        if (!c->wr_pending && c->unsent() == 0)
        {
            if (c->sending.capacity() > keep)
            {
                std::string().swap(c->sending);
                c->sent = 0;
            }
            if (c->out.capacity() > keep)
                std::string().swap(c->out);
        }
        if (c->rd.pending && !c->rd.multi && !c->trimming && c->rbuf.size() > ring.bytes &&
            m_loop.submit_cancel_request(&c->rd.req))
            c->trimming = true;
    }
}

void conn_server::sweep(int64_t now, int64_t idle_secs)
{
    trim(now);
    std::vector<std::shared_ptr<server_conn>> idle, late;
    // Idle with nothing owed, or owed answers the client has not read a byte of for as long.
    for (auto& [id, c] : m_conns)
        if (now - c->last > idle_secs && m_hooks.closes_idle(*c) && (c->unsent() > 0 || !c->waiting))
            idle.push_back(c);
        else if (m_bounded && overdue(*c, now))
            late.push_back(c);
    for (auto& c : idle)
        close_conn(c);
    for (auto& c : late)
    {
        // Told why where it can be, as the server tells a head that missed its deadline: a bare close reads as a crash.
        if (c->unsent() != 0 || (c->ssl && !c->handshaken))
        {
            close_conn(c);
            continue;
        }
        c->began = 0;
        c->keep_alive = false;
        c->out = "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        flush(c);
    }
    resume_accept();
}

void conn_server::resume_accept()
{
    if (!m_accept_starved || m_stopped)
        return;
    m_accept_starved = false;
    arm_accept();
    arm_accept6();
}

}   // namespace socketley::http
