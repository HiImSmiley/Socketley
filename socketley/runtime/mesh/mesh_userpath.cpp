#include "mesh_userpath.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

#include "../../shared/net/socket_tuning.h"
#include "../../shared/net/udp_gso.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::mesh
{

namespace
{

uint64_t mono_ns()
{
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

// What one wake-up takes from the TUN and the socket before the others get the loop back.
constexpr int tun_rounds = 64;
constexpr int udp_rounds = 256;

bool is_wireguard(const uint8_t* d, size_t n)
{
    return n >= 4 && d[0] >= wireguard::msg_initiation && d[0] <= wireguard::msg_transport && !d[1] && !d[2] && !d[3];
}

int udp_socket(int family, uint16_t port, uint32_t mark, std::string& why)
{
    const int fd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        why = std::string("no UDP socket: ") + std::strerror(errno);
        return -1;
    }
    const int one = 1;
    if (family == AF_INET6 && ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) != 0) {}
    // Marked as the kernel's WireGuard marks what it sends, so the node's rule leaves these their way out.
    if (mark && ::setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) != 0) {}
    sockaddr_storage at{};
    socklen_t len = 0;
    if (family == AF_INET)
    {
        auto& a = reinterpret_cast<sockaddr_in&>(at);
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        len = sizeof a;
    }
    else
    {
        auto& a = reinterpret_cast<sockaddr_in6&>(at);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(port);
        len = sizeof a;
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&at), len) != 0)
    {
        why = "UDP port " + std::to_string(port) + ": " + std::strerror(errno);
        ::close(fd);
        return -1;
    }
    net::udp_gso::enable_gro(fd);
    socket_tuning::datagram_buffers(fd, 8 << 20, 8 << 20);
    return fd;
}

}   // namespace

user_path::user_path(event_loop& loop, io_handler* owner)
    : m_loop(loop), m_owner(owner),
      m_gro([this](const uint8_t* buf, size_t len) {
          if (m_tun >= 0 && ::write(m_tun, buf, len) < 0) {}
      })
{
    // A quarter of the CPUs this process may run on, at most four: what tailscaled's crypto takes, and no lane that
    // would only take turns with the loop on the same core.
    m_pool = std::make_unique<parallel_batch>(std::clamp(event_loop::helper_cpu_count() / 4, 1u, 4u));
    m_rxbufs.resize(8);
    for (rx_buf& b : m_rxbufs)
        b.buf.resize(65536);
}

user_path::~user_path()
{
    for (int fd : {m_tun, m_udp4, m_udp6})
        if (fd >= 0)
            ::close(fd);
    noise::wipe(m_priv.data(), m_priv.size());
}

bool user_path::open_tun(const std::string& ifname, std::string& why)
{
    bool uso = false;
    m_tun = tun::open(ifname, uso, why);
    if (m_tun < 0)
        return false;
    m_tun_buf.resize(tun::max_segment);
    // A tunnel's traffic is a stream: between its packets the loop spins a while rather than sleeping into the next.
    m_loop.spin_for_stream();
    arm_tun();
    return true;
}

bool user_path::open(uint16_t port, uint32_t mark, std::string& why)
{
    m_udp4 = udp_socket(AF_INET, port, mark, why);
    if (m_udp4 < 0)
        return false;
    std::string no6;
    m_udp6 = udp_socket(AF_INET6, port, mark, no6);
    for (rx_socket* s : {&m_rx4, &m_rx6})
        s->buf.resize(65536);
    m_rx4.fd = m_udp4;
    m_rx6.fd = m_udp6;
    arm_udp(m_rx4, m_udp4_pending);
    if (m_udp6 >= 0)
        arm_udp(m_rx6, m_udp6_pending);
    return true;
}

void user_path::configure(const wg::wanted& w)
{
    // A burst's batches name peers, which this may remove.
    m_out.clear();
    if (!m_dev || w.priv != m_priv)
    {
        noise::keypair k;
        k.priv = w.priv;
        if (!noise::public_of(k.priv, k.pub))
            return;
        m_priv = w.priv;
        m_dev = std::make_unique<wireguard::device>(k);
        m_dev->set_lanes(m_pool->lanes());
    }
    for (const auto& have : std::vector<noise::key>([&] {
             std::vector<noise::key> keys;
             for (const auto& p : m_dev->peers())
                 keys.push_back(p->pub);
             return keys;
         }()))
        if (std::none_of(w.peers.begin(), w.peers.end(), [&](const wg::peer& x) { return x.pub == have; }))
            m_dev->remove(have);
    for (const wg::peer& x : w.peers)
    {
        wireguard::peer& p = m_dev->peer_of(x.pub);
        p.allowed = x.allowed;
        p.keepalive_s = x.keepalive;
        // An endpoint the node names is the peer's from now, as `wg set ... endpoint` makes it; the peer's own
        // messages move it again afterwards (roaming).
        if (x.endpoint.ss_family && !wg::same_endpoint(x.endpoint, p.endpoint))
        {
            p.endpoint = x.endpoint;
            p.endpoint_len = x.endpoint.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        }
    }
}

wg::device user_path::snapshot() const
{
    wg::device d;
    d.port = 0;
    if (!m_dev)
        return d;
    for (const auto& p : m_dev->peers())
    {
        wg::peer_state s;
        s.pub = p->pub;
        s.endpoint = p->endpoint;
        s.keepalive = p->keepalive_s;
        s.allowed = p->allowed;
        s.last_handshake_s = p->last_handshake_ms / 1000;
        s.rx = p->rx_bytes;
        s.tx = p->tx_bytes;
        d.peers.push_back(std::move(s));
    }
    return d;
}

int user_path::socket_for(const sockaddr_storage& to) const
{
    return to.ss_family == AF_INET6 ? m_udp6 : m_udp4;
}

bool user_path::send_raw(const sockaddr_storage& to, std::string_view payload)
{
    const int fd = socket_for(to);
    if (fd < 0)
        return false;
    const socklen_t len = to.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    return ::sendto(fd, payload.data(), payload.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to), len) ==
           static_cast<ssize_t>(payload.size());
}

void user_path::arm_tun()
{
    if (m_closing || m_tun < 0)
        return;
    // The ring's read is a recv, which a TUN (no socket) answers ENOTSOCK at once: its readiness is waited for, the
    // packets read after.
    m_tun_req = io_request{m_owner, reinterpret_cast<char*>(this), m_tun, 0, op_poll};
    m_tun_req_pending = m_loop.submit_poll_add(m_tun, POLLIN, &m_tun_req);
}

void user_path::arm_udp(rx_socket& s, bool& pending)
{
    if (m_closing || s.fd < 0)
        return;
    s.iov = iovec{s.buf.data(), s.buf.size()};
    s.msg = msghdr{};
    s.msg.msg_name = &s.from;
    s.msg.msg_namelen = sizeof s.from;
    s.msg.msg_iov = &s.iov;
    s.msg.msg_iovlen = 1;
    s.msg.msg_control = s.ctl;
    s.msg.msg_controllen = sizeof s.ctl;
    s.req = io_request{m_owner, reinterpret_cast<char*>(&s), s.fd, 0, op_recvmsg};
    pending = m_loop.submit_recvmsg(s.fd, &s.msg, &s.req, true);
}

void user_path::from_tun(uint8_t* data, size_t n, int64_t now_ms)
{
    ++c.tun_reads;
    const bool ok = tun::split(data, n, m_scratch, [&](const uint8_t* pkt, size_t len) {
        ++c.tun_packets;
        wireguard::peer* p = m_dev ? m_dev->route(pkt, len) : nullptr;
        if (!p)
        {
            ++c.no_peer;
            return;
        }
        auto b = std::find_if(m_out.begin(), m_out.end(), [&](const batch& x) { return x.p == p; });
        if (b == m_out.end())
        {
            m_out.push_back({p, {}});
            b = m_out.end() - 1;
        }
        wireguard::session* s = m_dev->sending(*p, pkt, len, now_ms);
        if (!s)
        {
            m_dev->wake(*p, now_ms, m_send);
            return;
        }
        // Framed here in order, sealed afterwards with the rest of the burst on every lane.
        const size_t off = b->out.size();
        uint8_t* at = b->out.reserve(len + wireguard::transport_overhead + 16);
        size_t framed = 0;
        const uint64_t counter = m_dev->frame(*p, *s, at, pkt, len, framed, now_ms);
        b->out.commit(framed);
        m_tx.push_back({static_cast<size_t>(b - m_out.begin()), off + wireguard::transport_head, s, counter,
                        framed - wireguard::transport_overhead});
    });
    if (!ok)
        ++c.tun_bad;
}

void user_path::seal_framed()
{
    m_pool->run(m_tx.size(), [this](size_t i, unsigned lane) {
        tx_job& j = m_tx[i];
        if (!wireguard::device::seal_body(*j.s, lane, j.counter, m_out[j.batch].out.at(j.off), j.padded))
            j.s = nullptr;
    });
    for (const tx_job& j : m_tx)
        if (!j.s)
            ++c.send_failed;
    m_tx.clear();
}

void user_path::flush_out()
{
    seal_framed();
    for (batch& b : m_out)
    {
        if (!b.p->endpoint_len || b.out.empty())
            continue;
        const auto r = b.out.flush(socket_for(b.p->endpoint), b.p->endpoint, b.p->endpoint_len);
        c.sends += r.sends;
        c.gso_sends += r.gso;
        c.send_failed += r.failed;
    }
    // A peer no longer sent to keeps no buffer of the last burst.
    if (m_out.size() > 64)
        m_out.clear();
    send_queued();
}

void user_path::send_queued()
{
    for (const wireguard::outgoing& o : m_send)
    {
        const int fd = socket_for(o.to);
        if (fd < 0 || ::sendto(fd, o.bytes.data(), o.bytes.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&o.to),
                               o.len) < 0)
            ++c.send_failed;
        else
            ++c.sends;
    }
    m_send.clear();
}

void user_path::collect(uint8_t* data, size_t n, const sockaddr_storage& from, socklen_t len, int64_t now_ms)
{
    ++c.udp_datagrams;
    if (!is_wireguard(data, n) || !m_dev)
    {
        if (foreign)
            foreign(from, std::string_view(reinterpret_cast<const char*>(data), n));
        return;
    }
    // A transport message waits to be opened with the batch; a handshake is answered now.
    wireguard::rx_job j;
    if (m_dev->take_transport(from, len, data, n, now_ms, j))
        m_rx.push_back(j);
    else
        m_dev->receive(from, len, data, n, now_ms, m_send,
                       [this](wireguard::peer&, const uint8_t* pkt, size_t plen) { m_gro.add(pkt, plen); });
}

void user_path::open_collected(int64_t now_ms)
{
    m_pool->run(m_rx.size(), [this](size_t i, unsigned lane) { wireguard::device::open_job(m_rx[i], lane); });
    for (wireguard::rx_job& j : m_rx)
        m_dev->finish(j, now_ms, m_send, [this](wireguard::peer&, const uint8_t* pkt, size_t plen) { m_gro.add(pkt, plen); });
    m_rx.clear();
}

void user_path::from_udp(rx_socket& s, size_t n, int64_t now_ms)
{
    ++c.udp_reads;
    const socklen_t len = s.from.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    net::udp_gso::each_datagram(s.msg, s.buf.data(), n,
                                [&](uint8_t* d, size_t k) { collect(d, k, s.from, len, now_ms); });
}

void user_path::tick(int64_t now_ms)
{
    if (!m_dev)
        return;
    m_dev->tick(now_ms, m_send);
    send_queued();
}

bool user_path::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    const bool tun = req == &m_tun_req, v4 = req == &m_rx4.req, v6 = req == &m_rx6.req;
    if (!tun && !v4 && !v6)
        return false;
    const int res = cqe->res;
    if (tun)
        m_tun_req_pending = false;
    if (v4)
        m_udp4_pending = false;
    if (v6)
        m_udp6_pending = false;
    if (m_closing)
    {
        if (drained())
            for (int* fd : {&m_tun, &m_udp4, &m_udp6})
                if (*fd >= 0)
                {
                    ::close(*fd);
                    *fd = -1;
                }
        return true;
    }
    const int64_t now = wall::now_ms();
    if (tun)
    {
        // What is there, read until none is left; before a device, read and dropped, or the poll would answer again.
        const uint64_t t0 = mono_ns();
        for (int round = 0; round < tun_rounds && res >= 0; ++round)
        {
            const ssize_t r = ::read(m_tun, m_tun_buf.data(), m_tun_buf.size());
            if (r <= 0)
                break;
            if (m_dev)
                from_tun(m_tun_buf.data(), static_cast<size_t>(r), now);
        }
        const uint64_t t1 = mono_ns();
        flush_out();
        c.ns_tun += t1 - t0;
        c.ns_send += mono_ns() - t1;
        arm_tun();
        return true;
    }
    rx_socket& s = v4 ? m_rx4 : m_rx6;
    const uint64_t t0 = mono_ns();
    if (res > 0)
        from_udp(s, static_cast<size_t>(res), now);
    // What else is there, without the ring: into buffers of their own, eight receives at a time opened together.
    size_t used = 0;
    for (int round = 0; round < udp_rounds; ++round)
    {
        rx_buf& b = m_rxbufs[used];
        iovec iov{b.buf.data(), b.buf.size()};
        alignas(cmsghdr) char ctl[64];
        msghdr m{};
        m.msg_name = &b.from;
        m.msg_namelen = sizeof b.from;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = ctl;
        m.msg_controllen = sizeof ctl;
        const ssize_t r = ::recvmsg(s.fd, &m, MSG_DONTWAIT);
        if (r <= 0)
            break;
        ++c.udp_reads;
        b.len = b.from.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        net::udp_gso::each_datagram(m, b.buf.data(), static_cast<size_t>(r),
                                    [&](uint8_t* d, size_t k) { collect(d, k, b.from, b.len, now); });
        if (++used == m_rxbufs.size())
        {
            open_collected(now);
            used = 0;
        }
    }
    open_collected(now);
    const uint64_t t1 = mono_ns();
    m_gro.flush();
    const uint64_t t2 = mono_ns();
    flush_out();
    c.ns_udp += t1 - t0;
    c.ns_write += t2 - t1;
    c.ns_send += mono_ns() - t2;
    arm_udp(s, v4 ? m_udp4_pending : m_udp6_pending);
    return true;
}

void user_path::close()
{
    m_closing = true;
    for (const auto& [fd, pending] : {std::pair{&m_tun, m_tun_req_pending}, std::pair{&m_udp4, m_udp4_pending},
                                      std::pair{&m_udp6, m_udp6_pending}})
    {
        if (*fd < 0)
            continue;
        if (pending)
            m_loop.submit_cancel_fd(*fd);
        else
        {
            ::close(*fd);
            *fd = -1;
        }
    }
}

}   // namespace socketley::mesh
