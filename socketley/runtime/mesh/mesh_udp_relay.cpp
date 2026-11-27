#include "mesh_udp_relay.h"

#include <algorithm>
#include <cstring>

#include <netinet/in.h>
#include <sys/socket.h>

#include "mesh_disco.h"

namespace socketley::mesh
{

namespace
{

constexpr size_t packet_buf = 2048;
// What is taken off a port in one go once the ring said there is something, and how many such goes a turn.
constexpr unsigned batch = 32;
constexpr int rounds = 4;

bool same(const sockaddr_storage& a, const sockaddr_storage& b)
{
    if (a.ss_family != b.ss_family)
        return false;
    if (a.ss_family == AF_INET)
    {
        const auto& x = reinterpret_cast<const sockaddr_in&>(a);
        const auto& y = reinterpret_cast<const sockaddr_in&>(b);
        return x.sin_port == y.sin_port && x.sin_addr.s_addr == y.sin_addr.s_addr;
    }
    const auto& x = reinterpret_cast<const sockaddr_in6&>(a);
    const auto& y = reinterpret_cast<const sockaddr_in6&>(b);
    return x.sin6_port == y.sin6_port && std::memcmp(&x.sin6_addr, &y.sin6_addr, 16) == 0;
}

}   // namespace

bool udp_relay::open_side(session& s, bool a, uint16_t port)
{
    // Both families on one socket where the machine has IPv6, IPv4 alone where it has none.
    sockaddr_storage on{};
    auto& in6 = reinterpret_cast<sockaddr_in6&>(on);
    in6.sin6_family = AF_INET6;
    in6.sin6_port = htons(port);
    std::string why;
    auto io = net::open_udp(on, sizeof(sockaddr_in6), false, packet_buf, why);
    if (!io)
    {
        on = sockaddr_storage{};
        auto& in4 = reinterpret_cast<sockaddr_in&>(on);
        in4.sin_family = AF_INET;
        in4.sin_port = htons(port);
        io = net::open_udp(on, sizeof(sockaddr_in), false, packet_buf, why);
    }
    if (!io)
        return false;
    session* sp = &s;
    io->got = [this, sp, a](net::udp_port& u, std::string_view bytes) { packet(*sp, a, u, bytes); };
    m_ports.arm(*io);
    (a ? s.a : s.b).io = std::move(io);
    (a ? s.a : s.b).port = port;
    return true;
}

void udp_relay::take(const std::vector<udp_session>& sessions, uint16_t first, uint16_t last)
{
    for (auto it = m_sessions.begin(); it != m_sessions.end();)
        if (std::none_of(sessions.begin(), sessions.end(), [&](const udp_session& n) { return n.id == (*it)->id; }))
        {
            end(**it);
            it = m_sessions.erase(it);
            ++m_generation;
        }
        else
            ++it;
    for (const udp_session& n : sessions)
    {
        const auto held = std::find_if(m_sessions.begin(), m_sessions.end(), [&](const auto& s) { return s->id == n.id; });
        if (held != m_sessions.end())
        {
            session& s = **held;
            s.expires = n.expires;
            // A node that started again has another disco key, and binds its address anew under it.
            if (s.a.disco != n.disco_a || s.b.disco != n.disco_b)
                ++m_generation;
            if (s.a.disco != n.disco_a)
            {
                s.a.disco = n.disco_a;
                s.a.len = 0;
            }
            if (s.b.disco != n.disco_b)
            {
                s.b.disco = n.disco_b;
                s.b.len = 0;
            }
            continue;
        }
        // Only ports of the range this relay was given, and two that are not one.
        if (n.port_a < first || n.port_a > last || n.port_b < first || n.port_b > last || n.port_a == n.port_b)
        {
            ++c.not_opened;
            continue;
        }
        auto s = std::make_unique<session>();
        s->id = n.id;
        s->expires = n.expires;
        s->a.disco = n.disco_a;
        s->b.disco = n.disco_b;
        if (!open_side(*s, true, n.port_a) || !open_side(*s, false, n.port_b))
        {
            ++c.not_opened;
            end(*s);
            continue;
        }
        m_sessions.push_back(std::move(s));
    }
}

std::vector<udp_relay::bound_pair> udp_relay::bound_v4() const
{
    // An IPv4 address as a dual-stack port hears it, mapped into IPv6, taken as the IPv4 one.
    const auto v4 = [](const side& x, sockaddr_in& out) {
        if (!x.len)
            return false;
        if (x.peer.ss_family == AF_INET)
        {
            out = reinterpret_cast<const sockaddr_in&>(x.peer);
            return true;
        }
        const auto& in6 = reinterpret_cast<const sockaddr_in6&>(x.peer);
        if (x.peer.ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&in6.sin6_addr))
            return false;
        out = sockaddr_in{};
        out.sin_family = AF_INET;
        out.sin_port = in6.sin6_port;
        std::memcpy(&out.sin_addr, in6.sin6_addr.s6_addr + 12, 4);
        return true;
    };
    std::vector<bound_pair> out;
    for (const auto& s : m_sessions)
    {
        bound_pair p;
        p.id = s->id;
        p.port_a = s->a.port;
        p.port_b = s->b.port;
        if (v4(s->a, p.a) && v4(s->b, p.b))
            out.push_back(p);
    }
    return out;
}

void udp_relay::end(session& s)
{
    m_ports.retire(std::move(s.a.io));
    m_ports.retire(std::move(s.b.io));
}

void udp_relay::close()
{
    for (auto& s : m_sessions)
        end(*s);
    m_sessions.clear();
    ++m_generation;
}

void udp_relay::tick(int64_t now)
{
    for (auto it = m_sessions.begin(); it != m_sessions.end();)
        if ((*it)->expires && static_cast<int64_t>((*it)->expires) <= now)
        {
            end(**it);
            it = m_sessions.erase(it);
            ++m_generation;
        }
        else
            ++it;
}

bool udp_relay::admit(session& s, bool from_a, const sockaddr_storage& from, std::string_view bytes)
{
    side& me = from_a ? s.a : s.b;
    const side& other = from_a ? s.b : s.a;
    if (bytes.starts_with(disco::magic))
    {
        session_id id{};
        if (disco::open_bind(m_key, bytes, me.disco, id) && id == s.id)
        {
            if (!me.len || !same(from, me.peer))
                ++m_generation;
            me.peer = from;
            me.len = from.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
            ++c.binds;
        }
        else
            ++c.refused;
        return false;
    }
    if (!me.len || !same(from, me.peer))
    {
        ++c.foreign;
        return false;
    }
    if (!other.len)
    {
        ++c.unbound;
        return false;
    }
    return true;
}

void udp_relay::packet(session& s, bool from_a, net::udp_port& u, std::string_view bytes)
{
    const side& to = from_a ? s.b : s.a;
    if (admit(s, from_a, u.from, bytes) && to.io)
    {
        if (::sendto(to.io->fd, bytes.data(), bytes.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to.peer), to.len) >= 0)
        {
            ++c.packets;
            c.bytes += bytes.size();
        }
    }
    // What else waits on the port is taken without the ring, a batch in and a batch out.
    static thread_local char bufs[batch][packet_buf];
    for (int round = 0; round < rounds; ++round)
    {
        mmsghdr in[batch]{};
        iovec iov[batch];
        sockaddr_storage addr[batch];
        for (unsigned i = 0; i < batch; ++i)
        {
            iov[i] = {bufs[i], packet_buf};
            in[i].msg_hdr.msg_iov = &iov[i];
            in[i].msg_hdr.msg_iovlen = 1;
            in[i].msg_hdr.msg_name = &addr[i];
            in[i].msg_hdr.msg_namelen = sizeof addr[i];
        }
        const int n = ::recvmmsg(u.fd, in, batch, MSG_DONTWAIT, nullptr);
        if (n <= 0)
            return;
        mmsghdr out[batch]{};
        iovec oiov[batch];
        unsigned k = 0;
        size_t total = 0;
        for (int i = 0; i < n; ++i)
        {
            if ((in[i].msg_hdr.msg_flags & MSG_TRUNC) || !admit(s, from_a, addr[i], std::string_view(bufs[i], in[i].msg_len)))
                continue;
            oiov[k] = {bufs[i], in[i].msg_len};
            out[k].msg_hdr.msg_iov = &oiov[k];
            out[k].msg_hdr.msg_iovlen = 1;
            out[k].msg_hdr.msg_name = const_cast<sockaddr_storage*>(&to.peer);
            out[k].msg_hdr.msg_namelen = to.len;
            total += in[i].msg_len;
            ++k;
        }
        if (k && to.io)
        {
            const int sent = ::sendmmsg(to.io->fd, out, k, MSG_DONTWAIT);
            if (sent > 0)
            {
                c.packets += static_cast<uint64_t>(sent);
                c.bytes += total;
            }
        }
        if (static_cast<unsigned>(n) < batch)
            return;
    }
}

}   // namespace socketley::mesh
