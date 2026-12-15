#include "overload.h"

#include <algorithm>
#include <cstring>

#include <netinet/in.h>

namespace socketley::overload
{

const char* reason_name(reason r)
{
    switch (r)
    {
    case reason::connections: return "connections";
    case reason::network:     return "network";
    case reason::rate:        return "rate";
    case reason::global_rate: return "global_rate";
    case reason::queue:       return "queue";
    case reason::pressure:    return "pressure";
    case reason::banned:      return "banned";
    }
    return "connections";
}

const char* reason_text(reason r)
{
    switch (r)
    {
    case reason::connections: return "too many connections";
    case reason::network:     return "too many connections from your network";
    case reason::rate:
    case reason::global_rate: return "too many requests";
    case reason::queue:       return "too busy";
    case reason::pressure:    return "out of memory";
    case reason::banned:      return "refused";
    }
    return "too many connections";
}

network_key network_key::of(const sockaddr_storage& a)
{
    network_key k;
    if (a.ss_family == AF_INET)
    {
        uint32_t v = 0;
        std::memcpy(&v, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, 4);
        k.bits   = ntohl(v) & 0xFFFFFF00u;
        k.family = AF_INET;
    }
    else if (a.ss_family == AF_INET6)
    {
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
        // An IPv4 client on a dual-stack socket is counted in its IPv4 /24.
        if (IN6_IS_ADDR_V4MAPPED(&v6))
        {
            uint32_t v = 0;
            std::memcpy(&v, v6.s6_addr + 12, 4);
            k.bits   = ntohl(v) & 0xFFFFFF00u;
            k.family = AF_INET;
        }
        else
        {
            for (int i = 0; i < 7; ++i)
                k.bits = (k.bits << 8) | v6.s6_addr[i];
            k.family = AF_INET6;
        }
    }
    return k;
}

size_t network_key_hash::operator()(const network_key& k) const noexcept
{
    char b[9];
    std::memcpy(b, &k.bits, 8);
    b[8] = static_cast<char>(k.family);
    return static_cast<size_t>(keyed_hash(std::string_view(b, sizeof b)));
}

void gate::configure(const limits& l)
{
    // A rate changed by an edit starts full, as a new limit should not open on an empty bucket.
    if (l.global_rate != m_limits.global_rate)
    {
        if (l.global_rate > 0)
            m_global.start(l.global_rate, std::max(1.0, l.global_rate), rate_clock_ms());
        else
            m_global.stop();
    }
    m_limits = l;
}

bool gate::admit_connection(size_t open, const sockaddr_storage* peer, reason& why)
{
    if (m_limits.connections && open >= m_limits.connections)
        return refuse(reason::connections, why), false;
    // Before the OOM killer, not at it: a runtime whose memory is under pressure keeps the connections it has.
    if (m_limits.pressure > 0 && m_pressure > m_limits.pressure)
        return refuse(reason::pressure, why), false;
    if (!peer || !m_limits.per_network || (peer->ss_family != AF_INET && peer->ss_family != AF_INET6))
        return true;
    const network_key k = network_key::of(*peer);
    auto it = m_networks.find(k);
    if (it == m_networks.end())
    {
        // Every network held has a connection open, so a table at its bound is one of that many networks connected;
        // a further network is refused as the bound of connections in all would.
        if (m_networks.size() >= max_networks)
            return refuse(reason::network, why), false;
        it = m_networks.emplace(k, 0).first;
    }
    if (it->second >= m_limits.per_network)
        return refuse(reason::network, why), false;
    ++it->second;
    return true;
}

void gate::leave(const sockaddr_storage* peer)
{
    if (!peer || (peer->ss_family != AF_INET && peer->ss_family != AF_INET6) || m_networks.empty())
        return;
    auto it = m_networks.find(network_key::of(*peer));
    if (it == m_networks.end())
        return;
    if (--it->second == 0)
        m_networks.erase(it);
}

uint32_t gate::open_from(const sockaddr_storage& peer) const
{
    auto it = m_networks.find(network_key::of(peer));
    return it == m_networks.end() ? 0 : it->second;
}

bool gate::admit_request(const client_key& who, int64_t now_ms, reason& why)
{
    if (m_limits.rate > 0 && !m_clients.take(who, m_limits.rate, std::max(1.0, m_limits.rate), now_ms))
        return refuse(reason::rate, why), false;
    if (m_limits.global_rate > 0 && !m_global.take(now_ms))
        return refuse(reason::global_rate, why), false;
    return true;
}

bool gate::admit_queued(int64_t waited_ms, int64_t now_ms, reason& why)
{
    if (!m_limits.queue_target_ms)
        return true;
    const int64_t target = m_limits.queue_target_ms;
    // A wait under the target is a queue that drains, whatever the interval said.
    if (waited_ms < target)
    {
        m_standing = false;
        m_min_wait = -1;
        m_interval_end = now_ms + queue_interval_ms;
        return true;
    }
    if (m_min_wait < 0 || waited_ms < m_min_wait)
        m_min_wait = waited_ms;
    if (now_ms >= m_interval_end)
    {
        // A whole interval without one wait under the target: the queue stands, and is shed until it drains.
        m_standing     = m_interval_end != 0 && m_min_wait >= target;
        m_min_wait     = -1;
        m_interval_end = now_ms + queue_interval_ms;
    }
    if (!m_standing)
        return true;
    return refuse(reason::queue, why), false;
}

}   // namespace socketley::overload
