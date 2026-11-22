#include "infra.h"

#include <netinet/in.h>

#include <algorithm>
#include <cstring>

#include "../util/random_id.h"

namespace socketley::dns
{

infra::infra()
{
    m_secret.k0 = random_u64();
    m_secret.k1 = random_u64();
}

std::string infra::key_of(const sockaddr_storage& addr)
{
    // The family, the port and the address bytes: what tells one server from another.
    std::string k;
    if (addr.ss_family == AF_INET)
    {
        const auto& a = reinterpret_cast<const sockaddr_in&>(addr);
        k.push_back('4');
        k.append(reinterpret_cast<const char*>(&a.sin_port), sizeof a.sin_port);
        k.append(reinterpret_cast<const char*>(&a.sin_addr), sizeof a.sin_addr);
    }
    else if (addr.ss_family == AF_INET6)
    {
        const auto& a = reinterpret_cast<const sockaddr_in6&>(addr);
        k.push_back('6');
        k.append(reinterpret_cast<const char*>(&a.sin6_port), sizeof a.sin6_port);
        k.append(reinterpret_cast<const char*>(&a.sin6_addr), sizeof a.sin6_addr);
    }
    else
        k.push_back('?');
    return k;
}

const infra::entry* infra::find(const sockaddr_storage& addr, int64_t now_ms) const
{
    const auto it = m_hosts.find(key_of(addr));
    if (it == m_hosts.end() || now_ms - it->second.used > keep_ms)
        return nullptr;
    return &it->second;
}

infra::entry& infra::get(const sockaddr_storage& addr, int64_t now_ms)
{
    std::string k = key_of(addr);
    auto it = m_hosts.find(k);
    if (it == m_hosts.end())
    {
        trim(now_ms);
        it = m_hosts.emplace(std::move(k), entry{}).first;
    }
    else if (now_ms - it->second.used > keep_ms)
        it->second = entry{};
    it->second.used = now_ms;
    return it->second;
}

uint32_t infra::score(const sockaddr_storage& addr, int64_t now_ms) const
{
    const entry* e = find(addr, now_ms);
    if (!e)
        return unknown_rtt_ms;
    const uint32_t backoff = std::min<uint16_t>(e->timeouts, 6);
    return std::min<uint64_t>(uint64_t{e->srtt} << backoff, 120000);
}

void infra::rtt(const sockaddr_storage& addr, uint32_t ms, int64_t now_ms)
{
    entry& e = get(addr, now_ms);
    e.timeouts = 0;
    if (!e.measured)
    {
        // RFC 6298 2.2: the first measurement sets the estimate and half of it as the variation.
        e.srtt = ms;
        e.rttvar = ms / 2;
        e.measured = true;
        return;
    }
    // RFC 6298 2.3, alpha 1/8 and beta 1/4.
    const uint32_t diff = ms > e.srtt ? ms - e.srtt : e.srtt - ms;
    e.rttvar = (3 * e.rttvar + diff) / 4;
    e.srtt = (7 * e.srtt + ms) / 8;
}

void infra::timeout(const sockaddr_storage& addr, int64_t now_ms)
{
    entry& e = get(addr, now_ms);
    if (e.timeouts < 0xFFFF)
        ++e.timeouts;
}

bool infra::lame(const sockaddr_storage& addr, std::string_view zone, int64_t now_ms) const
{
    std::string k = key_of(addr);
    k.append(zone);
    const auto it = m_lame.find(k);
    return it != m_lame.end() && now_ms < it->second;
}

void infra::set_lame(const sockaddr_storage& addr, std::string_view zone, int64_t now_ms)
{
    if (m_lame.size() >= max_entries)
        std::erase_if(m_lame, [&](const auto& p) { return now_ms >= p.second; });
    if (m_lame.size() >= max_entries)
        m_lame.clear();
    std::string k = key_of(addr);
    k.append(zone);
    m_lame[std::move(k)] = now_ms + keep_ms;
}

infra::dot_state infra::dot(const sockaddr_storage& addr, bool quic, int64_t now_ms) const
{
    if (const auto it = m_dot_failed.find(key_of(addr) + (quic ? 'q' : 't'));
        it != m_dot_failed.end() && now_ms < it->second)
        return dot_state::failed;
    const entry* e = find(addr, now_ms);
    if (!e)
        return dot_state::unknown;
    if (quic ? e->doq_works : e->dot_works)
        return dot_state::works;
    const int64_t probed = quic ? e->doq_probed_ms : e->dot_probed_ms;
    if (probed != 0 && now_ms - probed < dot_probe_ms)
        return dot_state::probing;
    return dot_state::unknown;
}

void infra::dot_probing(const sockaddr_storage& addr, bool quic, int64_t now_ms)
{
    entry& e = get(addr, now_ms);
    (quic ? e.doq_probed_ms : e.dot_probed_ms) = now_ms;
}

void infra::dot_result(const sockaddr_storage& addr, bool quic, bool ok, int64_t now_ms)
{
    entry& e = get(addr, now_ms);
    (quic ? e.doq_works : e.dot_works) = ok;
    (quic ? e.doq_probed_ms : e.dot_probed_ms) = 0;
    const std::string k = key_of(addr) + (quic ? 'q' : 't');
    if (ok)
    {
        m_dot_failed.erase(k);
        return;
    }
    if (m_dot_failed.size() >= max_entries)
        std::erase_if(m_dot_failed, [&](const auto& p) { return now_ms >= p.second; });
    if (m_dot_failed.size() >= max_entries)
        m_dot_failed.clear();
    m_dot_failed[k] = now_ms + dot_damping_ms;
}

void infra::client_cookie(const sockaddr_storage& addr, uint8_t out[cookie_len]) const
{
    const uint64_t h = siphash24(m_secret, key_of(addr));
    for (size_t i = 0; i < cookie_len; ++i)
        out[i] = static_cast<uint8_t>(h >> (8 * i));
}

void infra::trim(int64_t now_ms)
{
    if (m_hosts.size() < max_entries)
        return;
    std::erase_if(m_hosts, [&](const auto& p) { return now_ms - p.second.used > keep_ms; });
    if (m_hosts.size() >= max_entries)
        m_hosts.clear();
}

}   // namespace socketley::dns
