#pragma once
// A token bucket for --rate-limit: `rate` tokens a second, at most `burst` kept, refilled by the time since it was
// last asked rather than by a timer. One per connection in server, cache and proxy, one per client in mail and dns.
//
// The time is the caller's, in milliseconds of a coarse clock, since a bucket is asked per request and a limit counted
// per second does not care about a millisecond (coarse_clock.h).
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

#include "../util/keyed_hash.h"

namespace socketley
{

// Now on CLOCK_MONOTONIC_COARSE, in milliseconds: what server, cache and proxy charge their buckets by.
inline int64_t rate_clock_ms() noexcept
{
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

struct rate_bucket
{
    double  rate{0};     // tokens a second; 0 is no limit
    double  burst{0};
    double  tokens{0};
    int64_t last_ms{0};  // when it was last asked; 0 for never

    bool limited() const { return rate > 0; }

    // Full, from `now_ms` on.
    void start(double per_second, double most, int64_t now_ms)
    {
        rate    = per_second;
        burst   = most;
        tokens  = most;
        last_ms = now_ms;
    }

    // No limit any more, as a connection struct handed on must not carry its last owner's.
    void stop()
    {
        rate = burst = tokens = 0;
        last_ms = 0;
    }

    // `n` tokens taken when there are as many, after the bucket is refilled for the time since it was last asked;
    // false, with nothing taken, when there are not.
    bool take(int64_t now_ms, double n = 1.0)
    {
        if (now_ms > last_ms)
        {
            tokens  = std::min(burst, tokens + rate * static_cast<double>(now_ms - last_ms) / 1000.0);
            last_ms = now_ms;
        }
        if (tokens < n)
            return false;
        tokens -= n;
        return true;
    }

    // Tokens taken and then not used, as when a second limit refused what this one let through.
    void give_back(double n = 1.0) { tokens = std::min(burst, tokens + n); }
};

// A client as its bucket is kept: IPv4 by its address, IPv6 by its /64, since one host holds 2^64 of those and a
// limit per address would be none. Bytes rather than text, so the packet path builds no string.
struct client_key
{
    uint64_t bits{0};
    uint8_t  family{0};

    static client_key of(const sockaddr_storage& a)
    {
        client_key k;
        if (a.ss_family == AF_INET)
        {
            uint32_t v = 0;
            std::memcpy(&v, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, 4);
            k.bits   = v;
            k.family = AF_INET;
        }
        else if (a.ss_family == AF_INET6)
        {
            const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
            // An IPv4 client on a dual-stack socket is that IPv4 client.
            if (IN6_IS_ADDR_V4MAPPED(&v6))
            {
                uint32_t v = 0;
                std::memcpy(&v, v6.s6_addr + 12, 4);
                k.bits   = v;
                k.family = AF_INET;
            }
            else
            {
                std::memcpy(&k.bits, v6.s6_addr, 8);
                k.family = AF_INET6;
            }
        }
        return k;
    }
    bool operator==(const client_key&) const = default;
};

// Hashed under this process's key, since the keys are chosen by whoever sends the packets (47566661b).
struct client_key_hash
{
    size_t operator()(const client_key& k) const noexcept
    {
        char b[9];
        std::memcpy(b, &k.bits, 8);
        b[8] = static_cast<char>(k.family);
        return static_cast<size_t>(keyed_hash(std::string_view(b, sizeof b)));
    }
};

// A bucket per client, at most `cap` of them: a table that would grow past that forgets the clients whose buckets are
// full again, which have nothing to remember, and if none are, the eighth asked least lately, as failure_bar does --
// never all of them, which let anyone with a /48 of /64s reset every client's limit, its own too (R12-R8).
class rate_table
{
public:
    explicit rate_table(size_t cap) : m_cap(cap) {}

    // Whether `who` may have a token now, at `rate` a second with `burst` kept.
    bool take(const client_key& who, double rate, double burst, int64_t now_ms)
    {
        auto it = m_buckets.find(who);
        if (it == m_buckets.end())
        {
            if (m_buckets.size() >= m_cap)
                forget(now_ms);
            it = m_buckets.emplace(who, rate_bucket{}).first;
            it->second.start(rate, burst, now_ms);
        }
        rate_bucket& b = it->second;
        // A rate changed by an edit is taken at once.
        b.rate  = rate;
        b.burst = burst;
        return b.take(now_ms);
    }

    size_t size() const { return m_buckets.size(); }
    void   clear() { m_buckets.clear(); }

private:
    // An eighth at once, so a flood of new keys pays a scan per thousands of them and not one each; a client asking
    // now, limited or not, is among the last to go.
    void forget(int64_t now_ms)
    {
        std::erase_if(m_buckets, [now_ms](auto& kv) {
            rate_bucket& b = kv.second;
            return b.tokens + b.rate * static_cast<double>(now_ms - b.last_ms) / 1000.0 >= b.burst;
        });
        if (m_buckets.size() < m_cap)
            return;
        std::vector<std::pair<int64_t, client_key>> asked;
        asked.reserve(m_buckets.size());
        for (const auto& [k, b] : m_buckets)
            asked.emplace_back(b.last_ms, k);
        const size_t cut = std::max<size_t>(1, asked.size() / 8);
        std::nth_element(asked.begin(), asked.begin() + static_cast<std::ptrdiff_t>(cut - 1), asked.end(),
                         [](const auto& x, const auto& y) { return x.first < y.first; });
        for (size_t i = 0; i < cut; ++i)
            m_buckets.erase(asked[i].second);
    }

    size_t m_cap;
    std::unordered_map<client_key, rate_bucket, client_key_hash> m_buckets;
};

}   // namespace socketley
