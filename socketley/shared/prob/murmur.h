#pragma once
// Austin Appleby's MurmurHash2 in its 32-bit form and its 64-bit form MurmurHash64A (public domain), which Redis 8's
// probabilistic types hash their items with: the same item lands in the same bits, buckets and counters as there.
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace socketley::prob
{

inline uint64_t load64_le(const unsigned char* p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = v << 8 | p[i];
    return v;
}

inline uint32_t load32_le(const unsigned char* p)
{
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

inline uint64_t murmur64a(const void* key, size_t len, uint64_t seed)
{
    constexpr uint64_t m = 0xc6a4a7935bd1e995ULL;
    constexpr int r = 47;
    const auto* p = static_cast<const unsigned char*>(key);
    uint64_t h = seed ^ (static_cast<uint64_t>(len) * m);
    const size_t blocks = len / 8;
    for (size_t i = 0; i < blocks; ++i, p += 8)
    {
        uint64_t k = load64_le(p);
        k *= m;
        k ^= k >> r;
        k *= m;
        h ^= k;
        h *= m;
    }
    const size_t tail = len & 7;
    if (tail)
    {
        for (size_t i = tail; i-- > 0;) h ^= static_cast<uint64_t>(p[i]) << (8 * i);
        h *= m;
    }
    h ^= h >> r;
    h *= m;
    h ^= h >> r;
    return h;
}

inline uint32_t murmur2(const void* key, size_t len, uint32_t seed)
{
    constexpr uint32_t m = 0x5bd1e995;
    constexpr int r = 24;
    const auto* p = static_cast<const unsigned char*>(key);
    uint32_t h = seed ^ static_cast<uint32_t>(len);
    while (len >= 4)
    {
        uint32_t k = load32_le(p);
        k *= m;
        k ^= k >> r;
        k *= m;
        h *= m;
        h ^= k;
        p += 4;
        len -= 4;
    }
    switch (len)
    {
    case 3: h ^= static_cast<uint32_t>(p[2]) << 16; [[fallthrough]];
    case 2: h ^= static_cast<uint32_t>(p[1]) << 8; [[fallthrough]];
    case 1: h ^= p[0]; h *= m; break;
    default: break;
    }
    h ^= h >> 13;
    h *= m;
    h ^= h >> 15;
    return h;
}

}   // namespace socketley::prob
