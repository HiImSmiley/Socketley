#pragma once
// XXH32 and XXH64 as https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md defines them: the checksums of an
// LZ4 frame and of a zstd frame. Seeded with a constant anyone knows, so never for a table a client's keys fill
// (845a0860f); nh_hash is that.
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace socketley::xxhash
{

namespace detail
{
inline constexpr uint32_t p32_1 = 0x9E3779B1u, p32_2 = 0x85EBCA77u, p32_3 = 0xC2B2AE3Du, p32_4 = 0x27D4EB2Fu,
                          p32_5 = 0x165667B1u;
inline constexpr uint64_t p64_1 = 0x9E3779B185EBCA87ull, p64_2 = 0xC2B2AE3D27D4EB4Full, p64_3 = 0x165667B19E3779F9ull,
                          p64_4 = 0x85EBCA77C2B2AE63ull, p64_5 = 0x27D4EB2F165667C5ull;

inline uint32_t le32(const unsigned char* p)
{
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline uint64_t le64(const unsigned char* p)
{
    return uint64_t(le32(p)) | uint64_t(le32(p + 4)) << 32;
}
inline uint32_t round32(uint32_t acc, uint32_t lane)
{
    return std::rotl(acc + lane * p32_2, 13) * p32_1;
}
inline uint64_t round64(uint64_t acc, uint64_t lane)
{
    return std::rotl(acc + lane * p64_2, 31) * p64_1;
}
inline uint64_t merge64(uint64_t acc, uint64_t v)
{
    return (acc ^ round64(0, v)) * p64_1 + p64_4;
}
}   // namespace detail

inline uint32_t xxh32(const void* data, size_t n, uint32_t seed = 0)
{
    using namespace detail;
    const auto* p = static_cast<const unsigned char*>(data);
    const unsigned char* const end = p + n;
    uint32_t h;
    if (n >= 16)
    {
        uint32_t a = seed + p32_1 + p32_2, b = seed + p32_2, c = seed, d = seed - p32_1;
        for (; end - p >= 16; p += 16)
        {
            a = round32(a, le32(p));
            b = round32(b, le32(p + 4));
            c = round32(c, le32(p + 8));
            d = round32(d, le32(p + 12));
        }
        h = std::rotl(a, 1) + std::rotl(b, 7) + std::rotl(c, 12) + std::rotl(d, 18);
    }
    else
        h = seed + p32_5;
    h += static_cast<uint32_t>(n);
    for (; end - p >= 4; p += 4)
        h = std::rotl(h + le32(p) * p32_3, 17) * p32_4;
    for (; p < end; ++p)
        h = std::rotl(h + *p * p32_5, 11) * p32_1;
    h ^= h >> 15;
    h *= p32_2;
    h ^= h >> 13;
    h *= p32_3;
    h ^= h >> 16;
    return h;
}

// XXH64 over bytes given in pieces, as a zstd frame's content arrives block by block.
class xxh64_state
{
public:
    explicit xxh64_state(uint64_t seed = 0) : m_seed(seed)
    {
        m_v[0] = seed + detail::p64_1 + detail::p64_2;
        m_v[1] = seed + detail::p64_2;
        m_v[2] = seed;
        m_v[3] = seed - detail::p64_1;
    }

    void update(const void* data, size_t n)
    {
        const auto* p = static_cast<const unsigned char*>(data);
        m_total += n;
        if (m_held + n < 32)
        {
            std::memcpy(m_buf + m_held, p, n);
            m_held += n;
            return;
        }
        if (m_held)
        {
            const size_t take = 32 - m_held;
            std::memcpy(m_buf + m_held, p, take);
            stripe(m_buf);
            p += take;
            n -= take;
            m_held = 0;
        }
        for (; n >= 32; p += 32, n -= 32)
            stripe(p);
        std::memcpy(m_buf, p, n);
        m_held = n;
    }

    uint64_t digest() const
    {
        using namespace detail;
        uint64_t h;
        if (m_total >= 32)
        {
            h = std::rotl(m_v[0], 1) + std::rotl(m_v[1], 7) + std::rotl(m_v[2], 12) + std::rotl(m_v[3], 18);
            for (const uint64_t v : m_v)
                h = merge64(h, v);
        }
        else
            h = m_seed + p64_5;
        h += m_total;
        const unsigned char* p = m_buf;
        const unsigned char* const end = m_buf + m_held;
        for (; end - p >= 8; p += 8)
            h = std::rotl(h ^ round64(0, le64(p)), 27) * p64_1 + p64_4;
        if (end - p >= 4)
        {
            h = std::rotl(h ^ uint64_t(le32(p)) * p64_1, 23) * p64_2 + p64_3;
            p += 4;
        }
        for (; p < end; ++p)
            h = std::rotl(h ^ *p * p64_5, 11) * p64_1;
        h ^= h >> 33;
        h *= p64_2;
        h ^= h >> 29;
        h *= p64_3;
        h ^= h >> 32;
        return h;
    }

private:
    void stripe(const unsigned char* p)
    {
        for (int i = 0; i < 4; ++i)
            m_v[i] = detail::round64(m_v[i], detail::le64(p + 8 * i));
    }

    uint64_t m_seed;
    uint64_t m_v[4];
    unsigned char m_buf[32];
    size_t m_held{0};
    uint64_t m_total{0};
};

inline uint64_t xxh64(const void* data, size_t n, uint64_t seed = 0)
{
    xxh64_state s(seed);
    s.update(data, n);
    return s.digest();
}

// ─── XXH3, 64-bit, seed 0 and the default secret ───────────────────────────
// The hash Redis 8's DIGEST answers: short inputs mixed in one or two multiplications, 17..240 bytes in 16-byte pairs,
// longer ones in 64-byte stripes over eight accumulators, scrambled once per 1 KiB block.

namespace detail
{
inline constexpr unsigned char xxh3_secret[192] = {
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
};
inline constexpr uint64_t xxh3_mx1 = 0x165667919E3779F9ull, xxh3_mx2 = 0x9FB21C651E98DF25ull;

inline uint64_t fold128(uint64_t a, uint64_t b)
{
    const unsigned __int128 p = static_cast<unsigned __int128>(a) * b;
    return static_cast<uint64_t>(p) ^ static_cast<uint64_t>(p >> 64);
}
inline uint64_t xxh64_avalanche(uint64_t h)
{
    h ^= h >> 33;
    h *= p64_2;
    h ^= h >> 29;
    h *= p64_3;
    return h ^ (h >> 32);
}
inline uint64_t xxh3_avalanche(uint64_t h)
{
    h ^= h >> 37;
    h *= xxh3_mx1;
    return h ^ (h >> 32);
}
inline uint64_t xxh3_mix16(const unsigned char* in, const unsigned char* sec)
{
    return fold128(le64(in) ^ le64(sec), le64(in + 8) ^ le64(sec + 8));
}
inline void xxh3_stripe(uint64_t* acc, const unsigned char* in, const unsigned char* sec)
{
    for (int i = 0; i < 8; ++i)
    {
        const uint64_t v = le64(in + 8 * i), k = v ^ le64(sec + 8 * i);
        acc[i ^ 1] += v;
        acc[i] += (k & 0xFFFFFFFFull) * (k >> 32);
    }
}
}   // namespace detail

inline uint64_t xxh3_64(const void* data, size_t n)
{
    using namespace detail;
    const auto* in = static_cast<const unsigned char*>(data);
    const unsigned char* s = xxh3_secret;
    if (n == 0) return xxh64_avalanche(le64(s + 56) ^ le64(s + 64));
    if (n <= 3)
    {
        const uint32_t c = (uint32_t(in[0]) << 16) | (uint32_t(in[n >> 1]) << 24) | in[n - 1] | (uint32_t(n) << 8);
        return xxh64_avalanche(uint64_t(c) ^ uint64_t(le32(s) ^ le32(s + 4)));
    }
    if (n <= 8)
    {
        const uint64_t v = uint64_t(le32(in + n - 4)) + (uint64_t(le32(in)) << 32);
        uint64_t h = v ^ (le64(s + 8) ^ le64(s + 16));
        h ^= std::rotl(h, 49) ^ std::rotl(h, 24);
        h *= xxh3_mx2;
        h ^= (h >> 35) + n;
        h *= xxh3_mx2;
        return h ^ (h >> 28);
    }
    if (n <= 16)
    {
        const uint64_t lo = le64(in) ^ (le64(s + 24) ^ le64(s + 32));
        const uint64_t hi = le64(in + n - 8) ^ (le64(s + 40) ^ le64(s + 48));
        return xxh3_avalanche(n + __builtin_bswap64(lo) + hi + fold128(lo, hi));
    }
    if (n <= 128)
    {
        uint64_t acc = n * p64_1;
        if (n > 32)
        {
            if (n > 64)
            {
                if (n > 96) acc += xxh3_mix16(in + 48, s + 96) + xxh3_mix16(in + n - 64, s + 112);
                acc += xxh3_mix16(in + 32, s + 64) + xxh3_mix16(in + n - 48, s + 80);
            }
            acc += xxh3_mix16(in + 16, s + 32) + xxh3_mix16(in + n - 32, s + 48);
        }
        acc += xxh3_mix16(in, s) + xxh3_mix16(in + n - 16, s + 16);
        return xxh3_avalanche(acc);
    }
    if (n <= 240)
    {
        uint64_t acc = n * p64_1;
        for (size_t i = 0; i < 8; ++i) acc += xxh3_mix16(in + 16 * i, s + 16 * i);
        uint64_t end = xxh3_mix16(in + n - 16, s + 136 - 17);
        for (size_t i = 8; i < n / 16; ++i) end += xxh3_mix16(in + 16 * i, s + 16 * (i - 8) + 3);
        return xxh3_avalanche(xxh3_avalanche(acc) + end);
    }
    uint64_t acc[8] = {p32_3, p64_1, p64_2, p64_3, p64_4, p32_2, p64_5, p32_1};
    constexpr size_t stripes_per_block = (sizeof xxh3_secret - 64) / 8, block = 64 * stripes_per_block;
    const size_t blocks = (n - 1) / block;
    for (size_t b = 0; b < blocks; ++b)
    {
        for (size_t st = 0; st < stripes_per_block; ++st) xxh3_stripe(acc, in + b * block + st * 64, s + st * 8);
        for (int i = 0; i < 8; ++i)
        {
            uint64_t a = acc[i];
            a ^= a >> 47;
            a ^= le64(s + sizeof xxh3_secret - 64 + 8 * i);
            acc[i] = a * p32_1;
        }
    }
    const size_t last = ((n - 1) - block * blocks) / 64;
    for (size_t st = 0; st < last; ++st) xxh3_stripe(acc, in + blocks * block + st * 64, s + st * 8);
    xxh3_stripe(acc, in + n - 64, s + sizeof xxh3_secret - 64 - 7);
    uint64_t r = n * p64_1;
    for (int i = 0; i < 4; ++i) r += fold128(acc[2 * i] ^ le64(s + 11 + 16 * i), acc[2 * i + 1] ^ le64(s + 11 + 16 * i + 8));
    return xxh3_avalanche(r);
}

}   // namespace socketley::xxhash
