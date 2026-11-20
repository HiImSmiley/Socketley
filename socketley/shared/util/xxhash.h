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

}   // namespace socketley::xxhash
