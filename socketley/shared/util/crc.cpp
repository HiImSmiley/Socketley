#include "crc.h"

#include <array>
#include <cstring>

#if defined(__x86_64__)
#include <immintrin.h>
#endif
#if defined(__aarch64__)
#include <arm_acle.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

namespace socketley::crc
{

namespace
{

#if defined(__x86_64__)
// SSE4.2's crc32 instruction computes the Castagnoli polynomial eight bytes a step, on the register as it stands.
__attribute__((target("sse4.2")))
uint32_t crc32c_sse42_register(uint32_t reg, const unsigned char* p, size_t len)
{
    uint64_t c = reg;
    while (len >= 8)
    {
        uint64_t v;
        std::memcpy(&v, p, 8);
        c = __builtin_ia32_crc32di(c, v);
        p += 8;
        len -= 8;
    }
    uint32_t c32 = static_cast<uint32_t>(c);
    while (len--)
        c32 = __builtin_ia32_crc32qi(c32, *p++);
    return c32;
}

uint32_t crc32c_sse42(const unsigned char* p, size_t len, uint32_t crc)
{
    return ~crc32c_sse42_register(~crc, p, len);
}
#endif

// The reflected polynomials of CRC-32 (zlib, gzip), CRC-32C (Castagnoli) and CRC-64/NVME.
constexpr uint32_t crc32_poly = 0xEDB88320u;
constexpr uint32_t crc32c_poly = 0x82F63B78u;
constexpr uint64_t crc64_poly = 0x9A6C9329AC4BC9B5ull;

constexpr std::array<uint64_t, 256> make_crc64_table()
{
    std::array<uint64_t, 256> t{};
    for (uint64_t i = 0; i < 256; ++i)
    {
        uint64_t c = i;
        for (int k = 0; k < 8; ++k)
            c = (c & 1) ? (c >> 1) ^ crc64_poly : c >> 1;
        t[i] = c;
    }
    return t;
}

constexpr auto crc64_table = make_crc64_table();

uint64_t crc32_bytes(uint64_t crc, const unsigned char* p, size_t n)
{
    return crc32_register(static_cast<uint32_t>(crc), p, n);
}


uint64_t crc64_bytes(uint64_t crc, const unsigned char* p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        crc = crc64_table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc;
}

// x^e mod P for a reflected CRC of `width` bits, placed so that bit j is the coefficient of x^(63-j) whatever the width.
constexpr uint64_t crc_xpow(uint64_t poly, int width, unsigned e)
{
    uint64_t v = 1ull << (width - 1);
    for (unsigned i = 0; i < e; ++i)
        v = (v & 1) ? (v >> 1) ^ poly : v >> 1;
    return v << (64 - width);
}

// A reflected CRC whose initial value and final xor are all ones: its table step, and the keys that fold it, since
// folding 128 bits of pending CRC across D bits multiplies its halves by x^(D+63) and x^(D-1) mod P, one less than
// the distance because a carry-less product of two reflected values lands one bit low.
struct crc_kind
{
    uint64_t ones;
    uint64_t (*bytes)(uint64_t, const unsigned char*, size_t);
    uint64_t far128, near128, far1024, near1024;
};

constexpr crc_kind make_crc_kind(uint64_t poly, int width, uint64_t (*bytes)(uint64_t, const unsigned char*, size_t))
{
    return {~0ull >> (64 - width), bytes, crc_xpow(poly, width, 128 + 63), crc_xpow(poly, width, 128 - 1),
            crc_xpow(poly, width, 1024 + 63), crc_xpow(poly, width, 1024 - 1)};
}
constexpr crc_kind crc32_kind = make_crc_kind(crc32_poly, 32, crc32_bytes);
constexpr crc_kind crc64_kind = make_crc_kind(crc64_poly, 64, crc64_bytes);

#if defined(__x86_64__)
__attribute__((target("pclmul,sse4.1")))
inline __m128i fold(__m128i acc, __m128i keys, __m128i next)
{
    return _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(acc, keys, 0x00), _mm_clmulepi64_si128(acc, keys, 0x11)),
                         next);
}

// Eight lanes of 128 bits fold 128 bytes a step, then into one lane, whose CRC the table finishes; n >= 128.
__attribute__((target("pclmul,sse4.1")))
uint64_t crc_pclmul(const crc_kind& k, uint64_t crc, const unsigned char*& p, size_t& n)
{
    auto load = [](const unsigned char* q) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(q)); };
    const __m128i k1024 = _mm_set_epi64x(static_cast<long long>(k.near1024), static_cast<long long>(k.far1024));
    const __m128i k128  = _mm_set_epi64x(static_cast<long long>(k.near128), static_cast<long long>(k.far128));
    __m128i x[8];
    for (int i = 0; i < 8; ++i)
        x[i] = load(p + 16 * i);
    x[0] = _mm_xor_si128(x[0], _mm_cvtsi64_si128(static_cast<long long>(crc)));
    p += 128;
    n -= 128;
    for (; n >= 128; p += 128, n -= 128)
        for (int i = 0; i < 8; ++i)
            x[i] = fold(x[i], k1024, load(p + 16 * i));
    __m128i acc = x[0];
    for (int i = 1; i < 8; ++i)
        acc = fold(acc, k128, x[i]);
    for (; n >= 16; p += 16, n -= 16)
        acc = fold(acc, k128, load(p));
    alignas(16) unsigned char lane[16];
    _mm_store_si128(reinterpret_cast<__m128i*>(lane), acc);
    return k.bytes(0, lane, 16);
}
#endif

// Folded where the CPU can, and by table for what is left.
uint64_t crc_update(const crc_kind& k, uint64_t crc, const unsigned char* p, size_t n)
{
    crc ^= k.ones;
#if defined(__x86_64__)
    static const bool hw = __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse4.1");
    if (hw && n >= 128)
        crc = crc_pclmul(k, crc, p, n);
#endif
    return k.bytes(crc, p, n) ^ k.ones;
}

// The CRC of A then B from those of A and B, as zlib's crc32_combine does it for any reflected CRC whose
// initial value and final xor are the same: the CRC of A times x^(8 len_b) mod P, plus the CRC of B.
struct crc_field
{
    uint64_t poly;
    int      width;

    uint64_t top() const { return 1ull << (width - 1); }

    // a * b mod P, both reflected with x^0 at the top bit.
    uint64_t mul(uint64_t a, uint64_t b) const
    {
        uint64_t p = 0;
        for (uint64_t m = top(); m; m >>= 1)
        {
            if (a & m)
                p ^= b;
            b = (b & 1) ? (b >> 1) ^ poly : b >> 1;
        }
        return p;
    }

    // x^(n 2^k) mod P, from x^(2^k) squared once per bit of n.
    uint64_t xpow2n(uint64_t n, unsigned k) const
    {
        uint64_t sq = top() >> 1;
        for (unsigned i = 0; i < k; ++i)
            sq = mul(sq, sq);
        uint64_t p = top();
        for (; n; n >>= 1, sq = mul(sq, sq))
            if (n & 1)
                p = mul(sq, p);
        return p;
    }

    uint64_t combine(uint64_t a, uint64_t b, uint64_t len_b) const { return mul(xpow2n(len_b, 3), a) ^ b; }
};

#if defined(__x86_64__)
// One stream of the crc32c instruction waits on the step before it (three cycles on x86), so three
// run side by side over three blocks of a length and are joined: the register after A, B, C is that after A shifted
// past B and C, xor that after B (from 0) shifted past C, xor that after C (from 0). A shift past n bytes multiplies
// by x^(8n) mod P, done as one carry-less multiply by x^(8n - 33) and one crc32c of the product: a carry-less product
// of two reflected values lands one degree high, and the instruction multiplies by x^32.
struct crc32c_block
{
    size_t   len;
    uint64_t past1, past2;  // x^(8 len - 33), x^(16 len - 33) mod P
};

const std::array<crc32c_block, 3>& crc32c_blocks()
{
    static const std::array<crc32c_block, 3> blocks = [] {
        const crc_field f{crc32c_poly, 32};
        std::array<crc32c_block, 3> b{};
        const size_t lens[3] = {4096, 512, 128};
        for (size_t i = 0; i < 3; ++i)
            b[i] = {lens[i], f.xpow2n(8 * lens[i] - 33, 0), f.xpow2n(16 * lens[i] - 33, 0)};
        return b;
    }();
    return blocks;
}

__attribute__((target("sse4.2,pclmul")))
inline uint32_t x86_shift(uint32_t c, uint64_t key)
{
    const __m128i prod = _mm_clmulepi64_si128(_mm_cvtsi32_si128(static_cast<int>(c)),
                                              _mm_cvtsi64_si128(static_cast<long long>(key)), 0x00);
    return static_cast<uint32_t>(_mm_crc32_u64(0, static_cast<uint64_t>(_mm_cvtsi128_si64(prod))));
}

__attribute__((target("sse4.2,pclmul")))
uint32_t crc32c_x86_3_register(uint32_t c, const unsigned char* p, size_t len)
{
    for (const crc32c_block& k : crc32c_blocks())
        while (len >= 3 * k.len)
        {
            uint64_t a = c, b = 0, d = 0;
            const unsigned char* q1 = p + k.len;
            const unsigned char* q2 = p + 2 * k.len;
            for (size_t i = 0; i < k.len; i += 8)
            {
                uint64_t va, vb, vd;
                std::memcpy(&va, p + i, 8);
                std::memcpy(&vb, q1 + i, 8);
                std::memcpy(&vd, q2 + i, 8);
                a = _mm_crc32_u64(a, va);
                b = _mm_crc32_u64(b, vb);
                d = _mm_crc32_u64(d, vd);
            }
            c = x86_shift(static_cast<uint32_t>(a), k.past2) ^ x86_shift(static_cast<uint32_t>(b), k.past1) ^
                static_cast<uint32_t>(d);
            p += 3 * k.len;
            len -= 3 * k.len;
        }
    return crc32c_sse42_register(c, p, len);
}
#endif

#if defined(__aarch64__)
// ARMv8's crc32c instructions, eight bytes a step on the register as it stands.
__attribute__((target("+crc")))
uint32_t crc32c_arm_register(uint32_t c, const unsigned char* p, size_t len)
{
    while (len >= 8)
    {
        uint64_t v;
        std::memcpy(&v, p, 8);
        c = __crc32cd(c, v);
        p += 8;
        len -= 8;
    }
    while (len--)
        c = __crc32cb(c, *p++);
    return c;
}

#endif

} // namespace

uint32_t crc32(const void* p, size_t n, uint32_t crc)
{
    return static_cast<uint32_t>(crc_update(crc32_kind, crc, static_cast<const unsigned char*>(p), n));
}

uint64_t crc64nvme(const void* p, size_t n, uint64_t crc)
{
    return crc_update(crc64_kind, crc, static_cast<const unsigned char*>(p), n);
}

uint32_t crc32_combine(uint32_t a, uint32_t b, uint64_t len_b)
{
    return static_cast<uint32_t>(crc_field{crc32_poly, 32}.combine(a, b, len_b));
}

uint32_t crc32c_combine(uint32_t a, uint32_t b, uint64_t len_b)
{
    return static_cast<uint32_t>(crc_field{crc32c_poly, 32}.combine(a, b, len_b));
}

uint64_t crc64nvme_combine(uint64_t a, uint64_t b, uint64_t len_b)
{
    return crc_field{crc64_poly, 64}.combine(a, b, len_b);
}

uint32_t crc32c(const void* data, size_t len, uint32_t crc)
{
#if defined(__x86_64__)
    // Three streams where PCLMUL can join them, from three of the smallest blocks; one below that.
    static const bool three = __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse4.2");
    if (three && len >= 3 * 128)
        return ~crc32c_x86_3_register(~crc, static_cast<const unsigned char*>(data), len);
    static const bool hw = __builtin_cpu_supports("sse4.2");
    if (hw)
        return crc32c_sse42(static_cast<const unsigned char*>(data), len, crc);
#elif defined(__aarch64__)
    // arm64 is no performance target: the instruction where the CPU says it has it, one stream, the floor armv8-a.
    static const bool hw = getauxval(AT_HWCAP) & HWCAP_CRC32;
    if (hw)
        return ~crc32c_arm_register(~crc, static_cast<const unsigned char*>(data), len);
#endif
    return ~detail::sliced(detail::castagnoli, ~crc, data, len);
}

} // namespace socketley::crc
