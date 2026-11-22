#include "md5_mb.h"

#include <cstring>
#include <utility>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace socketley::crypto
{

namespace
{

// RFC 1321 3.4: T[i] = floor(2^32 * |sin(i + 1)|), the shift of each step, and which word of the block it adds.
constexpr uint32_t K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
constexpr int S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                       5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                       4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                       6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
constexpr int G[64] = {0, 1, 2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                       1, 6, 11, 0,  5,  10, 15, 4,  9,  14, 3,  8,  13, 2,  7,  12,
                       5, 8, 11, 14, 1,  4,  7,  10, 13, 0,  3,  6,  9,  12, 15, 2,
                       0, 7, 14, 5,  12, 3,  10, 1,  8,  15, 6,  13, 4,  11, 2,  9};

inline uint32_t rotl(uint32_t x, int s) { return (x << s) | (x >> (32 - s)); }

inline uint32_t le32(const uint8_t* p)
{
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;   // x86 and every other target this builds for are little-endian, as MD5's words are
}

void blocks_scalar(md5_state& st, const uint8_t* p, size_t n)
{
    for (size_t blk = 0; blk < n; ++blk, p += md5_block)
    {
        uint32_t w[16];
        for (int j = 0; j < 16; ++j)
            w[j] = le32(p + 4 * j);
        uint32_t a = st.a, b = st.b, c = st.c, d = st.d;
        for (int i = 0; i < 64; ++i)
        {
            uint32_t f;
            if (i < 16)
                f = (b & c) | (~b & d);
            else if (i < 32)
                f = (b & d) | (c & ~d);
            else if (i < 48)
                f = b ^ c ^ d;
            else
                f = c ^ (b | ~d);
            const uint32_t t = d;
            d = c;
            c = b;
            b = b + rotl(a + f + K[i] + w[G[i]], S[i]);
            a = t;
        }
        st.a += a;
        st.b += b;
        st.c += c;
        st.d += d;
        st.bytes += md5_block;
    }
}

#if defined(__x86_64__)

using v8 = __m256i;

#define AVX2 __attribute__((target("avx2")))

AVX2 inline v8 add(v8 x, v8 y) { return _mm256_add_epi32(x, y); }

template <int I>
AVX2 inline void step(v8& a, v8 b, v8 c, v8 d, const v8* w)
{
    v8 f;
    if constexpr (I < 16)
        f = _mm256_or_si256(_mm256_and_si256(b, c), _mm256_andnot_si256(b, d));
    else if constexpr (I < 32)
        f = _mm256_or_si256(_mm256_and_si256(b, d), _mm256_andnot_si256(d, c));
    else if constexpr (I < 48)
        f = _mm256_xor_si256(_mm256_xor_si256(b, c), d);
    else
        f = _mm256_xor_si256(c, _mm256_or_si256(b, _mm256_xor_si256(d, _mm256_set1_epi32(-1))));
    const v8 t = add(add(a, f), add(_mm256_set1_epi32(static_cast<int>(K[I])), w[G[I]]));
    a = add(b, _mm256_or_si256(_mm256_slli_epi32(t, S[I]), _mm256_srli_epi32(t, 32 - S[I])));
}

// Four steps, each register taking its turn as `a`: the names rotate rather than the values.
template <int I>
AVX2 inline void round4(v8& a, v8& b, v8& c, v8& d, const v8* w)
{
    step<I + 0>(a, b, c, d, w);
    step<I + 1>(d, a, b, c, w);
    step<I + 2>(c, d, a, b, w);
    step<I + 3>(b, c, d, a, w);
}

template <int... I>
AVX2 inline void rounds(v8& a, v8& b, v8& c, v8& d, const v8* w, std::integer_sequence<int, I...>)
{
    (round4<I * 4>(a, b, c, d, w), ...);
}

AVX2 void blocks_x8(md5_state* st, const uint8_t* const* data, size_t lanes, size_t n)
{
    const uint8_t* p[md5_lanes];
    for (size_t l = 0; l < md5_lanes; ++l)
        p[l] = data[l < lanes ? l : 0];
    alignas(32) uint32_t sa[md5_lanes], sb[md5_lanes], sc[md5_lanes], sd[md5_lanes];
    for (size_t l = 0; l < md5_lanes; ++l)
    {
        const md5_state& s = st[l < lanes ? l : 0];
        sa[l] = s.a;
        sb[l] = s.b;
        sc[l] = s.c;
        sd[l] = s.d;
    }
    v8 A = _mm256_load_si256(reinterpret_cast<const v8*>(sa)), B = _mm256_load_si256(reinterpret_cast<const v8*>(sb)),
       C = _mm256_load_si256(reinterpret_cast<const v8*>(sc)), D = _mm256_load_si256(reinterpret_cast<const v8*>(sd));
    for (size_t blk = 0; blk < n; ++blk)
    {
        // Word j of the block of every lane, side by side.
        v8 w[16];
        const size_t off = blk * md5_block;
        for (int j = 0; j < 16; ++j)
        {
            const size_t o = off + 4 * static_cast<size_t>(j);
            w[j] = _mm256_setr_epi32(static_cast<int>(le32(p[0] + o)), static_cast<int>(le32(p[1] + o)),
                                     static_cast<int>(le32(p[2] + o)), static_cast<int>(le32(p[3] + o)),
                                     static_cast<int>(le32(p[4] + o)), static_cast<int>(le32(p[5] + o)),
                                     static_cast<int>(le32(p[6] + o)), static_cast<int>(le32(p[7] + o)));
        }
        v8 a = A, b = B, c = C, d = D;
        rounds(a, b, c, d, w, std::make_integer_sequence<int, 16>{});
        A = add(A, a);
        B = add(B, b);
        C = add(C, c);
        D = add(D, d);
    }
    _mm256_store_si256(reinterpret_cast<v8*>(sa), A);
    _mm256_store_si256(reinterpret_cast<v8*>(sb), B);
    _mm256_store_si256(reinterpret_cast<v8*>(sc), C);
    _mm256_store_si256(reinterpret_cast<v8*>(sd), D);
    for (size_t l = 0; l < lanes; ++l)
    {
        st[l].a = sa[l];
        st[l].b = sb[l];
        st[l].c = sc[l];
        st[l].d = sd[l];
        st[l].bytes += n * md5_block;
    }
}

#undef AVX2

#endif

}   // namespace

bool md5_mb_simd()
{
#if defined(__x86_64__)
    static const bool yes = __builtin_cpu_supports("avx2");
    return yes;
#else
    return false;
#endif
}

void md5_blocks(md5_state& st, const uint8_t* data, size_t nblocks) { blocks_scalar(st, data, nblocks); }

void md5_blocks_mb(md5_state* st, const uint8_t* const* data, size_t lanes, size_t nblocks)
{
    if (lanes == 0 || nblocks == 0)
        return;
#if defined(__x86_64__)
    // One message alone runs faster on the scalar chain than in one lane of eight.
    if (lanes > 1 && md5_mb_simd())
    {
        blocks_x8(st, data, lanes, nblocks);
        return;
    }
#endif
    for (size_t l = 0; l < lanes; ++l)
        blocks_scalar(st[l], data[l], nblocks);
}

std::array<uint8_t, 16> md5_finish(md5_state st, const uint8_t* tail, size_t tail_len)
{
    // The tail, a 1 bit, zeros to 56 bytes of the last block, and the message's length in bits.
    uint8_t last[2 * md5_block] = {};
    std::memcpy(last, tail, tail_len);
    last[tail_len] = 0x80;
    const size_t n = tail_len < 56 ? 1 : 2;
    const uint64_t bits = (st.bytes + tail_len) * 8;
    for (int i = 0; i < 8; ++i)
        last[n * md5_block - 8 + static_cast<size_t>(i)] = static_cast<uint8_t>(bits >> (8 * i));
    blocks_scalar(st, last, n);
    std::array<uint8_t, 16> out{};
    const uint32_t words[4] = {st.a, st.b, st.c, st.d};
    std::memcpy(out.data(), words, 16);
    return out;
}

}   // namespace socketley::crypto
