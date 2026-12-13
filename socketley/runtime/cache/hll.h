#pragma once
// HyperLogLog in Redis's string format, so a value GET returns, DUMP carries or another Redis reads is the same bytes:
// a 16-byte header ("HYLL", the encoding, the cached cardinality with its top bit "stale"), then 16384 six-bit
// registers, dense or as the sparse opcodes ZERO (00xxxxxx), XZERO (01xxxxxx yyyyyyyy) and VAL (1vvvvvxx).  The hash is
// MurmurHash64A with Redis's seed; the estimate is Ertl's improved one, as Redis computes it.
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace cache_hll
{

inline constexpr int P = 14;
inline constexpr int REGS = 1 << P;
inline constexpr int Q = 64 - P;
inline constexpr int BITS = 6;
inline constexpr int REG_MAX = (1 << BITS) - 1;
inline constexpr size_t HDR = 16;
inline constexpr size_t DENSE_SIZE = HDR + (REGS * BITS + 7) / 8;
inline constexpr uint8_t DENSE = 0, SPARSE = 1;
inline constexpr int SPARSE_VAL_MAX = 32;

inline uint64_t murmur64a(const void* key, size_t len, uint64_t seed)
{
    const uint64_t m = 0xc6a4a7935bd1e995ULL;
    const int r = 47;
    uint64_t h = seed ^ (len * m);
    const auto* data = static_cast<const uint8_t*>(key);
    const uint8_t* end = data + (len - (len & 7));
    while (data != end)
    {
        uint64_t k;
        std::memcpy(&k, data, 8);
        k *= m;
        k ^= k >> r;
        k *= m;
        h ^= k;
        h *= m;
        data += 8;
    }
    switch (len & 7)
    {
        case 7: h ^= static_cast<uint64_t>(data[6]) << 48; [[fallthrough]];
        case 6: h ^= static_cast<uint64_t>(data[5]) << 40; [[fallthrough]];
        case 5: h ^= static_cast<uint64_t>(data[4]) << 32; [[fallthrough]];
        case 4: h ^= static_cast<uint64_t>(data[3]) << 24; [[fallthrough]];
        case 3: h ^= static_cast<uint64_t>(data[2]) << 16; [[fallthrough]];
        case 2: h ^= static_cast<uint64_t>(data[1]) << 8; [[fallthrough]];
        case 1: h ^= static_cast<uint64_t>(data[0]); h *= m; break;
        default: break;
    }
    h ^= h >> r;
    h *= m;
    h ^= h >> r;
    return h;
}

// The register an element falls in and the run of zeros it shows, plus one.
inline int pat_len(std::string_view ele, int& index)
{
    uint64_t hash = murmur64a(ele.data(), ele.size(), 0xadc83b19ULL);
    index = static_cast<int>(hash & (REGS - 1));
    hash >>= P;
    hash |= uint64_t{1} << Q;
    uint64_t bit = 1;
    int count = 1;
    while ((hash & bit) == 0)
    {
        ++count;
        bit <<= 1;
    }
    return count;
}

inline uint8_t encoding(std::string_view s) { return static_cast<uint8_t>(s[4]); }

// Redis's isHLLObjectOrReply: the header's magic, a known encoding, a dense one of exactly its size.
inline bool valid(std::string_view s)
{
    if (s.size() < HDR || std::memcmp(s.data(), "HYLL", 4) != 0) return false;
    const uint8_t e = encoding(s);
    if (e > SPARSE) return false;
    if (e == DENSE && s.size() != DENSE_SIZE) return false;
    return true;
}

inline std::string make_empty()
{
    std::string s(HDR, '\0');
    std::memcpy(s.data(), "HYLL", 4);
    s[4] = static_cast<char>(SPARSE);
    // XZERO covering every register.
    const int run = REGS - 1;
    s.push_back(static_cast<char>(0x40 | (run >> 8)));
    s.push_back(static_cast<char>(run & 0xff));
    return s;
}

inline void invalidate(std::string& s) { s[15] = static_cast<char>(static_cast<uint8_t>(s[15]) | 0x80); }
inline bool cache_valid(std::string_view s) { return (static_cast<uint8_t>(s[15]) & 0x80) == 0; }
inline uint64_t cached(std::string_view s)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | static_cast<uint8_t>(s[8 + i]);
    return v;
}
inline void set_cached(std::string& s, uint64_t v)
{
    for (int i = 0; i < 8; ++i) s[8 + i] = static_cast<char>((v >> (8 * i)) & 0xff);
}

inline int dense_get(const uint8_t* regs, int i)
{
    const int byte = i * BITS / 8, fb = (i * BITS) & 7, fb8 = 8 - fb;
    const unsigned b0 = regs[byte];
    const unsigned b1 = byte + 1 < (REGS * BITS + 7) / 8 ? regs[byte + 1] : 0;
    return static_cast<int>(((b0 >> fb) | (b1 << fb8)) & REG_MAX);
}

inline void dense_set(uint8_t* regs, int i, int v)
{
    const int byte = i * BITS / 8, fb = (i * BITS) & 7, fb8 = 8 - fb;
    regs[byte] = static_cast<uint8_t>(regs[byte] & ~(REG_MAX << fb));
    regs[byte] = static_cast<uint8_t>(regs[byte] | (v << fb));
    if (byte + 1 < (REGS * BITS + 7) / 8)
    {
        regs[byte + 1] = static_cast<uint8_t>(regs[byte + 1] & ~(REG_MAX >> fb8));
        regs[byte + 1] = static_cast<uint8_t>(regs[byte + 1] | (v >> fb8));
    }
}

// The registers of a sparse body, one byte each; false where the opcodes do not cover exactly every register.
inline bool sparse_decode(std::string_view s, uint8_t* out)
{
    const auto* p = reinterpret_cast<const uint8_t*>(s.data()) + HDR;
    const auto* e = reinterpret_cast<const uint8_t*>(s.data()) + s.size();
    int idx = 0;
    while (p < e)
    {
        const uint8_t op = *p;
        if ((op & 0xc0) == 0x00)
        {
            const int run = (op & 0x3f) + 1;
            if (idx + run > REGS) return false;
            std::memset(out + idx, 0, static_cast<size_t>(run));
            idx += run;
            ++p;
        }
        else if ((op & 0xc0) == 0x40)
        {
            if (p + 1 >= e) return false;
            const int run = (((op & 0x3f) << 8) | p[1]) + 1;
            if (idx + run > REGS) return false;
            std::memset(out + idx, 0, static_cast<size_t>(run));
            idx += run;
            p += 2;
        }
        else
        {
            const int val = ((op >> 2) & 0x1f) + 1, run = (op & 0x3) + 1;
            if (idx + run > REGS) return false;
            std::memset(out + idx, val, static_cast<size_t>(run));
            idx += run;
            ++p;
        }
    }
    return idx == REGS;
}

// Registers (one byte each, all <= 32) as sparse opcodes after the header.
inline void sparse_encode(const uint8_t* regs, std::string& out)
{
    int i = 0;
    while (i < REGS)
    {
        const int v = regs[i];
        int run = 1;
        while (i + run < REGS && regs[i + run] == v) ++run;
        i += run;
        if (v == 0)
        {
            while (run > 0)
            {
                if (run > 64)
                {
                    const int r = std::min(run, 16384);
                    out.push_back(static_cast<char>(0x40 | ((r - 1) >> 8)));
                    out.push_back(static_cast<char>((r - 1) & 0xff));
                    run -= r;
                }
                else
                {
                    out.push_back(static_cast<char>(run - 1));
                    run = 0;
                }
            }
        }
        else
            while (run > 0)
            {
                const int r = std::min(run, 4);
                out.push_back(static_cast<char>(0x80 | ((v - 1) << 2) | (r - 1)));
                run -= r;
            }
    }
}

// Every register of `s` (dense or sparse) into one byte each; false for a corrupt sparse body.
inline bool registers(std::string_view s, uint8_t* out)
{
    if (encoding(s) == DENSE)
    {
        const auto* regs = reinterpret_cast<const uint8_t*>(s.data()) + HDR;
        for (int i = 0; i < REGS; ++i) out[i] = static_cast<uint8_t>(dense_get(regs, i));
        return true;
    }
    return sparse_decode(s, out);
}

inline void to_dense(std::string& s, const uint8_t* regs)
{
    std::string d(DENSE_SIZE, '\0');
    std::memcpy(d.data(), s.data(), HDR);
    d[4] = static_cast<char>(DENSE);
    auto* r = reinterpret_cast<uint8_t*>(d.data()) + HDR;
    for (int i = 0; i < REGS; ++i)
        if (regs[i]) dense_set(r, i, regs[i]);
    s.swap(d);
}

inline double tau(double x)
{
    if (x == 0. || x == 1.) return 0.;
    double zp, y = 1.0, z = 1 - x;
    do
    {
        x = std::sqrt(x);
        zp = z;
        y *= 0.5;
        z -= std::pow(1 - x, 2) * y;
    } while (zp != z);
    return z / 3;
}

inline double sigma(double x)
{
    if (x == 1.) return INFINITY;
    double zp, y = 1, z = x;
    do
    {
        x *= x;
        zp = z;
        z += x * y;
        y += y;
    } while (zp != z);
    return z;
}

inline uint64_t estimate(const uint8_t* regs)
{
    int histo[64] = {0};
    for (int i = 0; i < REGS; ++i) histo[regs[i]]++;
    const double m = REGS;
    double z = m * tau((m - histo[Q + 1]) / m);
    for (int j = Q; j >= 1; --j)
    {
        z += histo[j];
        z *= 0.5;
    }
    z += m * sigma(histo[0] / m);
    return static_cast<uint64_t>(std::llroundl(0.721347520444481703680L * m * m / z));
}

}   // namespace cache_hll
