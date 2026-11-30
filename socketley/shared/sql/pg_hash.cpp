#include "pg_hash.h"

#include <bit>

namespace socketley::sql::pg
{

namespace
{

inline uint32_t rot(uint32_t x, int k) { return std::rotl(x, k); }

inline void mix(uint32_t& a, uint32_t& b, uint32_t& c)
{
    a -= c; a ^= rot(c, 4);  c += b;
    b -= a; b ^= rot(a, 6);  a += c;
    c -= b; c ^= rot(b, 8);  b += a;
    a -= c; a ^= rot(c, 16); c += b;
    b -= a; b ^= rot(a, 19); a += c;
    c -= b; c ^= rot(b, 4);  b += a;
}

inline void final_mix(uint32_t& a, uint32_t& b, uint32_t& c)
{
    c ^= b; c -= rot(b, 14);
    a ^= c; a -= rot(c, 11);
    b ^= a; b -= rot(a, 25);
    c ^= b; c -= rot(b, 16);
    a ^= c; a -= rot(c, 4);
    b ^= a; b -= rot(a, 14);
    c ^= b; c -= rot(b, 24);
}

inline uint32_t le32(const unsigned char* k)
{
    return k[0] | (uint32_t{k[1]} << 8) | (uint32_t{k[2]} << 16) | (uint32_t{k[3]} << 24);
}

}   // namespace

uint64_t hash_uint32_extended(uint32_t k, uint64_t seed)
{
    uint32_t a, b, c;
    a = b = c = 0x9e3779b9u + static_cast<uint32_t>(sizeof(uint32_t)) + 3923095u;
    if (seed != 0)
    {
        a += static_cast<uint32_t>(seed >> 32);
        b += static_cast<uint32_t>(seed);
        mix(a, b, c);
    }
    a += k;
    final_mix(a, b, c);
    return (uint64_t{b} << 32) | c;
}

uint64_t hash_bytes_extended(std::string_view bytes, uint64_t seed)
{
    const auto* k = reinterpret_cast<const unsigned char*>(bytes.data());
    size_t len = bytes.size();
    uint32_t a, b, c;
    a = b = c = 0x9e3779b9u + static_cast<uint32_t>(len) + 3923095u;
    if (seed != 0)
    {
        a += static_cast<uint32_t>(seed >> 32);
        b += static_cast<uint32_t>(seed);
        mix(a, b, c);
    }
    // Little-endian byte order, as Postgres reads the key on the machines it is built for here.
    while (len >= 12)
    {
        a += le32(k);
        b += le32(k + 4);
        c += le32(k + 8);
        mix(a, b, c);
        k += 12;
        len -= 12;
    }
    // The last eleven bytes or fewer; the lowest byte of c is the length's.
    switch (len)
    {
    case 11: c += uint32_t{k[10]} << 24; [[fallthrough]];
    case 10: c += uint32_t{k[9]} << 16; [[fallthrough]];
    case 9: c += uint32_t{k[8]} << 8; [[fallthrough]];
    case 8: b += uint32_t{k[7]} << 24; [[fallthrough]];
    case 7: b += uint32_t{k[6]} << 16; [[fallthrough]];
    case 6: b += uint32_t{k[5]} << 8; [[fallthrough]];
    case 5: b += k[4]; [[fallthrough]];
    case 4: a += uint32_t{k[3]} << 24; [[fallthrough]];
    case 3: a += uint32_t{k[2]} << 16; [[fallthrough]];
    case 2: a += uint32_t{k[1]} << 8; [[fallthrough]];
    case 1: a += k[0]; break;
    default: break;
    }
    final_mix(a, b, c);
    return (uint64_t{b} << 32) | c;
}

uint64_t hashint8extended(int64_t v, uint64_t seed)
{
    // Postgres folds the high half into the low one, the sign deciding how, so equal int2/int4/int8 values hash alike.
    uint32_t lo = static_cast<uint32_t>(v);
    const uint32_t hi = static_cast<uint32_t>(static_cast<uint64_t>(v) >> 32);
    lo ^= v >= 0 ? hi : ~hi;
    return hash_uint32_extended(lo, seed);
}

}   // namespace socketley::sql::pg
