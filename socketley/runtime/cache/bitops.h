#pragma once
// A string's bits as Redis's bitmap commands read them: bit 0 is the top bit of byte 0.  Pure functions over the
// bytes, so the commands in cache_bits.cpp are their argument checks and the store's write around these.
#include <bit>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace cache_bits
{

inline int get_bit(std::string_view s, uint64_t off)
{
    const uint64_t byte = off >> 3;
    if (byte >= s.size()) return 0;
    return (static_cast<uint8_t>(s[byte]) >> (7 - (off & 7))) & 1;
}

// The string must hold the byte already; the bit it held.
inline int set_bit(std::string& s, uint64_t off, int v)
{
    uint8_t& b = reinterpret_cast<uint8_t&>(s[off >> 3]);
    const int sh = 7 - static_cast<int>(off & 7);
    const int old = (b >> sh) & 1;
    b = static_cast<uint8_t>((b & ~(1u << sh)) | (static_cast<unsigned>(v) << sh));
    return old;
}

inline uint64_t popcount(const uint8_t* p, size_t n)
{
    uint64_t c = 0;
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
    {
        uint64_t w;
        std::memcpy(&w, p + i, 8);
        c += static_cast<uint64_t>(std::popcount(w));
    }
    for (; i < n; ++i) c += static_cast<uint64_t>(std::popcount(static_cast<unsigned>(p[i])));
    return c;
}

// A BITCOUNT/BITPOS range of `len` units (bytes or bits) made absolute and clipped as Redis does; false when empty.
inline bool clip_range(int64_t& start, int64_t& end, int64_t len)
{
    if (start < 0) start = len + start;
    if (end < 0) end = len + end;
    if (start < 0) start = 0;
    if (end < 0) end = 0;
    if (end >= len) end = len - 1;
    return !(start > end || len == 0);
}

inline uint64_t count_bits(std::string_view s, int64_t start, int64_t end, bool bit_unit)
{
    const auto* p = reinterpret_cast<const uint8_t*>(s.data());
    if (!bit_unit)
        return popcount(p + start, static_cast<size_t>(end - start + 1));
    // Bits [start, end]: whole bytes between, the edges masked.
    const int64_t fb = start >> 3, lb = end >> 3;
    if (fb == lb)
    {
        const unsigned mask = (0xFFu >> (start & 7)) & (0xFFu << (7 - (end & 7)));
        return static_cast<uint64_t>(std::popcount(static_cast<unsigned>(p[fb]) & mask & 0xFFu));
    }
    uint64_t c = static_cast<uint64_t>(std::popcount(static_cast<unsigned>(p[fb]) & (0xFFu >> (start & 7))));
    c += popcount(p + fb + 1, static_cast<size_t>(lb - fb - 1));
    c += static_cast<uint64_t>(std::popcount(static_cast<unsigned>(p[lb]) & ((0xFFu << (7 - (end & 7))) & 0xFFu)));
    return c;
}

// The first bit equal to `bit` in the bit range [first, last], -1 when none.
inline int64_t find_bit(std::string_view s, int bit, int64_t first, int64_t last)
{
    const auto* p = reinterpret_cast<const uint8_t*>(s.data());
    int64_t i = first;
    const uint8_t skip = bit ? 0x00 : 0xFF;
    while (i <= last)
    {
        if ((i & 7) == 0 && i + 7 <= last)
        {
            // Whole bytes that cannot hold it, eight at a time where aligned runs allow.
            int64_t byte = i >> 3;
            const int64_t last_whole = (last + 1) >> 3;   // first byte not wholly inside
            const uint64_t skipw = bit ? 0 : ~uint64_t{0};
            while (byte + 8 <= last_whole)
            {
                uint64_t w;
                std::memcpy(&w, p + byte, 8);
                if (w != skipw) break;
                byte += 8;
            }
            while (byte < last_whole && p[byte] == skip) ++byte;
            i = byte << 3;
            if (i > last) break;
        }
        if (((p[i >> 3] >> (7 - (i & 7))) & 1) == bit) return i;
        ++i;
    }
    return -1;
}

enum class bitop { and_, or_, xor_, not_, diff, diff1, andor, one };

// The result of `op` over `src` (missing keys as empty strings), as long as the longest.
inline std::string apply(bitop op, const std::vector<std::string_view>& src)
{
    size_t n = 0;
    for (auto s : src) n = std::max(n, s.size());
    std::string out(n, '\0');
    auto* o = reinterpret_cast<uint8_t*>(out.data());
    const auto at = [&](size_t k, size_t i) -> uint8_t {
        return i < src[k].size() ? static_cast<uint8_t>(src[k][i]) : 0;
    };
    switch (op)
    {
        case bitop::not_:
            for (size_t i = 0; i < n; ++i) o[i] = static_cast<uint8_t>(~at(0, i));
            break;
        case bitop::and_:
            for (size_t i = 0; i < n; ++i)
            {
                uint8_t v = 0xFF;
                for (size_t k = 0; k < src.size(); ++k) v &= at(k, i);
                o[i] = v;
            }
            break;
        case bitop::or_:
            for (size_t k = 0; k < src.size(); ++k)
                for (size_t i = 0; i < src[k].size(); ++i) o[i] |= static_cast<uint8_t>(src[k][i]);
            break;
        case bitop::xor_:
            for (size_t k = 0; k < src.size(); ++k)
                for (size_t i = 0; i < src[k].size(); ++i) o[i] ^= static_cast<uint8_t>(src[k][i]);
            break;
        case bitop::diff:
        case bitop::diff1:
        case bitop::andor:
            for (size_t i = 0; i < n; ++i)
            {
                uint8_t rest = 0;
                for (size_t k = 1; k < src.size(); ++k) rest |= at(k, i);
                const uint8_t x = at(0, i);
                o[i] = op == bitop::diff ? static_cast<uint8_t>(x & ~rest)
                     : op == bitop::diff1 ? static_cast<uint8_t>(~x & rest)
                                          : static_cast<uint8_t>(x & rest);
            }
            break;
        case bitop::one:
            for (size_t i = 0; i < n; ++i)
            {
                uint8_t once = 0, more = 0;
                for (size_t k = 0; k < src.size(); ++k)
                {
                    const uint8_t v = at(k, i);
                    more |= once & v;
                    once ^= v;
                }
                o[i] = static_cast<uint8_t>(once & ~more);
            }
            break;
    }
    return out;
}

// BITFIELD's integers: `bits` wide at bit `off`, read unsigned (the caller sign-extends).
inline uint64_t get_field(std::string_view s, uint64_t off, int bits)
{
    uint64_t v = 0;
    for (int i = 0; i < bits; ++i)
        v = (v << 1) | static_cast<uint64_t>(get_bit(s, off + static_cast<uint64_t>(i)));
    return v;
}

inline void set_field(std::string& s, uint64_t off, int bits, uint64_t v)
{
    for (int i = 0; i < bits; ++i)
        set_bit(s, off + static_cast<uint64_t>(i), static_cast<int>((v >> (bits - 1 - i)) & 1));
}

enum class overflow { wrap, sat, fail };

// `value + incr` (or `incr` alone for a SET, with value 0) in a field of `bits` signed or not; false where FAIL
// refuses it.
inline bool field_add(int64_t value, int64_t incr, int bits, bool is_signed, overflow ov, int64_t& out)
{
    if (is_signed)
    {
        const int64_t max = bits == 64 ? INT64_MAX : (int64_t{1} << (bits - 1)) - 1;
        const int64_t min = -max - 1;
        __int128 r = static_cast<__int128>(value) + incr;
        if (r > max || r < min)
        {
            if (ov == overflow::fail) return false;
            if (ov == overflow::sat) { out = r > max ? max : min; return true; }
            const uint64_t mask = bits == 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
            uint64_t u = static_cast<uint64_t>(static_cast<int64_t>(r)) & mask;
            if (bits < 64 && (u & (uint64_t{1} << (bits - 1)))) u |= ~mask;
            out = static_cast<int64_t>(u);
            return true;
        }
        out = static_cast<int64_t>(r);
        return true;
    }
    const uint64_t max = (uint64_t{1} << bits) - 1;   // bits <= 63
    __int128 r = static_cast<__int128>(static_cast<uint64_t>(value)) + incr;
    if (r > static_cast<__int128>(max) || r < 0)
    {
        if (ov == overflow::fail) return false;
        if (ov == overflow::sat) { out = r < 0 ? 0 : static_cast<int64_t>(max); return true; }
        out = static_cast<int64_t>(static_cast<uint64_t>(r) & max);
        return true;
    }
    out = static_cast<int64_t>(r);
    return true;
}

}   // namespace cache_bits
