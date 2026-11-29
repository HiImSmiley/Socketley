#pragma once
// RFC 1950's zlib stream around raw DEFLATE: the two-byte header, the Adler-32 it ends with, both ways and whole, as
// HTTP's "deflate" coding and each compressed packet of MySQL's protocol carry it.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "deflate.h"
#include "inflate.h"

namespace socketley::zlib
{

inline uint32_t adler32(std::string_view s, uint32_t start = 1)
{
    uint32_t a = start & 0xffff, b = start >> 16;
    for (size_t i = 0; i < s.size();)
    {
        // 5552 bytes is the most that cannot overflow b before the modulo (zlib's NMAX).
        const size_t end = std::min(s.size(), i + 5552);
        for (; i < end; ++i)
        {
            a += static_cast<uint8_t>(s[i]);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    return b << 16 | a;
}

// Whether `in` opens with a zlib header: method 8, a window of at most 32 KiB, the check bits right.
inline bool has_header(std::string_view in)
{
    if (in.size() < 2)
        return false;
    const auto b0 = static_cast<uint8_t>(in[0]), b1 = static_cast<uint8_t>(in[1]);
    return (b0 & 0x0f) == 8 && (b0 >> 4) <= 7 && ((static_cast<unsigned>(b0) << 8) | b1) % 31 == 0;
}

enum class status : unsigned char { ok, bad, too_large, dictionary };

// Raw DEFLATE from `in`, at most `limit` bytes appended to `out`; `rest` is what follows the stream.
inline status inflate_raw(std::string_view in, std::string& out, size_t limit, std::string_view& rest)
{
    inflater z;
    z.feed(reinterpret_cast<const uint8_t*>(in.data()), in.size());
    z.end();
    inflater::result r = z.run(out, limit);
    if (r == inflater::result::output_full)
    {
        // Exactly `limit` bytes may still be the whole stream: one more byte asked for tells.
        std::string probe;
        r = z.run(probe, 1);
        if (!probe.empty())
            return status::too_large;
    }
    if (r != inflater::result::done)
        return status::bad;
    rest = in.substr(in.size() - z.rest().size());
    return status::ok;
}

// One whole zlib stream opened into `out`, nothing after its Adler-32; a preset dictionary is refused.
inline status decompress(std::string_view in, std::string& out, size_t limit)
{
    if (!has_header(in))
        return status::bad;
    if (static_cast<uint8_t>(in[1]) & 0x20)
        return status::dictionary;
    const size_t from = out.size();
    std::string_view rest;
    if (const status s = inflate_raw(in.substr(2), out, limit, rest); s != status::ok)
        return s;
    const auto u = [&](size_t i) { return static_cast<uint32_t>(static_cast<uint8_t>(rest[i])); };
    if (rest.size() != 4 || (u(0) << 24 | u(1) << 16 | u(2) << 8 | u(3)) != adler32(std::string_view(out).substr(from)))
        return status::bad;
    return status::ok;
}

// `in` as one zlib stream appended to `out`.
inline void compress(std::string_view in, std::string& out, deflater::effort e = deflater::effort::fast)
{
    out.append("\x78\x01", 2);
    deflater z(e);
    z.compress(in, out);
    z.finish(out);
    const uint32_t a = adler32(in);
    for (int shift = 24; shift >= 0; shift -= 8)
        out += static_cast<char>((a >> shift) & 0xff);
}

}   // namespace socketley::zlib
