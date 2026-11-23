#include "body_coding.h"

#include <algorithm>
#include <cstdint>
#include <vector>

#include "../util/brotli.h"
#include "../util/deflate.h"
#include "../util/gzip.h"
#include "../util/inflate.h"
#include "../util/text_list.h"
#include "encoding.h"

namespace socketley::http
{

namespace
{

bool named(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        char c = a[i];
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
        if (c != b[i])
            return false;
    }
    return true;
}

uint32_t adler32(std::string_view s)
{
    uint32_t a = 1, b = 0;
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

// Raw DEFLATE from `in`, at most `limit` bytes into `out`; `rest` is what follows the stream.
body_coding_status inflate_raw(std::string_view in, std::string& out, size_t limit, std::string_view& rest)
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
            return body_coding_status::too_large;
    }
    if (r != inflater::result::done)
        return body_coding_status::bad;
    rest = in.substr(in.size() - z.rest().size());
    return body_coding_status::ok;
}

// RFC 1950's zlib stream, which "deflate" names; a body without its header is taken as the raw DEFLATE some clients
// send under that name.
body_coding_status inflate_body(std::string_view in, std::string& out, size_t limit, std::string& why)
{
    const bool zlib = in.size() >= 2 && (static_cast<uint8_t>(in[0]) & 0x0f) == 8 &&
                      (static_cast<uint8_t>(in[0]) >> 4) <= 7 &&
                      ((static_cast<unsigned>(static_cast<uint8_t>(in[0])) << 8) | static_cast<uint8_t>(in[1])) % 31 == 0;
    if (zlib && (static_cast<uint8_t>(in[1]) & 0x20))
    {
        why = "a deflate body names a preset dictionary";
        return body_coding_status::bad;
    }
    std::string_view rest;
    const body_coding_status s = inflate_raw(zlib ? in.substr(2) : in, out, limit, rest);
    if (s != body_coding_status::ok)
    {
        why = s == body_coding_status::too_large ? "the deflate body opens past the size limit" : "the deflate body is not DEFLATE";
        return s;
    }
    if (zlib)
    {
        const auto u = [&](size_t i) { return static_cast<uint32_t>(static_cast<uint8_t>(rest[i])); };
        if (rest.size() != 4 || (u(0) << 24 | u(1) << 16 | u(2) << 8 | u(3)) != adler32(out))
        {
            why = "the deflate body's Adler-32 does not match what it holds";
            return body_coding_status::bad;
        }
    }
    else if (!rest.empty())
    {
        why = "bytes follow the deflate body's end";
        return body_coding_status::bad;
    }
    return body_coding_status::ok;
}

}   // namespace

body_coding_status decode_body(std::string_view codings, std::string& body, size_t limit, std::string& why)
{
    std::vector<std::string_view> list;
    while (!codings.empty())
    {
        const std::string_view c = trim_blanks(take_item(codings));
        if (!c.empty() && !named(c, "identity"))
            list.push_back(c);
    }
    // Five codings over one body is no client's; each one opened costs a copy of it.
    if (list.size() > 4)
    {
        why = "more than four content codings";
        return body_coding_status::unsupported;
    }
    for (const std::string_view c : list)
        if (!named(c, "gzip") && !named(c, "x-gzip") && !named(c, "deflate") && !named(c, "br"))
        {
            why = "the content coding `" + std::string(c) + "` is not supported; gzip, deflate and br are";
            return body_coding_status::unsupported;
        }
    for (size_t i = list.size(); i-- > 0;)
    {
        std::string out;
        if (named(list[i], "deflate"))
        {
            if (const body_coding_status s = inflate_body(body, out, limit, why); s != body_coding_status::ok)
                return s;
        }
        else if (named(list[i], "br"))
        {
            const brotli::status s = brotli::decompress(body, out, limit);
            if (s != brotli::status::ok)
            {
                why = s == brotli::status::too_large ? "the br body opens past the size limit" : "the br body is not brotli";
                return s == brotli::status::too_large ? body_coding_status::too_large : body_coding_status::bad;
            }
        }
        else if (!gzip::decompress(body, out, limit))
        {
            // decompress stops at `limit` bytes opened; a body cut there is too large, otherwise it is not gzip.
            const bool full = out.size() >= limit;
            why = full ? "the gzip body opens past the size limit" : "the gzip body is not gzip";
            return full ? body_coding_status::too_large : body_coding_status::bad;
        }
        body.swap(out);
    }
    return body_coding_status::ok;
}

std::string_view answer_coding(std::string_view accept_encoding)
{
    if (accept_encoding.empty())
        return {};
    for (const std::string_view c : {std::string_view("gzip"), std::string_view("br"), std::string_view("deflate")})
        if (accepts_coding(accept_encoding, c))
            return c;
    return {};
}

std::string encode_body(std::string_view coding, std::string_view in)
{
    if (coding == "gzip")
        return gzip_of(in, deflater::effort::fast);
    if (coding == "deflate")
    {
        std::string out("\x78\x01", 2);
        deflater z(deflater::effort::fast);
        z.compress(in, out);
        z.finish(out);
        const uint32_t a = adler32(in);
        for (int shift = 24; shift >= 0; shift -= 8)
            out += static_cast<char>((a >> shift) & 0xff);
        return out;
    }
    if (coding == "br")
    {
        // RFC 7932 9.2: a 16-bit window, then meta-blocks of the bytes as they are, then an empty last one.
        std::string out;
        uint64_t acc = 0;
        unsigned have = 0;
        const auto put = [&](uint64_t v, unsigned n) {
            acc |= v << have;
            have += n;
            while (have >= 8)
            {
                out += static_cast<char>(acc & 0xff);
                acc >>= 8;
                have -= 8;
            }
        };
        const auto pad = [&] {
            if (have)
                put(0, 8 - have);
        };
        put(0, 1);   // WBITS 16
        for (size_t at = 0; at < in.size();)
        {
            const size_t n = std::min(in.size() - at, size_t{1} << 24);
            const uint64_t len = n - 1;
            const unsigned nibbles = len < (1u << 16) ? 4 : len < (1u << 20) ? 5 : 6;
            put(0, 1);              // ISLAST
            put(nibbles - 4, 2);    // MNIBBLES
            put(len, 4 * nibbles);  // MLEN - 1
            put(1, 1);              // ISUNCOMPRESSED
            pad();
            out.append(in.substr(at, n));
            at += n;
        }
        put(1, 1);   // ISLAST
        put(1, 1);   // ISLASTEMPTY
        pad();
        return out;
    }
    return std::string(in);
}

}   // namespace socketley::http
