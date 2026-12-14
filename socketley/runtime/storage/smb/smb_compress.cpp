#include "smb_compress.h"
#include "../../../shared/util/string_fill.h"

#include <algorithm>
#include <cstring>

#include "../../../shared/util/xpress.h"

namespace socketley::storage::smb
{

namespace
{

constexpr std::string_view magic = std::string_view("\xFCSMB", 4);
// Runs shorter than this go into the stream with the rest; a Pattern_V1 payload's header and body take sixteen bytes.
constexpr size_t min_run = 64;
// Answers smaller than this are sent as they are: the transform header and a stream's start take what they save.
constexpr size_t min_size = 4096;
constexpr size_t sample = 16384;

uint16_t le16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

uint32_t le32(std::string_view s, size_t at)
{
    return le16(s, at) | static_cast<uint32_t>(le16(s, at + 2)) << 16;
}

void put16(std::string& o, uint16_t v)
{
    o += static_cast<char>(v & 0xff);
    o += static_cast<char>(v >> 8);
}

void put32(std::string& o, uint32_t v)
{
    put16(o, static_cast<uint16_t>(v));
    put16(o, static_cast<uint16_t>(v >> 16));
}

bool lz_family(uint16_t a)
{
    return a == static_cast<uint16_t>(xpress::algorithm::lznt1) || a == static_cast<uint16_t>(xpress::algorithm::lz77) ||
           a == static_cast<uint16_t>(xpress::algorithm::lz77_huffman);
}

const uint8_t* bytes(std::string_view s)
{
    return reinterpret_cast<const uint8_t*>(s.data());
}

// The stream `c.algorithm` makes of the `n` bytes at `p`, empty when the writer cannot make that one.
std::string stream_of(compress_choice c, const uint8_t* p, size_t n)
{
    std::string out;
    if (c.algorithm == static_cast<uint16_t>(xpress::algorithm::lz77))
    {
        socketley::string_fill(out, xpress::lz77_bound(n), [p, n](char* d, size_t)
        {
            return xpress::lz77_compress(p, n, reinterpret_cast<uint8_t*>(d));
        });
    }
    else if (c.algorithm == static_cast<uint16_t>(xpress::algorithm::lz77_huffman))
    {
        const size_t cap = n + n / 8 + 1024;
        socketley::string_fill(out, cap, [p, n](char* d, size_t cap)
        {
            return xpress::huffman_compress(p, n, reinterpret_cast<uint8_t*>(d), cap);
        });
    }
    return out;
}

}   // namespace

bool is_compressed(std::string_view frame)
{
    return frame.size() >= 4 && frame.substr(0, 4) == magic;
}

bool open_compressed(std::string_view frame, const std::vector<uint16_t>& allowed, bool chained, size_t limit,
                     std::string& out)
{
    if (frame.size() < compress_header_size || !is_compressed(frame))
        return false;
    const auto has = [&allowed](uint16_t a) { return std::find(allowed.begin(), allowed.end(), a) != allowed.end(); };
    const uint32_t original = le32(frame, 4);
    if (!(le16(frame, 10) & compression_chained))
    {
        const uint16_t a = le16(frame, 8);
        const uint32_t offset = le32(frame, 12);
        if (!lz_family(a) || !has(a) || offset > frame.size() - compress_header_size || original > limit ||
            offset > limit - original)
            return false;
        const std::string_view head = frame.substr(compress_header_size, offset);
        const std::string_view body = frame.substr(compress_header_size + offset);
        bool ok = false;
        socketley::string_fill(out, offset + original, [&](char* d, size_t)
        {
            std::memcpy(d, head.data(), head.size());
            ok = xpress::decompress(static_cast<xpress::algorithm>(a), bytes(body), body.size(),
                                    reinterpret_cast<uint8_t*>(d) + offset, original);
            return offset + original;
        });
        return ok;
    }
    if (!chained || original > limit)
        return false;
    bool ok = true;
    socketley::string_fill(out, original, [&](char* d, size_t)
    {
        size_t ip = 8, op = 0;
        while (ok && ip < frame.size())
        {
            if (frame.size() - ip < 8)
            {
                ok = false;
                break;
            }
            const uint16_t a = le16(frame, ip);
            const uint32_t len = le32(frame, ip + 4);
            ip += 8;
            if (len > frame.size() - ip)
            {
                ok = false;
                break;
            }
            std::string_view data = frame.substr(ip, len);
            ip += len;
            size_t size = 0;
            if (a == static_cast<uint16_t>(xpress::algorithm::none))
                size = len;
            else if (a == static_cast<uint16_t>(xpress::algorithm::pattern_v1) && has(a) && len == 8)
                size = le32(data, 4);
            else if (lz_family(a) && has(a) && len >= 4)
            {
                size = le32(data, 0);
                data.remove_prefix(4);
            }
            else
            {
                ok = false;
                break;
            }
            ok = size <= original - op &&
                 xpress::decompress(static_cast<xpress::algorithm>(a), bytes(data), data.size(),
                                    reinterpret_cast<uint8_t*>(d) + op, size);
            op += size;
        }
        ok = ok && op == original;
        return static_cast<size_t>(original);
    });
    return ok;
}

compress_choice choose_compression(const std::vector<uint16_t>& negotiated, bool chained, bool dense)
{
    compress_choice c;
    c.chained = chained;
    const auto first = dense ? xpress::algorithm::lz77_huffman : xpress::algorithm::lz77;
    const auto second = dense ? xpress::algorithm::lz77 : xpress::algorithm::lz77_huffman;
    for (const auto a : {first, second})
        if (std::find(negotiated.begin(), negotiated.end(), static_cast<uint16_t>(a)) != negotiated.end())
        {
            c.algorithm = static_cast<uint16_t>(a);
            break;
        }
    return c;
}

bool compress_message(std::string& m, size_t& start, size_t room, compress_choice c, size_t plain)
{
    if (!c.algorithm || start > m.size() || m.size() - start < plain + min_size)
        return false;
    const std::string_view msg = std::string_view(m).substr(start);
    const uint8_t* d = bytes(msg) + plain;
    const size_t dn = msg.size() - plain;
    const uint16_t pattern = static_cast<uint16_t>(xpress::algorithm::pattern_v1);
    size_t lead = 0, trail = 0;
    if (c.chained)
    {
        lead = xpress::leading_run(d, dn);
        if (lead < min_run)
            lead = 0;
        trail = lead < dn ? xpress::trailing_run(d + lead, dn - lead) : 0;
        if (trail < min_run)
            trail = 0;
    }
    const uint8_t* mid = d + lead;
    const size_t mn = dn - lead - trail;
    // A sample from the middle of what would be streamed says whether the rest is worth the time.
    std::string stream;
    if (mn >= min_size)
    {
        const size_t at = mn > sample ? (mn - sample) / 2 : 0, sn = std::min(mn, sample);
        if (stream_of(c, mid + at, sn).size() * 8 > sn * 7 && (lead + trail) * 8 < dn)
            return false;
        stream = stream_of(c, mid, mn);
    }
    const bool stream_pays = mn > 0 && !stream.empty() && stream.size() + 4 < mn;
    std::string out(room, '\0');
    out += magic;
    if (!c.chained)
    {
        if (!stream_pays)
            return false;
        put32(out, static_cast<uint32_t>(dn));
        put16(out, c.algorithm);
        put16(out, 0);
        put32(out, static_cast<uint32_t>(plain));
        out.append(msg.substr(0, plain));
        out += stream;
    }
    else
    {
        put32(out, static_cast<uint32_t>(msg.size()));
        struct piece
        {
            uint16_t alg;
            std::string_view data;
            uint32_t original;
        };
        std::vector<piece> pieces;
        pieces.push_back({0, msg.substr(0, plain), 0});
        uint8_t lead_p[8], trail_p[8];
        if (lead)
        {
            xpress::pattern_payload(d[0], static_cast<uint32_t>(lead), lead_p);
            pieces.push_back({pattern, {reinterpret_cast<const char*>(lead_p), 8}, 0});
        }
        if (mn)
            pieces.push_back(stream_pays ? piece{c.algorithm, stream, static_cast<uint32_t>(mn)}
                                         : piece{0, {reinterpret_cast<const char*>(mid), mn}, 0});
        if (trail)
        {
            xpress::pattern_payload(d[dn - 1], static_cast<uint32_t>(trail), trail_p);
            pieces.push_back({pattern, {reinterpret_cast<const char*>(trail_p), 8}, 0});
        }
        for (size_t i = 0; i < pieces.size(); ++i)
        {
            const piece& p = pieces[i];
            const bool lz = lz_family(p.alg);
            put16(out, p.alg);
            // Each payload but the last says another follows.
            put16(out, i + 1 < pieces.size() ? static_cast<uint16_t>(compression_chained) : 0);
            put32(out, static_cast<uint32_t>(p.data.size() + (lz ? 4 : 0)));
            if (lz)
                put32(out, p.original);
            out += p.data;
        }
    }
    if ((out.size() - room) * 8 > msg.size() * 7)
        return false;
    m = std::move(out);
    start = room;
    return true;
}

}   // namespace socketley::storage::smb
