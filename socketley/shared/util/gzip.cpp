#include "gzip.h"

#include <cstdint>

#include "crc.h"
#include "inflate.h"

namespace socketley::gzip
{

namespace
{

uint32_t le32(const char* p)
{
    const auto* u = reinterpret_cast<const unsigned char*>(p);
    return uint32_t(u[0]) | uint32_t(u[1]) << 8 | uint32_t(u[2]) << 16 | uint32_t(u[3]) << 24;
}

}   // namespace

header_status header_length(std::string_view in, size_t& len)
{
    if (in.size() < 10)
        return in.size() >= 2 && (in[0] != '\x1f' || in[1] != '\x8b') ? header_status::bad : header_status::incomplete;
    if (in[0] != '\x1f' || in[1] != '\x8b' || in[2] != 8)
        return header_status::bad;
    const auto flags = static_cast<uint8_t>(in[3]);
    if (flags & 0xe0)
        return header_status::bad;
    size_t at = 10;
    if (flags & 4)
    {
        if (in.size() < at + 2)
            return header_status::incomplete;
        at += 2 + (static_cast<size_t>(static_cast<uint8_t>(in[at])) | static_cast<size_t>(static_cast<uint8_t>(in[at + 1])) << 8);
        if (in.size() < at)
            return header_status::incomplete;
    }
    for (const uint8_t f : {uint8_t(8), uint8_t(16)})
        if (flags & f)
        {
            const size_t nul = in.find('\0', at);
            if (nul == std::string_view::npos)
                return header_status::incomplete;
            at = nul + 1;
        }
    if (flags & 2)
    {
        if (in.size() < at + 2)
            return header_status::incomplete;
        const uint32_t crc = crc::crc32(in.data(), at);
        if ((crc & 0xffff) != (static_cast<uint32_t>(static_cast<uint8_t>(in[at])) | static_cast<uint32_t>(static_cast<uint8_t>(in[at + 1])) << 8))
            return header_status::bad;
        at += 2;
    }
    len = at;
    return header_status::ok;
}

bool decompress(std::string_view in, std::string& out, size_t limit)
{
    const size_t start = out.size();
    do
    {
        size_t head = 0;
        if (header_length(in, head) != header_status::ok)
            return false;
        const size_t member = out.size();
        inflater z;
        z.feed(reinterpret_cast<const uint8_t*>(in.data() + head), in.size() - head);
        z.end();
        const size_t room = limit - (member - start);
        inflater::result r = z.run(out, room);
        // Exactly `room` bytes may still be a whole member: one more byte asked for tells.
        if (r == inflater::result::output_full)
        {
            std::string probe;
            r = z.run(probe, 1);
            if (!probe.empty())
                return false;
        }
        if (r != inflater::result::done)
            return false;
        // The trailer lies where the DEFLATE stream ended, found by what the inflater did not take.
        const std::string_view rest = in.substr(in.size() - z.rest().size());
        if (rest.size() < 8)
            return false;
        const size_t made = out.size() - member;
        if (crc::crc32(out.data() + member, made) != le32(rest.data()) || le32(rest.data() + 4) != static_cast<uint32_t>(made))
            return false;
        in = rest.substr(8);
    } while (!in.empty());
    return true;
}

}   // namespace socketley::gzip
