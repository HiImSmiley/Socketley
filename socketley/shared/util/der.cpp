#include "der.h"

#include <charconv>
#include <vector>

namespace socketley::der
{

void length(std::string& out, size_t n)
{
    if (n < 0x80)
    {
        out.push_back(static_cast<char>(n));
        return;
    }
    char buf[sizeof(size_t)];
    size_t k = 0;
    while (n)
    {
        buf[k++] = static_cast<char>(n & 0xFF);
        n >>= 8;
    }
    out.push_back(static_cast<char>(0x80 | k));
    while (k)
        out.push_back(buf[--k]);
}

void tlv(std::string& out, uint8_t tag, std::string_view value)
{
    out.push_back(static_cast<char>(tag));
    length(out, value.size());
    out.append(value);
}

std::string tlv(uint8_t tag, std::string_view value)
{
    std::string out;
    tlv(out, tag, value);
    return out;
}

std::string uint_contents(uint32_t v)
{
    std::string out;
    do
    {
        out.insert(out.begin(), static_cast<char>(v & 0xFF));
        v >>= 8;
    } while (v);
    if (static_cast<uint8_t>(out.front()) & 0x80)
        out.insert(out.begin(), '\0');
    return out;
}

bool take(std::string_view& in, uint8_t& tag, std::string_view& content)
{
    if (in.size() < 2)
        return false;
    tag = static_cast<uint8_t>(in[0]);
    if ((tag & 0x1F) == 0x1F)
        return false;
    size_t len = static_cast<uint8_t>(in[1]);
    size_t at  = 2;
    if (len & 0x80)
    {
        const size_t n = len & 0x7F;
        if (n == 0 || n > 4 || in.size() < 2 + n)
            return false;
        len = 0;
        for (size_t i = 0; i < n; ++i)
            len = (len << 8) | static_cast<uint8_t>(in[2 + i]);
        at += n;
    }
    if (in.size() - at < len)
        return false;
    content = in.substr(at, len);
    in.remove_prefix(at + len);
    return true;
}

bool read_uint(std::string_view c, int32_t& out)
{
    if (c.empty() || c.size() > 5 || (static_cast<uint8_t>(c[0]) & 0x80))
        return false;
    int64_t v = 0;
    for (char ch : c)
        v = (v << 8) | static_cast<uint8_t>(ch);
    if (v > INT32_MAX)
        return false;
    out = static_cast<int32_t>(v);
    return true;
}

// The largest arc either direction takes, so that every text oid_text gives encodes back.
static constexpr uint64_t max_arc = 1ull << 32;

std::string oid(std::string_view dotted)
{
    std::vector<uint64_t> arcs;
    for (size_t at = 0; at <= dotted.size();)
    {
        const size_t dot = std::min(dotted.find('.', at), dotted.size());
        uint64_t v = 0;
        const auto r = std::from_chars(dotted.data() + at, dotted.data() + dot, v);
        if (dot == at || r.ec != std::errc{} || r.ptr != dotted.data() + dot || v > max_arc)
            return {};
        arcs.push_back(v);
        at = dot + 1;
    }
    if (arcs.size() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) || arcs[0] * 40 + arcs[1] > max_arc)
        return {};
    std::string out;
    const auto base128 = [&out](uint64_t v)
    {
        char buf[10];
        size_t k = 0;
        do
        {
            buf[k++] = static_cast<char>(v & 0x7F);
            v >>= 7;
        } while (v);
        while (k > 1)
            out.push_back(static_cast<char>(buf[--k] | 0x80));
        out.push_back(buf[0]);
    };
    base128(arcs[0] * 40 + arcs[1]);
    for (size_t i = 2; i < arcs.size(); ++i)
        base128(arcs[i]);
    return out;
}

bool oid_text(std::string_view c, std::string& dotted)
{
    dotted.clear();
    if (c.empty() || (static_cast<uint8_t>(c.back()) & 0x80))
        return false;
    bool first = true;
    uint64_t v = 0;
    for (size_t i = 0; i < c.size(); ++i)
    {
        const auto b = static_cast<uint8_t>(c[i]);
        // A leading 0x80 pads an arc, which DER does not write.
        if (v == 0 && b == 0x80)
            return false;
        v = (v << 7) | (b & 0x7F);
        if (v > max_arc)
            return false;
        if (b & 0x80)
            continue;
        if (first)
        {
            const uint64_t a = v < 80 ? v / 40 : 2;
            dotted = std::to_string(a) + "." + std::to_string(v - a * 40);
            first = false;
        }
        else
            dotted += "." + std::to_string(v);
        v = 0;
    }
    return true;
}

}   // namespace socketley::der
