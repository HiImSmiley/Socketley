#include "canonical.h"
#include "wire.h"

#include <algorithm>

namespace socketley::dns
{

namespace
{

// Where each label of a wire name begins, from the left, the root left out; a name has at most 127.
size_t label_starts(std::string_view name, uint8_t (&at)[128])
{
    size_t n = 0;
    for (size_t i = 0; i < name.size() && name[i] && n < 128; i += 1 + static_cast<uint8_t>(name[i]))
        at[n++] = static_cast<uint8_t>(i);
    return n;
}

}   // namespace

uint16_t key_tag(std::string_view rd)
{
    uint32_t ac = 0;
    for (size_t i = 0; i < rd.size(); ++i)
        ac += (i & 1) ? static_cast<uint8_t>(rd[i]) : static_cast<uint32_t>(static_cast<uint8_t>(rd[i])) << 8;
    ac += (ac >> 16) & 0xFFFF;
    return static_cast<uint16_t>(ac & 0xFFFF);
}

bool canonical_less(std::string_view a, std::string_view b)
{
    uint8_t sa[128], sb[128];
    const size_t na = label_starts(a, sa), nb = label_starts(b, sb);
    for (size_t i = 0; i < na && i < nb; ++i)
    {
        const size_t pa = sa[na - 1 - i], pb = sb[nb - 1 - i];
        const std::string_view x = a.substr(pa + 1, static_cast<uint8_t>(a[pa]));
        const std::string_view y = b.substr(pb + 1, static_cast<uint8_t>(b[pb]));
        if (x != y)
            return std::lexicographical_compare(x.begin(), x.end(), y.begin(), y.end(),
                                                [](char p, char q) { return static_cast<uint8_t>(p) < static_cast<uint8_t>(q); });
    }
    return na < nb;
}

uint8_t rrsig_labels(std::string_view owner)
{
    int n = label_count(owner);
    if (n && owner.size() >= 2 && owner[0] == 1 && owner[1] == '*')
        --n;
    return static_cast<uint8_t>(n);
}

std::string type_bitmap(std::vector<uint16_t> types)
{
    std::sort(types.begin(), types.end());
    types.erase(std::unique(types.begin(), types.end()), types.end());
    std::string out;
    for (size_t i = 0; i < types.size();)
    {
        const uint8_t window = static_cast<uint8_t>(types[i] >> 8);
        uint8_t bits[32] = {};
        size_t len = 0;
        for (; i < types.size() && (types[i] >> 8) == window; ++i)
        {
            const uint8_t low = static_cast<uint8_t>(types[i] & 0xff);
            bits[low / 8] = static_cast<uint8_t>(bits[low / 8] | (0x80 >> (low % 8)));
            len = std::max<size_t>(len, low / 8 + 1);
        }
        out += static_cast<char>(window);
        out += static_cast<char>(len);
        out.append(reinterpret_cast<const char*>(bits), len);
    }
    return out;
}

bool bitmap_has(std::string_view bm, uint16_t type)
{
    const auto window = static_cast<uint8_t>(type >> 8), low = static_cast<uint8_t>(type & 0xff);
    for (size_t i = 0; i + 2 <= bm.size();)
    {
        const auto w = static_cast<uint8_t>(bm[i]), len = static_cast<uint8_t>(bm[i + 1]);
        if (len == 0 || len > 32 || i + 2 + len > bm.size())
            return false;
        if (w == window)
            return low / 8 < len && (static_cast<uint8_t>(bm[i + 2 + low / 8]) & (0x80 >> (low % 8))) != 0;
        i += 2 + len;
    }
    return false;
}

void signed_data(std::string_view rrsig_fields, std::string_view owner, uint16_t type, uint16_t rclass, uint32_t ttl,
                 std::vector<std::string> rdata, std::string& out)
{
    // Ordered as left-justified octet strings (RFC 4034 6.3), which std::string's comparison is.
    std::sort(rdata.begin(), rdata.end());
    rdata.erase(std::unique(rdata.begin(), rdata.end()), rdata.end());
    out.append(rrsig_fields);
    for (const auto& r : rdata)
    {
        out.append(owner);
        bytes::append_be16(out, type);
        bytes::append_be16(out, rclass);
        bytes::append_be32(out, ttl);
        bytes::append_be16(out, static_cast<uint16_t>(r.size()));
        out += r;
    }
}

}   // namespace socketley::dns
