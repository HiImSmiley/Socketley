#include "special_use.h"
#include "wire.h"
#include "../net/peer_address.h"

#include <cstring>

namespace socketley::dns
{

namespace
{

struct suffix
{
    std::string_view wire;
    special_name     what;
};

// Each with its root's zero, so a comparison is of whole labels. A length byte is a literal of its own: "\x04" "arpa",
// since "\x04arpa" reads as the one byte 0x4a followed by "rpa".
constexpr suffix suffixes[] = {
    {{"\x09localhost\x00", 11}, special_name::localhost},
    {{"\x07invalid\x00", 9}, special_name::no_such},
    {{"\x04test\x00", 6}, special_name::no_such},
    {{"\x05onion\x00", 7}, special_name::no_such},
    {{"\x05local\x00", 7}, special_name::no_such},
    {{"\x03" "alt\x00", 5}, special_name::no_such},
    {{"\x08internal\x00", 10}, special_name::no_such},
    {{"\x04home\x04" "arpa\x00", 11}, special_name::no_such},
    {{"\x08resolver\x04" "arpa\x00", 15}, special_name::resolver},
};

constexpr std::string_view in_addr{"\x07in-addr\x04" "arpa\x00", 14};
constexpr std::string_view ip6{"\x03ip6\x04" "arpa\x00", 10};

// Whether the `bits`-long prefix `addr` lies wholly within a block whose reverse zone is answered here.
bool prefix_is_private(int family, const uint8_t* addr, unsigned bits)
{
    for (const address_block& b : special_blocks)
        if (b.family == family && b.bits <= bits && prefix_matches(addr, b.net, b.bits))
            return b.reverse_here;
    return false;
}

}   // namespace

special_name classify_special(std::string_view wire, std::string_view* zone)
{
    for (const suffix& s : suffixes)
        if (is_subdomain(wire, s.wire))
        {
            if (zone)
                *zone = wire.substr(wire.size() - s.wire.size());
            return s.what;
        }
    if (private_reverse(wire))
        return special_name::no_such;
    return special_name::none;
}

bool private_reverse(std::string_view wire)
{
    uint8_t addr[16]{};
    if (is_subdomain(wire, in_addr))
    {
        // Labels from the left are the address's bytes from the right: 1.0.168.192.in-addr.arpa is 192.168.0.1.
        const std::string_view labels = wire.substr(0, wire.size() - in_addr.size());
        uint8_t got[4];
        int n = 0;
        for (size_t i = 0; i < labels.size();)
        {
            const size_t l = static_cast<uint8_t>(labels[i]);
            if (n == 4 || l == 0 || l > 3 || i + 1 + l > labels.size())
                return false;
            unsigned v = 0;
            for (size_t k = 0; k < l; ++k)
            {
                const char c = labels[i + 1 + k];
                if (c < '0' || c > '9')
                    return false;
                v = v * 10 + static_cast<unsigned>(c - '0');
            }
            if (v > 255 || (l > 1 && labels[i + 1] == '0'))
                return false;
            got[n++] = static_cast<uint8_t>(v);
            i += 1 + l;
        }
        if (n == 0)
            return false;
        for (int k = 0; k < n; ++k)
            addr[k] = got[n - 1 - k];
        return prefix_is_private(AF_INET, addr, static_cast<unsigned>(8 * n));
    }
    if (is_subdomain(wire, ip6))
    {
        const std::string_view labels = wire.substr(0, wire.size() - ip6.size());
        uint8_t nibbles[32];
        int n = 0;
        for (size_t i = 0; i < labels.size(); i += 2)
        {
            if (n == 32 || labels[i] != 1 || i + 1 >= labels.size())
                return false;
            const char c = labels[i + 1];
            uint8_t v = 0;
            if (c >= '0' && c <= '9')
                v = static_cast<uint8_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                v = static_cast<uint8_t>(c - 'a' + 10);
            else
                return false;
            nibbles[n++] = v;
        }
        if (n == 0)
            return false;
        // From the left the nibbles are the address's from the right.
        for (int k = 0; k < n; ++k)
        {
            const uint8_t v = nibbles[n - 1 - k];
            addr[k / 2] = static_cast<uint8_t>(addr[k / 2] | (k % 2 ? v : v << 4));
        }
        return prefix_is_private(AF_INET6, addr, static_cast<unsigned>(4 * n));
    }
    return false;
}

}   // namespace socketley::dns
