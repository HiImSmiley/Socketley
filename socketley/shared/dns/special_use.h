#pragma once
// The names a resolver answers itself and never asks the internet about (RFC 6761 and its successors): what each
// is, so the resolver answers it from here, and the reverse zones of the address blocks that are nobody's on the
// internet (RFC 6303), read from the one table of special blocks in peer_address.h.
#include <cstdint>
#include <string_view>

namespace socketley::dns
{

enum class special_name : uint8_t
{
    none,       // an ordinary name, resolved as any other
    localhost,  // RFC 6761 6.3: 127.0.0.1 and ::1 for every name in it
    no_such,    // answered NXDOMAIN here: invalid, test, onion, local, alt, internal, home.arpa, the private reverse zones
    resolver,   // resolver.arpa (RFC 9462), the resolver's own name for discovery: NODATA until DDR answers it
};

// What `wire` (lower case wire form) is, the zone it falls in written to `zone` (a suffix of `wire`).
special_name classify_special(std::string_view wire, std::string_view* zone = nullptr);

// Whether `wire` lies in the reverse zone of an address block that is nobody's on the internet: loopback, private,
// link-local, shared, documentation, unspecified (RFC 6303, 7793). An in-addr.arpa or ip6.arpa name that names a
// prefix within such a block, the block's own zone included.
bool private_reverse(std::string_view wire);

// The canary Firefox asks before it turns DNS over HTTPS on by itself; a filtering resolver answers it NXDOMAIN.
inline constexpr std::string_view use_application_dns{"\x13use-application-dns\x03net\x00", 25};

}   // namespace socketley::dns
