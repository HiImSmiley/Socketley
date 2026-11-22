#pragma once
// ZONEMD (RFC 8976): the SIMPLE digest of a zone, SHA-384 (1) or SHA-512 (2), over every record but the apex's own
// ZONEMD and the signatures over it, each in canonical form and canonical order, a duplicate once. The local root
// (--local-root) believes a transferred root zone only when its ZONEMD matches this.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "xfr_client.h"

namespace socketley::dns::zonemd
{

inline constexpr uint16_t type = 63;
inline constexpr uint8_t scheme_simple = 1;
inline constexpr uint8_t sha384 = 1, sha512 = 2;

// The digest of the zone `origin` (lower case wire form) from its records (names lower case and uncompressed in their
// data, as a transfer gives them); empty for a hash algorithm other than these two.
std::string digest(std::string_view origin, const std::vector<xfr::record>& recs, uint8_t alg);

}   // namespace socketley::dns::zonemd
