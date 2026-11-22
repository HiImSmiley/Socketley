#pragma once
// RFC 2136 UPDATE on an authoritative dns runtime, signed with TSIG under a key of its --keys (RFC 8945), so an ACME
// client of another machine -- certbot, lego, acme.sh -- proves a name over DNS-01 as `socketley acme issue` does on
// this one. A key without `admin` may only add and remove TXT records named _acme-challenge.<name> in the runtime's
// zones; one with it any record. Nothing changes a zone file: a challenge is written to the feed as `acme issue`
// writes one (dns_feed.h, acme-<token>), any other record to records-update-<runtime>, both of which every shard reads
// within a second and the zone is re-signed with, as today. An unsigned UPDATE, or one with prerequisites, is
// refused.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::dns
{

struct zone_set;

// Whether `q` is an UPDATE (opcode 5).
inline bool is_update(const uint8_t* q, size_t len)
{
    return len >= 12 && ((q[2] >> 3) & 0x0F) == 5;
}

// The response to the UPDATE `q`, written to `out` (`cap` bytes); its length, 0 for none. What was done, or refused
// and why, goes into `said` for the runtime's log.
size_t answer_update(const zone_set& zones, std::string_view runtime, const std::string& keys_path, const uint8_t* q,
                     size_t len, uint8_t* out, size_t cap, std::string& said);

}   // namespace socketley::dns
