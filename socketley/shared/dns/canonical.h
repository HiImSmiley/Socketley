#pragma once
// DNSSEC's canonical forms (RFC 4034 sections 6 and 3.1.8.1), one copy for the signer of the zones a dns runtime
// serves and for the validator of the answers a resolver takes: the order of names, the bytes a signature covers,
// the key tag, the type bitmap of NSEC and NSEC3.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::dns
{

// RFC 4034 Appendix B.
uint16_t key_tag(std::string_view dnskey_rdata);

// Whether `a` sorts before `b` in DNSSEC's canonical order (RFC 4034 6.1); both lower-case wire form.
bool canonical_less(std::string_view a, std::string_view b);

// RRSIG's Labels field for `owner`: its labels, the root's and a leading wildcard's not counted (RFC 4034 3.1.3).
uint8_t rrsig_labels(std::string_view owner);

// NSEC's and NSEC3's type bitmap (RFC 4034 4.1.2): the types present, a window of 256 at a time.
std::string type_bitmap(std::vector<uint16_t> types);

// Whether `bitmap` says `type` is present; false for one that does not read.
bool bitmap_has(std::string_view bitmap, uint16_t type);

// What an RRSIG signs (RFC 4034 3.1.8.1): its own data up to the signature, then each record of the set in canonical
// form and order -- `owner` and every rdata already canonical, duplicates dropped -- appended to `out`.
void signed_data(std::string_view rrsig_fields, std::string_view owner, uint16_t type, uint16_t rclass, uint32_t ttl,
                 std::vector<std::string> rdata, std::string& out);

}   // namespace socketley::dns
