#pragma once
// DNS as people read it: a type's mnemonic, a name without its trailing dot, a record in the presentation form dig
// prints, and an answer's extended error.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "wire.h"

namespace socketley::dns
{

// "A", "AAAA", ... or "TYPE<n>" (RFC 3597) for one this table lacks.
std::string type_text(uint16_t type);
// The type of a mnemonic, any case, or of "TYPE<n>"; 0 for none.
uint16_t type_code(std::string_view text);
// "NOERROR", "NXDOMAIN", ... or the number.
std::string rcode_text(unsigned rc);

// A wire name as a script or a person writes it: labels joined by dots, no trailing dot, "." for the root.
std::string name_text(std::string_view wire);

// One record of `msg` as dig prints it: owner, TTL, class, type and data, the data as RFC 3597's \# form for a type
// this does not spell out.
std::string record_text(const record_reader& rr, const record_view& r);
// Its data alone, as record_text writes it after the type.
std::string rdata_text(const record_reader& rr, const record_view& r);

// The extended error (RFC 8914) of an answer's OPT record: true with its code and text when it carries one.
bool ede_of(const uint8_t* msg, size_t len, uint16_t& code, std::string& text);

}   // namespace socketley::dns
