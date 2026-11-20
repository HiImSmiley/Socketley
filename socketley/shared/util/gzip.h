#pragma once
// gzip (RFC 1952) opened in memory: each member's header as its flags say (FEXTRA, FNAME, FCOMMENT, FHCRC), its
// DEFLATE through inflater, and the CRC-32 and length it ends with checked. Writing is gzip_of in deflate.h.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::gzip
{

enum class header_status : unsigned char { ok, incomplete, bad };

// The length of the member header `in` begins with: incomplete when more bytes are needed to tell, bad for no gzip
// header, a method other than DEFLATE, reserved flags set, or a header CRC that does not match.
header_status header_length(std::string_view in, size_t& len);

// Every member of `in` appended to `out`; false for a malformed member, a CRC-32 or length that disagrees, bytes past
// the last member, or more than `limit` bytes opened in all.
bool decompress(std::string_view in, std::string& out, size_t limit);

}   // namespace socketley::gzip
