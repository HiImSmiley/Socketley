#pragma once
// ASN.1 in the definite-length encoding (X.690) that LDAP, SPNEGO and Kerberos speak, read strictly: a definite
// length of at most four bytes and a tag number under 31, which is all these protocols use.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::der
{

// The universal tags and the forms these protocols use.
inline constexpr uint8_t integer    = 0x02;
inline constexpr uint8_t bit_string = 0x03;
inline constexpr uint8_t octets     = 0x04;
inline constexpr uint8_t null_tag   = 0x05;
inline constexpr uint8_t oid_tag    = 0x06;
inline constexpr uint8_t enumerated = 0x0A;
inline constexpr uint8_t sequence   = 0x30;
// [n] context-specific, constructed.
constexpr uint8_t context(uint8_t n) { return static_cast<uint8_t>(0xA0 | n); }

// The length `n` as it precedes a value, after `out`.
void length(std::string& out, size_t n);
// One element: its tag, its length and `value`.
void tlv(std::string& out, uint8_t tag, std::string_view value);
std::string tlv(uint8_t tag, std::string_view value);
// A non-negative INTEGER's contents: the fewest bytes with the sign bit clear.
std::string uint_contents(uint32_t v);

// One element at the front of `in`, taken off it; false for one not whole, not definite or of a high tag number.
bool take(std::string_view& in, uint8_t& tag, std::string_view& content);
// An INTEGER's or ENUMERATED's contents as a value from 0 to INT32_MAX.
bool read_uint(std::string_view contents, int32_t& out);

// An OBJECT IDENTIFIER's contents from its dotted text ("1.3.6.1.5.5.2"), empty for text that is not one, and back.
std::string oid(std::string_view dotted);
bool oid_text(std::string_view contents, std::string& dotted);

}   // namespace socketley::der
