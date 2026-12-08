#pragma once
// Postgres' binary format of the core types, to and from their text form: what a server sends a client that asked
// for binary results, and what it reads of a binary parameter.  bool, int2/4/8, oid, float4/8, numeric, text and its
// kin, bytea, date, time, timetz, timestamp(tz), interval, uuid, json, jsonb and one- or many-dimensional arrays of
// them.  Text forms are the ones Postgres writes with DateStyle ISO, IntervalStyle postgres, TimeZone UTC and
// bytea_output hex.
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace socketley::sql::pg
{

// The binary form of `text` for a value of `type_oid`, appended to `out`; false (and `out` as it was) for a type
// this file does not know or a text that is not one of its values.
bool text_to_binary(uint32_t type_oid, std::string_view text, std::string& out);
// The text form of the binary `bytes` of a value of `type_oid`, in `out`; false for an unknown type or bytes that
// are not one of its values.
bool binary_to_text(uint32_t type_oid, std::string_view bytes, std::string& out);
// The same for a type this file does not know whose binary form is its text, as an enum's: `element` is that type
// for an array of it, 0 for the type itself; an array's element type in its header must be `element`.
bool text_type_to_binary(uint32_t element, std::string_view text, std::string& out);
bool text_type_to_text(uint32_t element, std::string_view bytes, std::string& out);
// pg_lsn's text form, two hexadecimal halves of up to 8 digits around a slash, as pg_lsn_in reads it.
inline bool parse_pg_lsn(std::string_view text, uint64_t& out)
{
    const auto half = [&](size_t& at, uint64_t& v) {
        const size_t from = at;
        v = 0;
        for (; at < text.size() && at - from < 9; ++at)
        {
            const char c = text[at];
            const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (d < 0)
                break;
            v = v << 4 | static_cast<uint64_t>(d);
        }
        return at > from && at - from <= 8;
    };
    size_t at = 0;
    uint64_t hi = 0, lo = 0;
    if (!half(at, hi) || at >= text.size() || text[at] != '/')
        return false;
    ++at;
    if (!half(at, lo) || at != text.size())
        return false;
    out = hi << 32 | lo;
    return true;
}

inline std::string pg_lsn_text(uint64_t v)
{
    char b[24];
    const int n = std::snprintf(b, sizeof b, "%X/%X", static_cast<unsigned>(v >> 32), static_cast<unsigned>(v & 0xffffffffu));
    return std::string(b, n > 0 ? static_cast<size_t>(n) : 0);
}

// The subtype of a range type CREATE TYPE AS RANGE made, and in `multi` whether `t` is its multirange; 0 for another
// type.  The engine sets it once, so those ranges are sent and read in range_send's form.
using range_lookup = uint32_t (*)(uint32_t t, bool& multi);
void set_range_lookup(range_lookup f);

// The element type of an array type, 0 for a type that is no array this file knows.
uint32_t array_element(uint32_t array_oid);
// The array type of an element type, 0 for none.
uint32_t array_of(uint32_t element_oid);

}   // namespace socketley::sql::pg
