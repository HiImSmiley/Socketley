#pragma once
// Postgres' binary format of the core types, to and from their text form: what a server sends a client that asked
// for binary results, and what it reads of a binary parameter.  bool, int2/4/8, oid, float4/8, numeric, text and its
// kin, bytea, date, time, timetz, timestamp(tz), interval, uuid, json, jsonb and one- or many-dimensional arrays of
// them.  Text forms are the ones Postgres writes with DateStyle ISO, IntervalStyle postgres, TimeZone UTC and
// bytea_output hex.
#include <cstdint>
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
// The element type of an array type, 0 for a type that is no array this file knows.
uint32_t array_element(uint32_t array_oid);
// The array type of an element type, 0 for none.
uint32_t array_of(uint32_t element_oid);

}   // namespace socketley::sql::pg
