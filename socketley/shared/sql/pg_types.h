#pragma once
// Postgres values in text format as JSON, and what each type is called: by Postgres (int8, timestamptz) and by Kafka
// Connect as Debezium writes its schema (int64, io.debezium.time.MicroTimestamp), so stream builds one without
// knowing Postgres' types.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::json
{
struct jvalue;
}

namespace socketley::sql::pg
{

namespace oid
{
inline constexpr uint32_t boolean = 16, bytea = 17, name = 19, int8 = 20, int2 = 21, int4 = 23, text = 25, oid = 26,
                          json = 114, float4 = 700, float8 = 701, bpchar = 1042, varchar = 1043, date = 1082,
                          time = 1083, timestamp = 1114, timestamptz = 1184, interval = 1186, timetz = 1266,
                          numeric = 1700, uuid = 2950, jsonb = 3802;
}

// The value of a column of type `type_oid` in text format, appended as JSON: booleans and integers as such, floats as
// numbers unless NaN or infinite, json and jsonb as they are, everything else (numeric, times, bytea's \x, arrays) as
// a string, so no precision is lost on the way.
void to_json(uint32_t type_oid, std::string_view text, std::string& out);

// Postgres' own short name of a built-in type, "oid:<n>" for any other.
std::string type_name(uint32_t type_oid);

// Kafka Connect's schema type and, where Debezium gives one, its logical name (empty otherwise).
struct connect_type
{
    std::string_view type, name;
};
connect_type connect_schema(uint32_t type_oid);

// A built-in array type's element type (int4 for _int4), 0 for a type that is no such array.
uint32_t element_of(uint32_t array_oid);

// A column's field in Kafka Connect's schema as Debezium's Postgres connector writes it with its default modes
// (decimal.handling.mode=precise, time.precision.mode=adaptive, interval.handling.mode=numeric): its type, logical
// name and parameters from the type and `typmod`; `field` empty for an array's items; `default_value` the column's
// default as debezium_default renders it, empty for none.
void connect_field(uint32_t type_oid, int32_t typmod, bool optional, std::string_view field, std::string& out,
                   std::string_view default_value = {});

// A column's value as that connector writes it under the schema above, from the value as JSON (row_to_json's, or
// to_json's from text): numeric as Decimal's bytes, times as epoch counts, bytea as base64, json as its text.  A
// value it cannot read is written null.
void debezium_value(uint32_t type_oid, int32_t typmod, const socketley::json::jvalue& v, std::string& out);

// A column's default as the connector puts it in the schema: a constant's value, the epoch for a time type whose
// default is an expression (now()), nothing (empty) otherwise.  `default_json` is the constant as JSON, empty for none.
std::string debezium_default(uint32_t type_oid, int32_t typmod, std::string_view default_json, bool default_expr);

// What the connector writes for a NOT NULL column it has no value for (a delete's before under REPLICA IDENTITY
// DEFAULT): its type's zero, as its value converters fall back to.
std::string debezium_zero(uint32_t type_oid, int32_t typmod);

}   // namespace socketley::sql::pg
