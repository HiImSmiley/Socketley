#pragma once
// Postgres values in text format as JSON, and what each type is called: by Postgres (int8, timestamptz) and by Kafka
// Connect as Debezium writes its schema (int64, io.debezium.time.MicroTimestamp), so stream builds one without
// knowing Postgres' types.
#include <cstdint>
#include <string>
#include <string_view>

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

}   // namespace socketley::sql::pg
