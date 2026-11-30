#pragma once
// MySQL's and MariaDB's column types as values: a text-protocol cell or a binary-protocol value written as JSON, and
// the type Debezium's MySQL connector gives each column, so stream builds an event's schema without type knowledge.
#include <cstdint>
#include <string>
#include <string_view>

#include "my_wire.h"

namespace socketley::sql::my
{

// Column flags a value's meaning turns on.
namespace column_flag
{
inline constexpr uint16_t not_null = 1;
inline constexpr uint16_t primary_key = 2;
inline constexpr uint16_t unsigned_ = 32;
inline constexpr uint16_t binary = 128;
inline constexpr uint16_t enum_ = 256;
inline constexpr uint16_t set = 2048;
}   // namespace column_flag

// The binary collation, which marks BINARY, VARBINARY and BLOB columns apart from text ones.
inline constexpr uint16_t binary_charset = 63;

// What a column is, as a value needs it.
struct column_type
{
    field_type type{field_type::var_string};
    uint16_t flags{0};
    uint16_t charset{0};
    uint32_t length{0};
    uint8_t decimals{0};

    bool is_unsigned() const { return flags & column_flag::unsigned_; }
    bool is_bytes() const { return charset == binary_charset; }
};

inline column_type type_of(const column_def& c) { return {c.type, c.flags, c.charset, c.length, c.decimals}; }

// A text-protocol cell as JSON: numbers bare, DECIMAL as a string (its precision kept), JSON as it is, bytes in
// base64, dates and times as their text, NULL as null; false where the cell is not what its type says.
bool text_to_json(const column_type& t, std::string_view cell, bool null, std::string& out);

// A binary-protocol value (from read_binary_row) as JSON, in the same forms as the text protocol's.
bool binary_to_json(const column_type& t, std::string_view value, bool null, std::string& out);

// The binary value as the text protocol writes it: "2026-11-30 01:02:03.456789", "-12:00:01", "42".
bool binary_to_text(const column_type& t, std::string_view value, std::string& out);

// Debezium's type for a column: the Connect schema type and, for a logical one, its name (empty for none).
struct connect_type
{
    std::string_view type;   // int8, int16, int32, int64, float32, float64, boolean, string, bytes, struct
    std::string_view name;   // io.debezium.time.Date, org.apache.kafka.connect.data.Decimal, ...
};
connect_type connect_schema(const column_type& t);

// The type's SQL name as MySQL writes it ("bigint", "varchar", "datetime"), empty for none.
std::string_view type_name(field_type t);

}   // namespace socketley::sql::my
