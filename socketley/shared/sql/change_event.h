#pragma once
// A change of a row as one JSON line, the form /_changes sends and stream and search read (plan sql_P60 8.4):
// {"op","pos","xid","ts","db","schema","table","key","before","after","unchanged","columns"}.
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "../json/json_doc.h"
#include "pg_logical.h"

namespace socketley::sql
{

struct change_column
{
    std::string name;
    uint32_t type_oid{0};
    std::string type_name;
    bool key{false};
    // atttypmod (numeric's precision and scale, a time's fraction digits), -1 for none; and NOT NULL, where known.
    int32_t typmod{-1};
    bool not_null{false};
    // Its DEFAULT: a constant's value as JSON (empty for none), or an expression such as now() or nextval().
    std::string default_json;
    bool default_expr{false};
};

struct change_relation
{
    std::string db, schema, table;
    std::vector<change_column> columns;
    char replica_identity{'d'};   // relreplident: f gives a change's whole old row
};

// A column's value in a change: NULL, a TOASTed value the server did not send because it did not change, its text,
// or its JSON as the database's to_json makes it (a sql runtime's own feed).
struct change_value
{
    enum class kind : uint8_t { null, unchanged, text, json };
    kind k{kind::null};
    std::string_view text;
};

struct change
{
    enum class op : char { insert = 'c', update = 'u', remove = 'd', truncate = 't', snapshot = 'r', begin = 'B',
                           commit = 'C' };
    op o{op::insert};
    std::string_view pos;   // Postgres: the LSN as text; MySQL: the GTID set and file:offset
    uint64_t xid{0};
    int64_t ts_us{0};       // the commit's time, microseconds since 1970
    const change_relation* rel{nullptr};
    // Values in the relation's column order; before holds the key alone unless the table has REPLICA IDENTITY FULL.
    std::span<const change_value> before{}, after{};
    // The relation's columns go with the first change of it and after each change of its columns.
    bool with_columns{false};
};

// The line, without a newline, appended to `out`.
void write_json(const change& c, std::string& out);

// A line read back: what it says, values as JSON.
struct change_record
{
    change::op o{change::op::insert};
    std::string pos;
    uint64_t xid{0};
    int64_t ts_us{0};
    std::string db, schema, table;
    socketley::json::jvalue key, before, after;   // objects, or null where the line has none
    std::vector<std::string> unchanged;
    std::vector<change_column> columns;           // empty when the line carries none
};
bool read_json(std::string_view line, change_record& out, std::string& why);
// The same line already parsed, as a page of the cdc call carries it.
bool read_json(const socketley::json::jvalue& doc, change_record& out, std::string& why);

// A feed's tables from a comma list of schema.table (a bare name is public's); false with `why` for a bad one.
bool feed_tables_of(std::string_view list, std::vector<std::pair<std::string, std::string>>& out, std::string& why);

// From pgoutput: a relation as a change names it, and a row's values as views into the message's body.
change_relation relation_of(const pg::relation_info& r, std::string_view db);
void values_of(const pg::tuple_view& t, std::vector<change_value>& out);

}   // namespace socketley::sql
