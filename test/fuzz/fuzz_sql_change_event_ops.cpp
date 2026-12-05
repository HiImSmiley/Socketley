// Fuzz target: the change line of /_changes (socketley/shared/sql/change_event.h) and the JSON of Postgres values
// (pg_types.h) -- what stream and search read, and what the sql runtime writes from whatever bytes a server sends.
//
// Byte 0, low bit: 0 a line from outside, read; 1 a change built from the bytes (up to eight columns, each a type of
// the list below and a value of arbitrary bytes, NULL or unchanged), written and read back.
//
// Properties checked, beyond "did it crash":
//   * a line read is read the same way twice, and its objects written back read again;
//   * any change written is a line a strict JSON reader takes (valid UTF-8, no member named twice), whatever bytes its
//     values and names hold, with its op, position, xid and time as written, every column neither unchanged nor
//     beyond the relation in its after, and the unchanged ones listed.
//
// WHAT THIS TARGET DOES NOT COVER: pgoutput itself (fuzz_sql_pg_logical_ops) and the consumers' use of a line.

#include "fuzz_common.h"
#include "shared/sql/change_event.h"
#include "shared/sql/pg_types.h"

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace sql = socketley::sql;
namespace pg = socketley::sql::pg;
using socketley::json::jvalue;

namespace
{

constexpr uint32_t types[] = {pg::oid::boolean, pg::oid::int2, pg::oid::int4, pg::oid::int8, pg::oid::float4,
                              pg::oid::float8, pg::oid::numeric, pg::oid::text, pg::oid::bytea, pg::oid::timestamptz,
                              pg::oid::uuid, pg::oid::varchar};

void read_side(std::string_view line)
{
    sql::change_record a, b;
    std::string why;
    const bool ok = sql::read_json(line, a, why);
    FUZZ_CHECK(ok == sql::read_json(line, b, why), "a line read twice is read otherwise");
    if (!ok)
        return;
    for (const jvalue* v : {&a.key, &a.before, &a.after})
    {
        if (v->k != jvalue::kind::object)
            continue;
        const std::string back = socketley::json::written(*v);
        jvalue again;
        FUZZ_CHECK(socketley::json::json_reader(back, {.max_depth = socketley::json::document_depth}).document(again),
                   "an object of a line read does not read again once written");
    }
}

void write_side(std::string_view in)
{
    // Columns: a byte of type and flags, a byte of name length, the name, a byte of value length, the value.
    sql::change_relation rel{"db", "public", "t", {}};
    std::vector<std::string> values;
    std::vector<sql::change_value> after;
    std::set<std::string> names;
    size_t at = 0;
    const auto byte = [&]() -> int { return at < in.size() ? static_cast<uint8_t>(in[at++]) : -1; };
    const auto take = [&](size_t n) {
        const auto s = in.substr(std::min(at, in.size()), n);
        at += s.size();
        return std::string(s);
    };
    while (rel.columns.size() < 8)
    {
        const int t = byte();
        const int nl = byte();
        if (t < 0 || nl < 0)
            break;
        std::string name = take(static_cast<size_t>(nl % 16));
        // Two names that quote alike (an invalid byte and its code point in UTF-8) are one name to a reader.
        if (name.empty() || !names.insert(socketley::json::bytes_as_read(name)).second)
            continue;
        const int vl = byte();
        sql::change_column col;
        col.name = name;
        col.type_oid = types[static_cast<size_t>(t) % std::size(types)];
        col.key = (t & 0x80) != 0;
        rel.columns.push_back(std::move(col));
        values.push_back(take(vl < 0 ? 0 : static_cast<size_t>(vl)));
        const int kind = (t >> 4) & 3;
        after.push_back({kind == 1 ? sql::change_value::kind::null
                         : kind == 2 ? sql::change_value::kind::unchanged : sql::change_value::kind::text,
                         {}});
    }
    for (size_t i = 0; i < after.size(); ++i)
        after[i].text = values[i];
    // A position is ASCII (an LSN, a GTID set and file:offset), so the fuzz bytes become one in hex.
    std::string pos;
    for (const unsigned char ch : take(12))
    {
        static constexpr char hex[] = "0123456789ABCDEF";
        pos += hex[ch >> 4];
        pos += hex[ch & 15];
    }
    sql::change c{.o = sql::change::op::update, .pos = pos, .xid = 7, .ts_us = -3, .rel = &rel, .after = after,
                  .with_columns = true};
    std::string line;
    sql::write_json(c, line);
    sql::change_record r;
    std::string why;
    const bool read = sql::read_json(line, r, why);
    if (!read)
    {
        fuzz::dump("line", reinterpret_cast<const uint8_t*>(line.data()), line.size());
        fuzz::dump("why", reinterpret_cast<const uint8_t*>(why.data()), why.size());
    }
    FUZZ_CHECK(read, "a change line written from any bytes does not read back");
    FUZZ_CHECK(r.o == c.o && r.pos == pos && r.xid == 7 && r.ts_us == -3, "a change line's head came back other");
    size_t want = 0, unchanged = 0;
    for (const auto& v : after)
        (v.k == sql::change_value::kind::unchanged ? unchanged : want) += 1;
    FUZZ_CHECK(r.after.members.size() == want, "an after holds other columns than the row");
    FUZZ_CHECK(r.unchanged.size() == unchanged, "the unchanged columns came back other");
    FUZZ_CHECK(r.columns.size() == rel.columns.size(), "the columns came back other");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    fuzz::set_current(data, size);
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    if (data[0] & 1)
        write_side(rest);
    else
        read_side(rest);
    return 0;
}
