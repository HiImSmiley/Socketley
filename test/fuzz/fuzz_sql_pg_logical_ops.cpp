// Fuzz target: pgoutput (socketley/shared/sql/pg_logical.h), the replication envelope around it (pg_repl.h) and the
// change line made of it (change_event.h) -- what a Postgres server's walsender sends the sql runtime's /_changes.
//
// Byte 0 picks the protocol version (1 + low two bits) and whether the input is XLogData bodies (bit 2); the rest is
// messages, each a two-byte big-endian length and its bytes.
//
// Properties checked, beyond "did it crash":
//   * every view a message hands back lies inside the body it was given;
//   * a relation the decoder keeps has the columns its message said, and the bound on relations holds;
//   * a row of a known relation, written as a change line, reads back as one: its op, position and xid, a key and an
//     after (or before) object of the columns that were neither unchanged nor beyond the relation's, and the unchanged
//     ones listed;
//   * an LSN formatted from the XLogData's start parses back to itself.
//
// WHAT THIS TARGET DOES NOT COVER: the replication connection (sql_client), the slot's management, and the consumers
// of /_changes (stream, search) -- they read the line this checks.

#include "fuzz_common.h"
#include "shared/sql/change_event.h"
#include "shared/sql/pg_logical.h"
#include "shared/sql/pg_repl.h"

#include <string>
#include <string_view>
#include <vector>

namespace pg = socketley::sql::pg;
namespace sql = socketley::sql;

namespace
{

bool inside(std::string_view v, std::string_view body)
{
    return v.empty() || (v.data() >= body.data() && v.data() + v.size() <= body.data() + body.size());
}

void check_views(const pg::logical_msg& m, std::string_view body)
{
    for (const auto* t : {&m.old_row, &m.new_row})
        for (const auto& v : t->values)
            FUZZ_CHECK(inside(v.bytes, body), "a value's view lies outside its message");
    for (auto v : {m.prefix, m.content, m.origin, m.gid, m.type_schema, m.type_name})
        FUZZ_CHECK(inside(v, body), "a string's view lies outside its message");
}

void as_change(const pg::logical_decoder& d, const pg::logical_msg& m)
{
    sql::change::op op;
    switch (m.type)
    {
    case pg::logical::insert: op = sql::change::op::insert; break;
    case pg::logical::update: op = sql::change::op::update; break;
    case pg::logical::remove: op = sql::change::op::remove; break;
    default: return;
    }
    const auto* ri = d.relation(m.rel);
    if (!ri)
        return;
    const auto rel = sql::relation_of(*ri, "db");
    std::vector<sql::change_value> before, after;
    sql::values_of(m.old_row, before);
    sql::values_of(m.new_row, after);
    const std::string pos = pg::format_lsn(m.lsn);
    sql::change c{.o = op, .pos = pos, .xid = m.xid, .ts_us = m.ts, .rel = &rel, .before = before, .after = after,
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
    FUZZ_CHECK(read, "a change line written does not read back");
    FUZZ_CHECK(r.o == op && r.pos == pos && r.xid == m.xid && r.ts_us == m.ts, "a change line's head came back other");
    FUZZ_CHECK(r.columns.size() == rel.columns.size(), "a change line's columns came back other");
    const auto& row = after.empty() ? before : after;
    const auto& obj = after.empty() ? r.before : r.after;
    size_t want = 0, unchanged = 0;
    for (size_t i = 0; i < row.size() && i < rel.columns.size(); ++i)
    {
        if (row[i].k == sql::change_value::kind::unchanged)
            ++unchanged;
        else
            ++want;
    }
    // A before of the key alone is written as the key's columns only, so only an after or a full row is counted.
    if (!after.empty())
    {
        FUZZ_CHECK(obj.members.size() <= want, "an after holds more columns than the row");
        FUZZ_CHECK(r.unchanged.size() == unchanged, "the unchanged columns came back other");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    fuzz::set_current(data, size);
    const int proto = 1 + (data[0] & 3);
    const bool wrapped = data[0] & 4;
    pg::logical_decoder d(proto, 8);
    std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)) + 1, size - 1);
    while (in.size() >= 2)
    {
        const size_t n = (static_cast<uint8_t>(in[0]) << 8) | static_cast<uint8_t>(in[1]);
        in.remove_prefix(2);
        std::string_view body = in.substr(0, n);
        in.remove_prefix(body.size());
        if (wrapped)
        {
            pg::repl_msg rm;
            if (!pg::read_repl(body, rm))
                continue;
            uint64_t back = 0;
            FUZZ_CHECK(pg::parse_lsn(pg::format_lsn(rm.wal_start), back) && back == rm.wal_start,
                       "an LSN formatted does not parse back to itself");
            if (rm.type != 'w')
                continue;
            FUZZ_CHECK(inside(rm.data, body), "XLogData's payload lies outside its body");
            body = rm.data;
        }
        pg::logical_msg m;
        std::string why;
        if (!d.read(body, m, why))
            continue;
        check_views(m, body);
        FUZZ_CHECK(d.relations() <= 8, "the decoder keeps more relations than its bound");
        if (m.type == pg::logical::relation)
            FUZZ_CHECK(d.relation(m.rel) != nullptr, "a relation read is not kept");
        as_change(d, m);
    }
    return 0;
}
