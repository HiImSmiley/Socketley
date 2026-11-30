// Fuzz target: the binlog readers of socketley/shared/sql/my_binlog.h -- what a MySQL or MariaDB server sends a sql
// runtime that follows it for /_changes, and what a server the pooler was pointed at could forge.
//
// The first byte picks the case (low two bits) and the variant (bit 2 MariaDB's format, bit 3 a CRC-32 on events),
// its high nibble and the second byte where a TABLE_MAP ends and its rows begin; the rest is: an event whole, a TABLE_MAP body then a rows body against it, a rows body against a table of every
// column type MySQL 8.4 writes, or a binary JSON value.
//
// Properties checked, beyond "did it crash":
//   * every value a rows event gives is a JSON document a strict reader takes, one per column of its table;
//   * every view an event gives (a query's text, a rotation's file, an annotation) points inside the event;
//   * binary JSON comes out as JSON, or not at all.
//
// WHAT THIS TARGET DOES NOT COVER: following a stream (the connection, its heartbeats and rotations), MySQL's
// compressed TRANSACTION_PAYLOAD and partial JSON updates, which are refused.

#include "fuzz_common.h"
#include "shared/json/json_doc.h"
#include "shared/sql/my_binlog.h"

#include <string>
#include <string_view>
#include <vector>

namespace b = socketley::sql::my::binlog;
namespace my = socketley::sql::my;

namespace
{

std::string_view g_in;

bool inside(std::string_view v)
{
    return v.empty() || (v.data() >= g_in.data() && v.data() + v.size() <= g_in.data() + g_in.size());
}

bool is_json(const std::string& v)
{
    socketley::json::json_policy p;
    p.object_root = false;
    p.unique_names = false;
    p.check_utf8 = false;
    p.max_depth = 128;
    socketley::json::jvalue j;
    socketley::json::json_reader r(v, p);
    return r.document(j);
}

b::format format_of(bool mariadb, bool crc)
{
    b::format f;
    f.server_version = mariadb ? "11.8.10-MariaDB" : "8.4.13";
    f.crc32 = crc;
    f.post_header.assign(171, 0);
    f.post_header[static_cast<size_t>(b::event::query) - 1] = 13;
    for (const b::event e : {b::event::table_map, b::event::write_rows, b::event::update_rows, b::event::delete_rows,
                             b::event::write_rows_v1, b::event::update_rows_v1, b::event::delete_rows_v1})
        f.post_header[static_cast<size_t>(e) - 1] = static_cast<uint8_t>(e >= b::event::write_rows ? 10 : 8);
    return f;
}

// A table of every type the row format holds, with the metadata MySQL 8.4 wrote for each in this test's binlog.
const b::table& every_type()
{
    static const b::table t = [] {
        b::table x;
        x.id = 93;
        const struct
        {
            my::field_type type;
            uint16_t meta;
            bool is_unsigned;
        } cols[] = {
            {my::field_type::long_, 0, true},        {my::field_type::tiny, 0, false},
            {my::field_type::short_, 0, true},       {my::field_type::int24, 0, false},
            {my::field_type::longlong, 0, false},    {my::field_type::float_, 4, false},
            {my::field_type::double_, 8, false},     {my::field_type::newdecimal, 0x040c, false},
            {my::field_type::newdecimal, 0x0a1e, false}, {my::field_type::datetime2, 6, false},
            {my::field_type::datetime2, 0, false},   {my::field_type::timestamp2, 3, false},
            {my::field_type::time2, 2, false},       {my::field_type::time2, 0, false},
            {my::field_type::date, 0, false},        {my::field_type::year, 0, false},
            {my::field_type::varchar, 80, false},    {my::field_type::varchar, 1200, false},
            {my::field_type::string, 0xfe14, false}, {my::field_type::string, 0xfe03, false},
            {my::field_type::varchar, 10, false},    {my::field_type::blob, 2, false},
            {my::field_type::blob, 2, false},        {my::field_type::json, 4, false},
            {my::field_type::enum_, 0xf701, false},  {my::field_type::set, 0xf801, false},
            {my::field_type::bit, 1, false},         {my::field_type::bit, 0x0101, false},
        };
        for (const auto& c : cols)
        {
            b::column col;
            col.type = c.type;
            col.meta = c.meta;
            col.is_unsigned = c.is_unsigned;
            col.name = "c" + std::to_string(x.columns.size());
            if (c.type == my::field_type::enum_ || c.type == my::field_type::set)
                col.enum_values = {"a", "bb", "ccc"};
            x.columns.push_back(std::move(col));
        }
        x.columns[19].charset = 63;
        return x;
    }();
    return t;
}

void check_rows(const b::rows& r, const b::table& t)
{
    for (const auto* images : {&r.before, &r.after})
        for (const b::row_image& img : *images)
        {
            FUZZ_CHECK(img.values.size() == t.columns.size() && img.present.size() == t.columns.size(),
                       "a row image of another width than its table");
            for (const std::string& v : img.values)
                FUZZ_CHECK(is_json(v), "a column's value is no JSON");
        }
}

void rows_against(std::string_view body, const b::table& t, const b::format& f, uint8_t sel)
{
    static const b::event kinds[] = {b::event::write_rows, b::event::update_rows, b::event::delete_rows,
                                     b::event::write_rows_v1, b::event::update_rows_v1, b::event::delete_rows_v1};
    const b::event e = kinds[sel % 6];
    b::rows r;
    std::string why;
    if (b::read_rows(body, e, f, t, r, why))
        check_rows(r, t);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    data = fuzz::never_null(data);
    const uint8_t sel = data[0], sub = data[1];
    const std::string in(reinterpret_cast<const char*>(data + 2), size - 2);
    g_in = in;
    const b::format f = format_of(sel & 4, sel & 8);
    std::string why;
    switch (sel & 3)
    {
    case 0:
    {
        // An event whole: its header, a format description, its body by its type.
        b::header h;
        if (!b::read_header(in, h))
            return 0;
        FUZZ_CHECK(h.size >= b::header_bytes && h.size <= in.size(), "an event's size outside what was given");
        b::format got;
        if (h.type == b::event::format_description)
        {
            b::read_format(in, got, why);
            return 0;
        }
        std::string_view body;
        if (!b::body_of(in, f, body, why))
            return 0;
        FUZZ_CHECK(inside(body), "an event's body outside it");
        b::query q;
        if (b::read_query(body, f, q))
            FUZZ_CHECK(inside(q.schema) && inside(q.text), "a query's view outside the event");
        b::rotate rt;
        if (b::read_rotate(body, rt))
            FUZZ_CHECK(inside(rt.file), "a rotation's file outside the event");
        std::string_view text;
        if (b::read_annotate(body, h.type, text))
            FUZZ_CHECK(inside(text), "an annotation outside the event");
        std::string uuid;
        uint64_t seq = 0, xid = 0;
        b::read_gtid(body, uuid, seq);
        b::read_xid(body, xid);
        b::mariadb_gtid_event mg;
        b::read_mariadb_gtid(body, mg);
        return 0;
    }
    case 1:
    {
        // A TABLE_MAP, then rows against what it said.
        const size_t cut = std::min<size_t>(in.size(), sub * 16u + (sel >> 4));
        b::table t;
        if (!b::read_table_map(std::string_view(in).substr(0, cut), f, t, why))
            return 0;
        rows_against(std::string_view(in).substr(cut), t, f, sub);
        return 0;
    }
    case 2:
        rows_against(in, every_type(), f, sub);
        return 0;
    case 3:
    {
        std::string out;
        if (b::binary_json(in, out))
            FUZZ_CHECK(is_json(out), "binary JSON that comes out as no JSON");
        std::vector<b::column> cols = every_type().columns;
        // The temporal types of before MySQL 5.6 and TIME with microseconds, which the table above has not.
        for (const my::field_type t : {my::field_type::datetime, my::field_type::timestamp, my::field_type::time,
                                       my::field_type::time2})
        {
            b::column c;
            c.type = t;
            c.meta = t == my::field_type::time2 ? 5 : 0;
            cols.push_back(c);
        }
        for (const b::column& c : cols)
        {
            std::string v;
            const int64_t n = b::value_json(c, in, v);
            FUZZ_CHECK(n < 0 || (static_cast<size_t>(n) <= in.size() && is_json(v)), "a value read past its bytes or no JSON");
        }
        return 0;
    }
    }
    return 0;
}
