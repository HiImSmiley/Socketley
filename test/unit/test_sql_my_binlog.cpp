#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <map>
#include <string>
#include <vector>

#include "shared/sql/my_binlog.h"
#include "shared/util/hex.h"

namespace b = socketley::sql::my::binlog;

namespace
{

#include "test_sql_my_binlog.inc"

struct decoded
{
    b::format fmt;
    std::vector<std::string> gtids, queries, annotations;
    std::vector<b::table> tables;
    std::vector<std::pair<b::event, b::rows>> rows;
    std::vector<uint64_t> xids;
    std::string error;
};

decoded decode(const char* hexed)
{
    decoded d;
    std::string data;
    REQUIRE(socketley::hex_decode(hexed, data));
    REQUIRE(data.substr(0, 4) == std::string("\xfe" "bin", 4));
    std::string_view rest = std::string_view(data).substr(4);
    std::map<uint64_t, b::table> by_id;
    while (rest.size() >= b::header_bytes)
    {
        b::header h;
        REQUIRE(b::read_header(rest, h));
        const std::string ev(rest.substr(0, h.size));
        rest.remove_prefix(h.size);
        if (h.type == b::event::format_description)
        {
            REQUIRE(b::read_format(ev, d.fmt, d.error));
            continue;
        }
        std::string_view body;
        REQUIRE(b::body_of(ev, d.fmt, body, d.error));
        if (h.type == b::event::gtid)
        {
            std::string u;
            uint64_t s = 0;
            REQUIRE(b::read_gtid(body, u, s));
            d.gtids.push_back(u + ":" + std::to_string(s));
        }
        else if (h.type == b::event::mariadb_gtid)
        {
            b::mariadb_gtid_event g;
            REQUIRE(b::read_mariadb_gtid(body, g));
            d.gtids.push_back(std::to_string(g.domain) + "-" + std::to_string(h.server_id) + "-" + std::to_string(g.seq));
        }
        else if (h.type == b::event::query)
        {
            b::query q;
            REQUIRE(b::read_query(body, d.fmt, q));
            d.queries.emplace_back(q.text);
        }
        else if (h.type == b::event::annotate_rows || h.type == b::event::rows_query)
        {
            std::string_view t;
            REQUIRE(b::read_annotate(body, h.type, t));
            d.annotations.emplace_back(t);
        }
        else if (h.type == b::event::xid)
        {
            uint64_t x = 0;
            REQUIRE(b::read_xid(body, x));
            d.xids.push_back(x);
        }
        else if (h.type == b::event::table_map)
        {
            b::table t;
            REQUIRE(b::read_table_map(body, d.fmt, t, d.error));
            by_id[t.id] = t;
            d.tables.push_back(std::move(t));
        }
        else if (b::is_rows(h.type))
        {
            uint64_t id = 0;
            REQUIRE(b::rows_table_id(body, h.type, d.fmt, id));
            REQUIRE(by_id.count(id));
            b::rows r;
            REQUIRE(b::read_rows(body, h.type, d.fmt, by_id[id], r, d.error));
            d.rows.emplace_back(h.type, std::move(r));
        }
    }
    CHECK(rest.empty());
    return d;
}

// The value of the column named `name` in an image, by the table's column names.
std::string value(const b::table& t, const b::row_image& img, std::string_view name)
{
    for (size_t i = 0; i < t.columns.size(); ++i)
        if (t.columns[i].name == name)
            return img.values[i];
    return "<none>";
}

}   // namespace

TEST_CASE("a MySQL 8.4 binlog: every column of 28 types decoded as mysqlbinlog -vv reads it")
{
    const decoded d = decode(mysql84_hex);
    CHECK(d.fmt.server_version == "8.4.13");
    CHECK(d.fmt.crc32);
    REQUIRE(d.gtids.size() == 5);
    CHECK(d.gtids[2] == "b771013e-ec49-11f1-9536-f279a03205d4:6881");
    REQUIRE(d.rows.size() == 3);
    REQUIRE(!d.tables.empty());
    const b::table& t = d.tables.front();
    CHECK(t.schema == "app");
    CHECK(t.name == "ty");
    REQUIRE(t.columns.size() == 28);
    CHECK(t.columns[0].name == "id");
    CHECK(t.columns[0].key);
    CHECK(t.columns[0].is_unsigned);
    CHECK_FALSE(t.columns[1].is_unsigned);
    CHECK(t.columns[24].enum_values == std::vector<std::string>{"a", "bb", "ccc"});

    const auto& [ins_type, ins] = d.rows[0];
    CHECK(ins_type == b::event::write_rows);
    REQUIRE(ins.after.size() == 2);
    const b::row_image& r = ins.after[0];
    // Each as mysqlbinlog -vv printed it for the same file.
    CHECK(value(t, r, "id") == "1");
    CHECK(value(t, r, "ti") == "-5");
    CHECK(value(t, r, "si") == "65535");
    CHECK(value(t, r, "mi") == "-8388608");
    CHECK(value(t, r, "bi") == "-9223372036854775808");
    CHECK(value(t, r, "f") == "1.5");
    CHECK(value(t, r, "d") == "-2.25");
    CHECK(value(t, r, "dec1") == "\"-12345678.1234\"");
    CHECK(value(t, r, "dec2") == "\"12345678901234567890.0123456789\"");
    CHECK(value(t, r, "dt") == "\"2026-11-30 01:02:03.456789\"");
    CHECK(value(t, r, "dt0") == "\"1999-12-31 23:59:59\"");
    CHECK(value(t, r, "ts") == "\"2026-11-30T01:02:03.123Z\"");   // 1796000523.123
    CHECK(value(t, r, "t") == "\"-12:34:56.78\"");
    CHECK(value(t, r, "tn") == "\"838:59:59\"");
    CHECK(value(t, r, "dd") == "\"2026-11-30\"");
    CHECK(value(t, r, "y") == "2026");
    CHECK(value(t, r, "vc") == "\"h\xc3\xa9llo\"");
    CHECK(value(t, r, "vcl") == "\"" + std::string(300, 'z') + "\"");
    CHECK(value(t, r, "c") == "\"ab\"");
    CHECK(value(t, r, "b") == "\"AQID\"");
    CHECK(value(t, r, "vb") == "\"AP8=\"");
    CHECK(value(t, r, "tx") == "\"ttttt\"");
    CHECK(value(t, r, "bl") == "\"3q2+7w==\"");
    CHECK(value(t, r, "j") == "{\"a\":[1,2,{\"b\":null}],\"c\":\"x\",\"n\":3.5,\"t\":true}");
    CHECK(value(t, r, "e") == "\"bb\"");
    CHECK(value(t, r, "s") == "\"x,z\"");
    CHECK(value(t, r, "bt") == "true");
    CHECK(value(t, r, "bt9") == "\"AVU=\"");   // b'101010101'
    for (const std::string& v : ins.after[1].values)
        if (&v != &ins.after[1].values[0])
            CHECK(v == "null");

    const auto& [upd_type, upd] = d.rows[1];
    CHECK(upd_type == b::event::update_rows);
    REQUIRE(upd.before.size() == 1);
    REQUIRE(upd.after.size() == 1);
    CHECK(value(t, upd.before[0], "vc") == "\"h\xc3\xa9llo\"");
    CHECK(value(t, upd.after[0], "vc") == "\"new\"");
    CHECK(value(t, upd.after[0], "j") == "[1,\"two\",3.0]");
    const auto& [del_type, del] = d.rows[2];
    CHECK(del_type == b::event::delete_rows);
    REQUIRE(del.before.size() == 1);
    CHECK(value(t, del.before[0], "id") == "2");
    CHECK(d.xids.size() == 3);
}

TEST_CASE("a MariaDB 11.8 binlog: its GTIDs, ANNOTATE_ROWS, v1 rows events, JSON as text")
{
    const decoded d = decode(mariadb118_hex);
    CHECK(d.fmt.mariadb());
    REQUIRE(d.gtids.size() == 5);
    CHECK(d.gtids[2] == "0-7-3");
    REQUIRE(d.annotations.size() == 3);
    CHECK(d.annotations[1] == "UPDATE ty SET vc='new' WHERE id=1");
    REQUIRE(d.rows.size() == 3);
    CHECK(d.rows[0].first == b::event::write_rows_v1);
    const b::table& t = d.tables.front();
    const b::row_image& r = d.rows[0].second.after[0];
    CHECK(value(t, r, "bi") == "-9223372036854775808");
    CHECK(value(t, r, "ts") == "\"2026-11-30T00:02:03.123Z\"");   // 1795996923.123
    CHECK(value(t, r, "t") == "\"-12:34:56.78\"");
    CHECK(value(t, r, "j") == "\"{\\\"a\\\":[1,2]}\"");
    CHECK(value(t, r, "s") == "\"x,z\"");
    CHECK(d.rows[1].first == b::event::update_rows_v1);
    CHECK(value(t, d.rows[1].second.after[0], "vc") == "\"new\"");
}

TEST_CASE("a changed byte is caught by the checksum; a cut event, a forged length and a table of other width are refused")
{
    std::string data;
    REQUIRE(socketley::hex_decode(mysql84_hex, data));
    std::string_view rest = std::string_view(data).substr(4);
    b::header h;
    REQUIRE(b::read_header(rest, h));
    b::format f;
    std::string why;
    REQUIRE(b::read_format(rest.substr(0, h.size), f, why));
    std::string fde(rest.substr(0, h.size));
    fde[30] ^= 1;
    CHECK_FALSE(b::read_format(fde, f, why));
    REQUIRE(b::read_format(rest.substr(0, h.size), f, why));
    rest.remove_prefix(h.size);
    REQUIRE(b::read_header(rest, h));
    std::string ev(rest.substr(0, h.size));
    std::string_view body;
    REQUIRE(b::body_of(ev, f, body, why));
    ev[b::header_bytes] ^= 0x40;
    CHECK_FALSE(b::body_of(ev, f, body, why));
    CHECK_FALSE(b::read_header(rest.substr(0, 10), h));
    std::string forged(rest.substr(0, b::header_bytes));
    forged[9] = '\xff';
    CHECK_FALSE(b::read_header(forged, h));
    // A rows event read against a table of another width.
    b::table narrow;
    narrow.columns.resize(2);
    const std::string write("\x5d\0\0\0\0\0\x01\0\x02\0\x1c\xff\xff\xff\xff", 15);
    b::rows r;
    CHECK_FALSE(b::read_rows(write, b::event::write_rows, f, narrow, r, why));
}

TEST_CASE("the requests that start a stream: COM_BINLOG_DUMP_GTID with MySQL's encoded set, MariaDB's start")
{
    std::string set;
    REQUIRE(b::encode_gtid_set("b771013e-ec49-11f1-9536-f279a03205d4:1-6883", set));
    // n_sids, uuid, n_intervals, [1, 6884).
    CHECK(set.size() == 8 + 16 + 8 + 16);
    CHECK(socketley::hex_encode(set.substr(8, 16)) == "b771013eec4911f19536f279a03205d4");
    std::string p;
    b::build_dump_gtid(p, 99, set);
    CHECK(static_cast<uint8_t>(p[0]) == 0x1e);
    CHECK(p.size() == 1 + 2 + 4 + 4 + 8 + 4 + set.size());
    CHECK(b::mariadb_start("0-7-5,1-2-3'; DROP") == "SET @mariadb_slave_capability = 4, @master_binlog_checksum = "
                                                    "@@global.binlog_checksum, @slave_gtid_strict_mode = 0, "
                                                    "@slave_gtid_ignore_duplicates = 0, @slave_connect_state = "
                                                    "'0-7-5,1-2-3'");
}
