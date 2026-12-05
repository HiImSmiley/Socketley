#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <string_view>
#include <vector>

#include "shared/sql/change_event.h"
#include "shared/sql/pg_logical.h"
#include "shared/sql/pg_repl.h"
#include "shared/sql/pg_types.h"
#include "shared/util/byte_codec.h"

namespace pg = socketley::sql::pg;
namespace sql = socketley::sql;
using namespace std::string_literals;

namespace
{

std::string be16(uint16_t v) { std::string s; socketley::bytes::append_be16(s, v); return s; }
std::string be32(uint32_t v) { std::string s; socketley::bytes::append_be32(s, v); return s; }
std::string be64(uint64_t v) { std::string s; socketley::bytes::append_be64(s, v); return s; }
std::string cstr(std::string_view s) { return std::string(s) + '\0'; }

// A TupleData of text values, "\x01" meaning NULL and "\x02" unchanged.
std::string tuple(std::initializer_list<std::string_view> vals)
{
    std::string t = be16(static_cast<uint16_t>(vals.size()));
    for (auto v : vals)
    {
        if (v == "\x01")
            t += 'n';
        else if (v == "\x02")
            t += 'u';
        else
            t += 't' + be32(static_cast<uint32_t>(v.size())) + std::string(v);
    }
    return t;
}

// Relation 16384 public.orders (id int8 key, status text, note text), replica identity default.
std::string relation_msg(std::string_view xid = {})
{
    return "R"s + std::string(xid) + be32(16384) + cstr("public") + cstr("orders") + "d" + be16(3) + "\x01" +
           cstr("id") + be32(pg::oid::int8) + be32(0xffffffff) + "\x00"s + cstr("status") + be32(pg::oid::text) +
           be32(0xffffffff) + "\x00"s + cstr("note") + be32(pg::oid::text) + be32(0xffffffff);
}

// Every message must be refused when cut at any byte before its end.
void every_cut_refused(std::string_view m)
{
    for (size_t n = 0; n < m.size(); ++n)
    {
        pg::logical_decoder fresh;
        pg::logical_msg out;
        std::string why;
        CHECK_MESSAGE(!fresh.read(m.substr(0, n), out, why), "a message cut at ", n, " of ", m.size(), " was taken");
    }
}

// What Postgres 18.7 sent through pgoutput (proto 4, messages on) for: an insert, an update of a column, an update of
// the key, a REPLICA IDENTITY FULL insert and delete, a delete, a message, a truncate, and an update leaving an
// out-of-line TOASTed column unchanged; the 12 KB insert before that last update is left out.
const char* const real_pgoutput[] = {
    "4200000000017b92b000030471dc7f9b13000002f6",
    "52000040007075626c6963006f7264657273006400030169640000000014ffffffff007374617475730000000019ffffffff006e6f74650000000019ffffffff",
    "49000040004e00037400000002343274000000036e65776e",
    "430000000000017b92b000000000017b92e000030471dc7f9b13",
    "4200000000017b933000030471dc7fad6d000002f7",
    "55000040004e0003740000000234327400000004706169646e",
    "430000000000017b933000000000017b936000030471dc7fad6d",
    "4200000000017b940000030471dc7fbf5c000002f8",
    "55000040004b0003740000000234326e6e4e0003740000000234337400000004706169646e",
    "430000000000017b940000000000017b943000030471dc7fbf5c",
    "4200000000017b947000030471dc7fd110000002f9",
    "52000040087075626c69630066756c6c5f74006600020169640000000017ffffffff01760000000019ffffffff",
    "49000040084e0002740000000131740000000161",
    "430000000000017b947000000000017b94a000030471dc7fd110",
    "4200000000017b94e800030471dc7fe31e000002fa",
    "44000040084f0002740000000131740000000161",
    "430000000000017b94e800000000017b951800030471dc7fe31e",
    "4200000000017b956000030471dc7ff50a000002fb",
    "44000040004b0003740000000234336e6e",
    "430000000000017b956000000000017b959000030471dc7ff50a",
    "4200000000017b95d800030471dc80062a000002fc",
    "4d0100000000017b95d8736f636b65746c6579000000000568656c6c6f",
    "430000000000017b95d800000000017b960800030471dc80062a",
    "4200000000017b9e6800030471dc801845000002fd",
    "52000040087075626c69630066756c6c5f74006600020169640000000017ffffffff01760000000019ffffffff",
    "54000000010000004008",
    "430000000000017b9e6800000000017b9f7800030471dc801845",
    "4200000000017bc68800030471dc802a6b000002fe",
    "430000000000017bc68800000000017bc6b800030471dc802a6b",
    "4200000000017bc75800030471dc803bf0000002ff",
    "55000040004e000374000000023530740000000573686f727475",
    "430000000000017bc75800000000017bc78800030471dc803bf0",
};

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

}   // namespace

TEST_CASE("pgoutput: begin, relation, insert, update, delete, commit as Postgres sends them")
{
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;

    const auto begin = "B"s + be64(0x16B3748) + be64(815000000000000) + be32(7712);
    REQUIRE(d.read(begin, m, why));
    CHECK(m.type == pg::logical::begin);
    CHECK(m.lsn == 0x16B3748);
    CHECK(m.ts == 815000000000000);
    CHECK(m.xid == 7712);

    REQUIRE(d.read(relation_msg(), m, why));
    CHECK(m.type == pg::logical::relation);
    const auto* rel = d.relation(16384);
    REQUIRE(rel);
    CHECK(rel->schema == "public");
    CHECK(rel->table == "orders");
    CHECK(rel->replica_identity == 'd');
    REQUIRE(rel->columns.size() == 3);
    CHECK(rel->columns[0].key);
    CHECK_FALSE(rel->columns[1].key);
    CHECK(rel->columns[0].type_oid == pg::oid::int8);
    CHECK(rel->columns[2].typmod == -1);

    const auto ins = "I"s + be32(16384) + "N" + tuple({"42", "new", "\x01"});
    REQUIRE(d.read(ins, m, why));
    CHECK(m.type == pg::logical::insert);
    CHECK(m.rel == 16384);
    REQUIRE(m.new_row.values.size() == 3);
    CHECK(m.new_row.values[0].bytes == "42");
    CHECK(m.new_row.values[2].k == pg::tuple_value::kind::null);

    const auto upd = "U"s + be32(16384) + "K" + tuple({"41", "\x01", "\x01"}) + "N" + tuple({"42", "paid", "\x02"});
    REQUIRE(d.read(upd, m, why));
    CHECK(m.old_kind == 'K');
    CHECK(m.old_row.values[0].bytes == "41");
    CHECK(m.new_row.values[1].bytes == "paid");
    CHECK(m.new_row.values[2].k == pg::tuple_value::kind::unchanged);

    const auto upd_plain = "U"s + be32(16384) + "N" + tuple({"42", "sent", "x"});
    REQUIRE(d.read(upd_plain, m, why));
    CHECK(m.old_kind == 0);
    CHECK(m.old_row.values.empty());

    const auto del = "D"s + be32(16384) + "O" + tuple({"42", "sent", "x"});
    REQUIRE(d.read(del, m, why));
    CHECK(m.type == pg::logical::remove);
    CHECK(m.old_kind == 'O');
    CHECK(m.old_row.values[1].bytes == "sent");

    const auto commit = "C"s + "\x00"s + be64(0x16B3748) + be64(0x16B3778) + be64(815000000000001);
    REQUIRE(d.read(commit, m, why));
    CHECK(m.type == pg::logical::commit);
    CHECK(m.end_lsn == 0x16B3778);

    for (const auto& msg : {begin, relation_msg(), ins, upd, upd_plain, del, commit})
        every_cut_refused(msg);
}

TEST_CASE("pgoutput: what Postgres 18 itself sent")
{
    pg::logical_decoder d;
    std::vector<std::string> bodies;
    for (const char* h : real_pgoutput)
        bodies.push_back(unhex(h));
    std::vector<pg::logical_msg> got(bodies.size());
    std::string why;
    for (size_t i = 0; i < bodies.size(); ++i)
        REQUIRE_MESSAGE(d.read(bodies[i], got[i], why), "message ", i, ": ", why);
    std::string kinds;
    for (const auto& m : got)
        kinds += static_cast<char>(m.type);
    CHECK(kinds == "BRICBUCBUCBRICBDCBDCBMCBRTCBCBUC");
    const auto* orders = d.relation(16384);
    const auto* full = d.relation(16392);
    REQUIRE(orders);
    REQUIRE(full);
    CHECK(orders->table == "orders");
    CHECK(orders->columns[0].key);
    CHECK_FALSE(orders->columns[1].key);
    CHECK(full->replica_identity == 'f');
    // Under REPLICA IDENTITY FULL every column is part of the key Postgres announces.
    CHECK(full->columns[0].key);
    CHECK(full->columns[1].key);
    // The update of the key carries the old key ('K'), the column untouched as NULL in it.
    const auto& key_upd = got[8];
    CHECK(key_upd.old_kind == 'K');
    CHECK(key_upd.old_row.values[0].bytes == "42");
    CHECK(key_upd.new_row.values[0].bytes == "43");
    // The delete of a REPLICA IDENTITY FULL row carries the whole old row ('O').
    CHECK(got[15].old_kind == 'O');
    CHECK(got[15].old_row.values[1].bytes == "a");
    CHECK(got[21].prefix == "socketley");
    CHECK(got[21].content == "hello");
    CHECK(got[25].rels.size() == 1);
    CHECK(got[25].rels[0] == 16392);
    // The last update leaves the out-of-line TOASTed note unchanged: 'u', not a value.
    const auto& toast = got[got.size() - 2];
    REQUIRE(toast.new_row.values.size() == 3);
    CHECK(toast.new_row.values[1].bytes == "short");
    CHECK(toast.new_row.values[2].k == pg::tuple_value::kind::unchanged);
    // Each commit's LSN is its begin's final LSN.
    for (size_t i = 0; i + 1 < got.size(); ++i)
        if (got[i].type == pg::logical::begin)
            for (size_t j = i + 1; j < got.size(); ++j)
                if (got[j].type == pg::logical::commit)
                {
                    CHECK(got[j].lsn == got[i].lsn);
                    break;
                }
}

TEST_CASE("pgoutput: truncate, message, origin, type")
{
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;
    REQUIRE(d.read("T"s + be32(2) + "\x01" + be32(16384) + be32(16390), m, why));
    REQUIRE(m.rels.size() == 2);
    CHECK(m.rels[1] == 16390);
    CHECK(m.flags == 1);
    CHECK_FALSE(d.read("T"s + be32(1000000) + "\x00"s + be32(1), m, why));

    // The views point into the message, so it lives in a variable while they are read.
    const auto mm = "M"s + "\x01" + be64(99) + cstr("socketley") + be32(5) + "hello";
    REQUIRE(d.read(mm, m, why));
    CHECK(m.prefix == "socketley");
    CHECK(m.content == "hello");
    CHECK_FALSE(d.read("M"s + "\x01" + be64(99) + cstr("socketley") + be32(6) + "hello", m, why));

    const auto om = "O"s + be64(5) + cstr("node_a");
    REQUIRE(d.read(om, m, why));
    CHECK(m.origin == "node_a");

    const auto ym = "Y"s + be32(70000) + cstr("public") + cstr("mood");
    REQUIRE(d.read(ym, m, why));
    CHECK(m.type_name == "mood");
}

TEST_CASE("pgoutput: a streamed transaction's row messages carry its xid between Stream Start and Stream Stop")
{
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;
    REQUIRE(d.read(relation_msg(), m, why));
    REQUIRE(d.read("S"s + be32(901) + "\x01", m, why));
    CHECK(m.first_segment);
    REQUIRE(d.read("I"s + be32(901) + be32(16384) + "N" + tuple({"7", "a", "b"}), m, why));
    CHECK(m.xid == 901);
    CHECK(m.rel == 16384);
    REQUIRE(d.read(relation_msg(be32(901)), m, why));
    REQUIRE(d.read("E"s, m, why));
    // Outside the stream the same insert has no xid in front, and reading one as if it had would misplace the relation.
    REQUIRE(d.read("I"s + be32(16384) + "N" + tuple({"8", "a", "b"}), m, why));
    CHECK(m.xid == 0);
    CHECK(m.rel == 16384);
    REQUIRE(d.read("c"s + be32(901) + "\x00"s + be64(10) + be64(20) + be64(30), m, why));
    CHECK(m.xid == 901);
    CHECK(m.end_lsn == 20);
    REQUIRE(d.read("A"s + be32(901) + be32(902), m, why));
    CHECK(m.sub_xid == 902);
    REQUIRE(d.read("A"s + be32(901) + be32(902) + be64(40) + be64(50), m, why));
    CHECK(m.lsn == 40);
    CHECK(m.ts == 50);

    // Protocol 1 has no streaming, so an xid never comes first.
    pg::logical_decoder v1(1);
    REQUIRE(v1.read("S"s + be32(1) + "\x01", m, why));
    REQUIRE(v1.read(relation_msg(), m, why));
    CHECK(v1.relation(16384));
}

TEST_CASE("pgoutput: two-phase messages")
{
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;
    const auto bm = "b"s + be64(1) + be64(2) + be64(3) + be32(77) + cstr("gid-1");
    REQUIRE(d.read(bm, m, why));
    CHECK(m.gid == "gid-1");
    CHECK(m.xid == 77);
    for (char t : {'P', 'K', 'p'})
    {
        const auto pm = std::string(1, t) + "\x00"s + be64(1) + be64(2) + be64(3) + be32(77) + cstr("gid-2");
        REQUIRE(d.read(pm, m, why));
        CHECK(m.gid == "gid-2");
    }
    const auto rm = "r"s + "\x00"s + be64(1) + be64(2) + be64(3) + be64(4) + be32(77) + cstr("gid-3");
    REQUIRE(d.read(rm, m, why));
    CHECK(m.ts == 3);
    CHECK(m.gid == "gid-3");
}

TEST_CASE("pgoutput: refusals")
{
    pg::logical_decoder d(4, 2);
    pg::logical_msg m;
    std::string why;
    CHECK_FALSE(d.read("", m, why));
    CHECK_FALSE(d.read("Z"s + be32(1), m, why));
    CHECK_FALSE(d.read("I"s + be32(1) + "X" + tuple({"1"}), m, why));
    CHECK_FALSE(d.read("I"s + be32(1) + "N" + be16(1) + "q", m, why));
    CHECK_FALSE(d.read("I"s + be32(1) + "N" + be16(2000), m, why));
    CHECK_FALSE(d.read("I"s + be32(1) + "N" + be16(1) + "t" + be32(100) + "short", m, why));
    CHECK_FALSE(d.read("D"s + be32(1) + "N" + tuple({"1"}), m, why));
    // Two relations kept; a third id is refused, the same id again is taken.
    auto rel = [](uint32_t id) {
        return "R"s + be32(id) + cstr("s") + cstr("t") + "d" + be16(1) + "\x01" + cstr("a") + be32(23) + be32(0);
    };
    REQUIRE(d.read(rel(1), m, why));
    REQUIRE(d.read(rel(2), m, why));
    CHECK_FALSE(d.read(rel(3), m, why));
    CHECK(d.read(rel(2), m, why));
    CHECK(d.relations() == 2);
    // The byte 0xF4 and the UTF-8 of U+00F4 read back as one key of a change line, so one relation cannot name both.
    pg::logical_decoder e;
    const auto two = [](std::string_view a, std::string_view b) {
        return "R"s + be32(7) + cstr("s") + cstr("t") + "d" + be16(2) + "\x01" + cstr(a) + be32(23) + be32(0) +
               "\x00"s + cstr(b) + be32(23) + be32(0);
    };
    CHECK_FALSE(e.read(two("\xf4", "\xc3\xb4"), m, why));
    CHECK(e.read(two("\xf4", "\xc3\xb5"), m, why));
}

TEST_CASE("replication: LSN text, XLogData, keepalive, standby status, commands")
{
    uint64_t l = 0;
    REQUIRE(pg::parse_lsn("16/B374D848", l));
    CHECK(l == 0x16B374D848ULL);
    CHECK(pg::format_lsn(l) == "16/B374D848");
    CHECK(pg::format_lsn(0) == "0/0");
    CHECK(pg::format_lsn(~0ULL) == "FFFFFFFF/FFFFFFFF");
    for (auto bad : {"", "/", "1/", "/1", "1/2/3", "g/1", "123456789/1", "1/123456789", " 1/2", "1/2 "})
        CHECK_MESSAGE(!pg::parse_lsn(bad, l), bad);

    pg::repl_msg r;
    const auto w = "w"s + be64(100) + be64(200) + be64(300) + "payload";
    REQUIRE(pg::read_repl(w, r));
    CHECK(r.wal_start == 100);
    CHECK(r.wal_end == 200);
    CHECK(r.clock == 300);
    CHECK(r.data == "payload");
    CHECK_FALSE(pg::read_repl(w.substr(0, 24), r));
    const auto k = "k"s + be64(500) + be64(600) + "\x01";
    REQUIRE(pg::read_repl(k, r));
    CHECK(r.wal_end == 500);
    CHECK(r.reply_now);
    CHECK_FALSE(pg::read_repl(k + "x", r));
    CHECK_FALSE(pg::read_repl("q", r));

    const auto st = pg::build_standby_status(1, 2, 3, 4, true);
    CHECK(st == "r"s + be64(1) + be64(2) + be64(3) + be64(4) + "\x01");

    pg::slot_spec s{.slot = "socketley_pg", .publications = {"socketley_pg", "we\"ird'"}};
    CHECK(pg::create_slot_command(s, true) == "CREATE_REPLICATION_SLOT \"socketley_pg\" LOGICAL pgoutput (SNAPSHOT 'export')");
    CHECK(pg::start_command(s, 0x16B3748) ==
          "START_REPLICATION SLOT \"socketley_pg\" LOGICAL 0/16B3748 (proto_version '4', publication_names "
          "'\"socketley_pg\",\"we\"\"ird''\"', streaming 'on', messages 'true')");
    s.failover = true;
    s.streaming = "off";
    s.proto_version = 1;
    CHECK(pg::create_slot_command(s, false).ends_with("(SNAPSHOT 'nothing', FAILOVER true)"));
    CHECK(pg::start_command(s, 0).find("streaming") == std::string::npos);
    s.two_phase = true;
    CHECK(pg::start_command(s, 0).find("two_phase") == std::string::npos);
    s.proto_version = 3;
    CHECK(pg::create_slot_command(s, false).ends_with("(SNAPSHOT 'nothing', TWO_PHASE true, FAILOVER true)"));
    CHECK(pg::start_command(s, 0).ends_with(", two_phase 'true')"));

    pg::system_id id;
    REQUIRE(pg::read_identify_system({"7412345678901234567", "1", "0/16B3748", "app"}, id));
    CHECK(id.timeline == 1);
    CHECK(id.xlogpos == 0x16B3748);
    CHECK_FALSE(pg::read_identify_system({"7", "x", "0/1"}, id));
    CHECK_FALSE(pg::read_identify_system({"7", "1", "nope"}, id));
}

TEST_CASE("types: text values as JSON")
{
    auto j = [](uint32_t o, std::string_view t) { std::string s; pg::to_json(o, t, s); return s; };
    CHECK(j(pg::oid::boolean, "t") == "true");
    CHECK(j(pg::oid::boolean, "f") == "false");
    CHECK(j(pg::oid::int8, "-9007199254740993") == "-9007199254740993");
    CHECK(j(pg::oid::int4, "12a") == "\"12a\"");
    CHECK(j(pg::oid::float8, "1.5e-07") == "1.5e-07");
    CHECK(j(pg::oid::float8, "NaN") == "\"NaN\"");
    CHECK(j(pg::oid::float4, "-Infinity") == "\"-Infinity\"");
    CHECK(j(pg::oid::numeric, "12.50") == "\"12.50\"");
    for (auto odd : {"00", "+1", "1.", ".5", "1e", "-", "", "1e+", "0x10", "1 "})
        CHECK_MESSAGE(j(pg::oid::float8, odd).front() == '"', odd);
    CHECK(j(pg::oid::int4, "-0") == "-0");
    CHECK(j(pg::oid::int4, "1.5") == "\"1.5\"");
    CHECK(j(pg::oid::float8, "-0.5E+3") == "-0.5E+3");
    CHECK(j(pg::oid::jsonb, "{\"a\": [1, 2]}") == "{\"a\": [1, 2]}");
    CHECK(j(pg::oid::jsonb, "") == "\"\"");
    CHECK(j(pg::oid::text, "a\"b\\c\nd") == "\"a\\\"b\\\\c\\nd\"");
    CHECK(j(pg::oid::bytea, "\\x00ff") == "\"\\\\x00ff\"");
    CHECK(pg::type_name(pg::oid::timestamptz) == "timestamptz");
    CHECK(pg::type_name(99999) == "oid:99999");
    CHECK(pg::connect_schema(pg::oid::int8).type == "int64");
    CHECK(pg::connect_schema(pg::oid::timestamp).name == "io.debezium.time.MicroTimestamp");
    CHECK(pg::connect_schema(pg::oid::numeric).name == "org.apache.kafka.connect.data.Decimal");
}

TEST_CASE("change_event: a pgoutput update written as its line and read back")
{
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;
    REQUIRE(d.read(relation_msg(), m, why));
    const auto upd = "U"s + be32(16384) + "K" + tuple({"41", "\x01", "\x01"}) + "N" + tuple({"42", "pa\"id", "\x02"});
    REQUIRE(d.read(upd, m, why));
    const auto rel = sql::relation_of(*d.relation(m.rel), "app");
    std::vector<sql::change_value> before, after;
    sql::values_of(m.old_row, before);
    sql::values_of(m.new_row, after);
    sql::change c;
    c.o = sql::change::op::update;
    c.pos = "0/16B3748";
    c.xid = 7712;
    c.ts_us = 1763372400123456;
    c.rel = &rel;
    c.before = before;
    c.after = after;
    c.with_columns = true;
    std::string line;
    sql::write_json(c, line);
    CHECK(line ==
          "{\"op\":\"u\",\"pos\":\"0/16B3748\",\"xid\":7712,\"ts\":1763372400123456,\"db\":\"app\",\"schema\":\"public\","
          "\"table\":\"orders\",\"key\":{\"id\":42},\"before\":{\"id\":41},\"after\":{\"id\":42,\"status\":\"pa\\\"id\"},"
          "\"unchanged\":[\"note\"],\"columns\":[{\"name\":\"id\",\"type\":\"int8\",\"oid\":20,\"key\":true},"
          "{\"name\":\"status\",\"type\":\"text\",\"oid\":25},{\"name\":\"note\",\"type\":\"text\",\"oid\":25}]}");

    sql::change_record r;
    REQUIRE_MESSAGE(sql::read_json(line, r, why), why);
    CHECK(r.o == sql::change::op::update);
    CHECK(r.pos == "0/16B3748");
    CHECK(r.xid == 7712);
    CHECK(r.ts_us == 1763372400123456);
    CHECK(r.table == "orders");
    CHECK(socketley::json::written(r.key) == "{\"id\":42}");
    CHECK(socketley::json::written(r.before) == "{\"id\":41}");
    CHECK(socketley::json::string_of(r.after, "status") == "pa\"id");
    REQUIRE(r.unchanged.size() == 1);
    CHECK(r.unchanged[0] == "note");
    REQUIRE(r.columns.size() == 3);
    CHECK(r.columns[0].key);
    CHECK(r.columns[0].type_oid == 20);

    // A delete under REPLICA IDENTITY FULL: before is the whole row and the key comes from it.
    const auto del = "D"s + be32(16384) + "O" + tuple({"42", "sent", "\x01"});
    REQUIRE(d.read(del, m, why));
    sql::values_of(m.old_row, before);
    sql::change dc{.o = sql::change::op::remove, .pos = "0/1", .xid = 1, .ts_us = 2, .rel = &rel, .before = before};
    line.clear();
    sql::write_json(dc, line);
    REQUIRE(sql::read_json(line, r, why));
    CHECK(socketley::json::written(r.key) == "{\"id\":42}");
    CHECK(socketley::json::written(r.before) == "{\"id\":42,\"status\":\"sent\",\"note\":null}");
    CHECK(r.after.k == socketley::json::jvalue::kind::null);
    CHECK(r.columns.empty());

    // Begin and commit lines carry no table.
    line.clear();
    sql::write_json({.o = sql::change::op::commit, .pos = "0/2", .xid = 3, .ts_us = 4}, line);
    CHECK(line == "{\"op\":\"C\",\"pos\":\"0/2\",\"xid\":3,\"ts\":4}");
    REQUIRE(sql::read_json(line, r, why));
}

TEST_CASE("change_event: any bytes a SQL_ASCII database sends still make a line a strict reader takes")
{
    using socketley::json::quote_bytes_into;
    auto q = [](std::string_view s) { std::string o; quote_bytes_into(o, s); return o; };
    CHECK(q("caf\xc3\xa9") == "\"caf\xc3\xa9\"");
    CHECK(q("caf\xe9") == "\"caf\\u00e9\"");
    CHECK(q("\xed\xa0\x80") == "\"\\u00ed\\u00a0\\u0080\"");
    CHECK(q("\xc0\xaf") == "\"\\u00c0\\u00af\"");
    CHECK(q("\xf4\x90\x80\x80") == "\"\\u00f4\\u0090\\u0080\\u0080\"");
    CHECK(q("\xf0\x9f\x98\x80 a\"\n") == "\"\xf0\x9f\x98\x80 a\\\"\\n\"");
    for (auto raw : {"\xff\xfe", "\xe2\x82", "a\x80" "b", "\xc3"})
    {
        socketley::json::jvalue v;
        const std::string doc = "{\"s\":" + q(raw) + "}";
        CHECK_MESSAGE(socketley::json::json_reader(doc).document(v), doc);
    }

    // A relation naming a column twice is refused: no table has one, and its line would name a member twice.
    pg::logical_decoder d;
    pg::logical_msg m;
    std::string why;
    const auto dup = "R"s + be32(1) + cstr("s") + cstr("t") + "d" + be16(2) + "\x01" + cstr("a") + be32(23) + be32(0) +
                     "\x00"s + cstr("a") + be32(25) + be32(0);
    CHECK_FALSE(d.read(dup, m, why));
}

TEST_CASE("change_event: refusals")
{
    sql::change_record r;
    std::string why;
    for (auto bad : {"", "[]", "{\"op\":\"x\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1}", "{\"op\":\"c\",\"xid\":1,\"ts\":1}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":-1,\"ts\":1,\"table\":\"t\"}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1.5,\"table\":\"t\"}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1,\"table\":\"t\",\"after\":[1]}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1,\"table\":\"t\",\"unchanged\":[1]}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1,\"table\":\"t\",\"columns\":[{\"name\":\"a\"}]}",
                     "{\"op\":\"c\",\"pos\":\"0/1\",\"xid\":1,\"ts\":1,\"table\":\"t\",\"op\":\"d\"}"})
        CHECK_MESSAGE(!sql::read_json(bad, r, why), bad);
}

TEST_CASE("change_event: a column named with the empty string reads back, a column without a name does not")
{
    sql::change_record r;
    std::string why;
    const std::string head = R"({"op":"c","pos":"0/0","xid":0,"ts":0,"db":"db","schema":"s","table":"t",)";
    CHECK_MESSAGE(sql::read_json(head + R"("after":{"":"1"},"columns":[{"name":"","type":"int4","oid":23}]})", r, why),
                  why);
    REQUIRE(r.columns.size() == 1);
    CHECK(r.columns[0].name.empty());
    CHECK_FALSE(sql::read_json(head + R"("after":{"":"1"},"columns":[{"type":"int4","oid":23}]})", r, why));
    const std::string empty_table = R"({"op":"c","pos":"0/0","xid":0,"ts":0,"db":"db","schema":"s","table":"",)";
    CHECK_MESSAGE(sql::read_json(empty_table + R"("after":{"a":"1"}})", r, why), why);
    CHECK_FALSE(sql::read_json(R"({"op":"c","pos":"0/0","xid":0,"ts":0,"db":"db","after":{"a":"1"}})", r, why));
}

TEST_CASE("logical_writer: every message the walsender sends reads back as Postgres' pgoutput bytes")
{
    using namespace std::string_view_literals;
    std::string out;
    pg::logical_writer w{out};
    using K = pg::tuple_value::kind;
    const pg::tuple_value row[] = {{K::text, "1"}, {K::null, {}}, {K::text, "a\0b"sv}};
    const pg::tuple_value key[] = {{K::text, "1"}, {K::null, {}}, {K::null, {}}};
    pg::relation_info r{16385, "public", "t", 'd', {{true, "id", 23, -1}, {false, "v", 25, -1}, {false, "w", 17, -1}}};
    pg::logical_decoder d(4);
    pg::logical_msg m;
    std::string why;

    w.begin(0x16B374D848ull, 777, 42);
    CHECK(out == "B" + be64(0x16B374D848ull) + be64(777) + be32(42));
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::begin && m.lsn == 0x16B374D848ull && m.ts == 777 && m.xid == 42));

    out.clear();
    w.relation(r);
    CHECK(out == "R" + be32(16385) + cstr("public") + cstr("t") + "d" + be16(3) + "\x01" + cstr("id") + be32(23) +
                     be32(0xffffffffu) + "\x00"s + cstr("v") + be32(25) + be32(0xffffffffu) + "\x00"s + cstr("w") +
                     be32(17) + be32(0xffffffffu));
    REQUIRE(d.read(out, m, why));
    REQUIRE(d.relation(16385));
    CHECK(d.relation(16385)->columns[0].key);

    out.clear();
    w.insert(16385, row);
    CHECK(out == "I" + be32(16385) + "N" + be16(3) + "t" + be32(1) + "1" + "n" + "t" + be32(3) + "a\0b"s);
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::insert && m.new_row.values.size() == 3 && m.new_row.values[2].bytes == "a\0b"sv));

    out.clear();
    w.update(16385, 'K', key, row);
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::update && m.old_kind == 'K' && m.old_row.values[0].bytes == "1"));
    out.clear();
    w.update(16385, 0, {}, row);
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::update && m.old_kind == 0 && m.new_row.values.size() == 3));

    out.clear();
    w.remove(16385, 'O', row);
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::remove && m.old_kind == 'O'));

    out.clear();
    const uint32_t rels[] = {16385, 16390};
    w.truncate(rels, true, true);
    CHECK(out == "T" + be32(2) + "\x03" + be32(16385) + be32(16390));
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::truncate && m.rels.size() == 2 && m.flags == 3));

    out.clear();
    w.message(true, 99, "app", "hello");
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::message && m.prefix == "app" && m.content == "hello" && m.lsn == 99));

    out.clear();
    w.commit(0x100, 0x180, 777);
    CHECK(out == "C" + "\x00"s + be64(0x100) + be64(0x180) + be64(777));
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::commit && m.lsn == 0x100 && m.end_lsn == 0x180));
}

TEST_CASE("logical_writer: a streamed transaction's blocks carry its xid, as Postgres' pgoutput sends them")
{
    using namespace std::string_view_literals;
    std::string out;
    using K = pg::tuple_value::kind;
    const pg::tuple_value row[] = {{K::text, "7"}};
    pg::relation_info r{16400, "public", "big", 'd', {{true, "id", 23, -1}}};
    pg::logical_decoder d(2);
    pg::logical_msg m;
    std::string why;

    pg::logical_writer{out}.stream_start(901, true);
    CHECK(out == "S" + be32(901) + "\x01");
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::stream_start && m.xid == 901 && m.first_segment));

    out.clear();
    pg::logical_writer w{out, 901};
    w.relation(r);
    CHECK(out.substr(0, 5) == "R" + be32(901));
    REQUIRE(d.read(out, m, why));
    CHECK(m.xid == 901);
    out.clear();
    w.insert(16400, row);
    CHECK(out == "I" + be32(901) + be32(16400) + "N" + be16(1) + "t" + be32(1) + "7");
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::insert && m.xid == 901 && m.new_row.values[0].bytes == "7"));

    out.clear();
    pg::logical_writer{out}.stream_stop();
    CHECK(out == "E");
    REQUIRE(d.read(out, m, why));
    out.clear();
    pg::logical_writer{out}.stream_start(901, false);
    REQUIRE(d.read(out, m, why));
    CHECK_FALSE(m.first_segment);

    out.clear();
    pg::logical_writer{out}.stream_commit(901, 0x2000, 0x2000, 555);
    CHECK(out == "c" + be32(901) + "\x00"s + be64(0x2000) + be64(0x2000) + be64(555));
    REQUIRE(d.read(out, m, why));
    CHECK((m.type == pg::logical::stream_commit && m.xid == 901 && m.lsn == 0x2000 && m.ts == 555));
}
