// shared/sql/pg_format: Postgres' binary forms of the core types -- known bytes as Postgres 18 writes them, the round
// trip text -> binary -> text for each type, and the refusals of bytes that are no value.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <string_view>

#include "pg_test_engine.h"
#include "shared/sql/pg_format.h"

namespace pg = socketley::sql::pg;
using namespace std::string_literals;

namespace
{

std::string hex(std::string_view b)
{
    static const char* d = "0123456789abcdef";
    std::string o;
    for (const unsigned char c : b)
    {
        o += d[c >> 4];
        o += d[c & 15];
    }
    return o;
}

std::string bin(uint32_t oid, std::string_view text)
{
    std::string out;
    REQUIRE_MESSAGE(pg::text_to_binary(oid, text, out), "oid ", oid, " text ", text);
    return out;
}

std::string txt(uint32_t oid, std::string_view bytes)
{
    std::string out;
    REQUIRE_MESSAGE(pg::binary_to_text(oid, bytes, out), "oid ", oid);
    return out;
}

}   // namespace

TEST_CASE("known bytes, as Postgres 18 sends them")
{
    CHECK(hex(bin(23, "42")) == "0000002a");
    CHECK(hex(bin(21, "-7")) == "fff9");
    CHECK(hex(bin(20, "9007199254740993")) == "0020000000000001");
    CHECK(hex(bin(16, "t")) == "01");
    CHECK(hex(bin(16, "f")) == "00");
    CHECK(hex(bin(701, "-2.25")) == "c002000000000000");
    CHECK(hex(bin(700, "1.5")) == "3fc00000");
    // numeric 12.50: two digits of base 10000 (12, 5000), weight 0, positive, two decimals
    CHECK(hex(bin(1700, "12.50")) == "000200000000000200" "0c1388");
    CHECK(hex(bin(1700, "0")) == "0000000000000000");
    CHECK(hex(bin(1700, "NaN")) == "00000000c0000000");
    // date 2000-01-01 is day 0
    CHECK(hex(bin(1082, "2000-01-01")) == "00000000");
    CHECK(hex(bin(1082, "1999-12-31")) == "ffffffff");
    // timestamp 2000-01-01 00:00:01 is a microsecond count of 1e6
    CHECK(hex(bin(1114, "2000-01-01 00:00:01")) == "00000000000f4240");
    // 1 BC is a leap year, so 0001-01-01 BC lies 366 days before 0001-01-01 (-63082281600 s); its text had been refused
    CHECK(hex(bin(1114, "0001-01-01 00:00:00 BC")) == "ff1fc63d1bb12000");
    CHECK(hex(bin(1184, "0001-01-01 00:00:00+00 BC")) == "ff1fc63d1bb12000");
    // interval 1 year 2 mons 3 days 04:05:06.5: microseconds, days, months
    CHECK(hex(bin(1186, "1 year 2 mons 3 days 04:05:06.5")) == "000000036c9361a0" "00000003" "0000000e");
    CHECK(hex(bin(2950, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")) == "a0eebc999c0b4ef8bb6d6bb9bd380a11");
    CHECK(bin(25, "héllo") == "héllo");
    CHECK(hex(bin(17, "\\x00ff10")) == "00ff10");
    // jsonb is version 1 then the text
    CHECK(bin(3802, "{\"a\": 1}") == "\x01{\"a\": 1}"s);
    // int4[] {1,2,NULL}: one dimension, a NULL, element int4, three from 1, then each with its length
    CHECK(hex(bin(1007, "{1,2,NULL}")) ==
          "00000001" "00000001" "00000017" "00000003" "00000001" "00000004" "00000001" "00000004" "00000002" "ffffffff");
}

TEST_CASE("each type of the test row goes to binary and back to the same text")
{
    for (const auto& t : pg_test::types_row())
    {
        CAPTURE(t.name);
        const std::string b = bin(t.oid, t.value);
        CHECK(txt(t.oid, b) == t.value);
    }
}

TEST_CASE("text forms Postgres writes: infinities, BC dates, a time zone, negative intervals, escapes in arrays")
{
    const auto round = [](uint32_t oid, std::string_view v) { return txt(oid, bin(oid, v)); };
    CHECK(round(701, "Infinity") == "Infinity");
    CHECK(round(701, "-Infinity") == "-Infinity");
    CHECK(round(701, "NaN") == "NaN");
    CHECK(round(1700, "-0.001") == "-0.001");
    CHECK(round(1700, "123456789012345678901234567890.5") == "123456789012345678901234567890.5");
    CHECK(round(1082, "infinity") == "infinity");
    CHECK(round(1082, "0044-03-15 BC") == "0044-03-15 BC");
    CHECK(round(1184, "2026-11-30 12:45:07.5+00") == "2026-11-30 12:45:07.5+00");
    CHECK(round(1186, "-1 days -00:00:01") == "-1 days -00:00:01");
    CHECK(round(1186, "100:00:00") == "100:00:00");
    CHECK(round(1186, "-123456:07:08") == "-123456:07:08");
    CHECK(round(1083, "23:59:59.999999") == "23:59:59.999999");
    CHECK(round(1009, "{\"a b\",c,\"\",NULL,\"NULL\",\"x\\\\\\\"y\"}") == "{\"a b\",c,\"\",NULL,\"NULL\",\"x\\\\\\\"y\"}");
    CHECK(round(1007, "{{1,2},{3,4}}") == "{{1,2},{3,4}}");
    CHECK(round(1007, "{}") == "{}");
}

TEST_CASE("bytes that are no value of their type are refused, and so is a type this file does not know")
{
    std::string out = "kept";
    CHECK(!pg::binary_to_text(23, "abc", out));
    CHECK(!pg::binary_to_text(20, "1234567", out));
    CHECK(!pg::binary_to_text(16, "\x02", out));
    CHECK(!pg::binary_to_text(2950, "short", out));
    CHECK(!pg::binary_to_text(1700, "\x00\x01", out));
    CHECK(!pg::binary_to_text(3802, "\x02{}", out));
    // an array that says more elements than it holds
    CHECK(!pg::binary_to_text(1007, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x05\x00\x00\x00\x01"s,
                              out));
    CHECK(!pg::binary_to_text(600, "\x00", out));   // point: not one of the core types
    // a timetz whose zone lies 16 hours or more from UTC
    CHECK(!pg::binary_to_text(1266, "\x00\x00\x00\x00\x00\x00\x00\x00\x32\x70\x65\x88"s, out));
    CHECK(!pg::binary_to_text(1266, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xe1\x00"s, out));
    // a timestamp before 4714-11-24 BC, which Postgres' timestamp_recv refuses as out of range
    CHECK(!pg::binary_to_text(1114, "\xc2\x25\x00\x30\x50\x00\x00\x0e"s, out));
    CHECK(!pg::binary_to_text(1184, "\x7f\xff\xff\xff\x00\x00\x00\x00"s, out));
    // A refused text leaves what the binary output already held, as text_to_binary promises.
    out = "kept";
    CHECK(!pg::text_to_binary(23, "4x2", out));
    CHECK(!pg::text_to_binary(23, "99999999999", out));
    CHECK(!pg::text_to_binary(1082, "2026-13-40", out));
    CHECK(!pg::text_to_binary(1114, "294277-01-01 00:00:00", out));
    CHECK(!pg::text_to_binary(1114, "9999999-01-01", out));
    CHECK(!pg::text_to_binary(1114, "4714-11-23 23:59:59 BC", out));
    CHECK(!pg::text_to_binary(2950, "not-a-uuid", out));
    // an interval whose amounts or their sum leave int64 is out of range
    CHECK(!pg::text_to_binary(1186, "9e18 hours", out));
    CHECK(!pg::text_to_binary(1186, "5000000000000000 hours 5000000000000000 hours", out));
    CHECK(!pg::text_to_binary(1186, "999999:00 9223372036854 seconds", out));
    CHECK(out == "kept");
    // the interval of the least microsecond count, whose magnitude no int64 holds
    CHECK(pg::binary_to_text(1186, "\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"s, out));
    CHECK(out == "-2562047788:00:54.775808");
    // which Postgres writes and refuses to read, as it reads one microsecond less
    CHECK(!pg::text_to_binary(1186, "-2562047788:00:54.775808", out));
    CHECK(pg::text_to_binary(1186, "-2562047788:00:54.775807", out));
    CHECK(pg::text_to_binary(1186, "2562047788:00:54.775807", out));
    CHECK(!pg::text_to_binary(1186, "2562047788:00:54.775808", out));
    // the first and the last microsecond Postgres' timestamp holds are taken
    CHECK(pg::text_to_binary(1114, "4714-11-24 00:00:00 BC", out));
    CHECK(pg::text_to_binary(1184, "294276-12-31 23:59:59.999999+00", out));
}

TEST_CASE("array types and their elements")
{
    // bounds other than 1 survive both ways, written in front as array_out writes them
    std::string lb, lb_text;
    REQUIRE(pg::text_to_binary(1007, "[0:1]={1,2}", lb));
    CHECK(hex(lb).substr(24, 16) == "0000000200000000");
    CHECK(pg::binary_to_text(1007, lb, lb_text));
    CHECK(lb_text == "[0:1]={1,2}");
    lb.clear();
    REQUIRE(pg::text_to_binary(1007, "[1:2]={1,2}", lb));
    CHECK(pg::binary_to_text(1007, lb, lb_text));
    CHECK(lb_text == "{1,2}");
    CHECK(!pg::text_to_binary(1007, "[0:1]={1,2,3}", lb));
    CHECK(!pg::text_to_binary(1007, "[0:1]{1,2}", lb));
    // an int4[] whose header says its elements are name (19)
    CHECK(!pg::binary_to_text(1007, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x13\x00\x00\x00\x01\x00\x00\x00\x01"
                                    "\x00\x00\x00\x04\x00\x00\x00\x01"s,
                              lb_text));
    // one dimension of length 0 is the empty array, as array_recv reads it
    std::string empty;
    CHECK(pg::binary_to_text(1007, "\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x17\x00\x00\x00\x00\xff\xff\xff\xff"s,
                             empty));
    CHECK(empty == "{}");
    CHECK(pg::array_element(1007) == 23);
    CHECK(pg::array_element(1009) == 25);
    CHECK(pg::array_of(23) == 1007);
    CHECK(pg::array_of(25) == 1009);
    CHECK(pg::array_element(23) == 0);
}

TEST_CASE("an enum and an array of one: their binary form is their text, the array's header names the enum")
{
    std::string b;
    REQUIRE(pg::text_type_to_binary(0, "happy", b));
    CHECK(b == "happy");
    b.clear();
    REQUIRE(pg::text_type_to_binary(16390, "{sad,NULL,\"so so\"}", b));
    // one dimension, a NULL in it, element 16390; three elements from 1: 3 bytes, NULL, 5 bytes
    CHECK(b == "\0\0\0\1\0\0\0\1\0\0\x40\x06\0\0\0\3\0\0\0\1"
               "\0\0\0\3sad\xff\xff\xff\xff\0\0\0\5so so"s);
    std::string t;
    REQUIRE(pg::text_type_to_text(16390, b, t));
    CHECK(t == "{sad,NULL,\"so so\"}");
    CHECK_FALSE(pg::text_type_to_text(16391, b, t));
    REQUIRE(pg::text_type_to_text(0, "ok", t));
    CHECK(t == "ok");
    CHECK_FALSE(pg::text_to_binary(16390, "{sad}", b));
}
