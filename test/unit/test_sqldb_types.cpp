#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <map>
#include <string>

#include "runtime/sql/db_txn.h"
#include "runtime/sql/db_types.h"
#include "runtime/sql/db_uca900.h"

using namespace socketley::sql::db;

#include "sqldb_types_cases.inc"

namespace
{

// A type as the cases write it: int4, varchar(5), char, int4[] ...
type_ref type_named(std::string s)
{
    bool array = false;
    if (s.ends_with("[]"))
    {
        array = true;
        s.resize(s.size() - 2);
    }
    int32_t mod = -1;
    const size_t paren = s.find('(');
    if (paren != std::string::npos)
    {
        mod = std::stoi(s.substr(paren + 1)) + 4;
        s = s.substr(0, paren);
    }
    static const std::map<std::string, type_oid> names = {
        {"int2", types::int2}, {"int4", types::int4}, {"int8", types::int8}, {"float4", types::float4},
        {"float8", types::float8}, {"text", types::text}, {"varchar", types::varchar}, {"char", types::bpchar},
        {"bpchar", types::bpchar}, {"name", types::name}, {"bytea", types::bytea}, {"uuid", types::uuid},
        {"json", types::json}, {"jsonb", types::jsonb}, {"bool", types::bool_}, {"numeric", types::numeric}};
    type_ref t{names.at(s), mod};
    // char alone is char(1), as Postgres reads the type name.
    if (s == "char" && mod < 0)
        t.typmod = 5;
    if (array)
        t.oid = type_of(t.oid)->array;
    return t;
}

// The cast of a literal to `t` as Postgres runs it, then to text.
bool literal(type_ref t, std::string_view text, arena& a, datum& d, std::string& out, db_error& e)
{
    const type_info* info = type_of(t.oid);
    if (!from_text(t, text, a, d, e, nullptr, true))
        return false;
    std::string s;
    to_text(type_ref{t.oid, -1}, d, s);
    // bool's cast to text writes the word.
    if (t.oid == types::bool_)
        s = d.b ? "true" : "false";
    // bpchar to text drops the trailing blanks.
    if (t.oid == types::bpchar)
        while (!s.empty() && s.back() == ' ')
            s.pop_back();
    (void)info;
    out = s;
    return true;
}

std::string answer(const types_case& c)
{
    const type_ref t = type_named(c.type);
    arena a;
    datum x{}, y{};
    db_error e;
    std::string out;
    if (std::string(c.op) == "in")
        return literal(t, c.a, a, x, out, e) ? out : "ERROR " + e.sqlstate;
    std::string s1, s2;
    if (!literal(t, c.a, a, x, s1, e) || !literal(t, c.b, a, y, s2, e))
        return "ERROR " + e.sqlstate;
    return std::to_string(compare(t.oid, x, y));
}

}   // namespace

TEST_CASE("each type's input, output and order are Postgres'")
{
    std::map<std::string, std::pair<int, int>> by;
    int shown = 0;
    for (const types_case& c : types_cases)
    {
        const std::string got = answer(c);
        auto& n = by[std::string(c.op) + " " + c.type];
        ++n.first;
        if (got != c.want)
        {
            ++n.second;
            if (++shown <= 80)
            {
                const std::string line = std::string(c.op) + " " + c.type + " (" + c.a + " | " + c.b + "): " + got +
                                         "   Postgres: " + c.want;
                MESSAGE(line);
            }
        }
    }
    for (const auto& [op, n] : by)
    {
        INFO(op << ": " << n.second << " of " << n.first << " differ");
        CHECK(n.second == 0);
    }
}

TEST_CASE("a stored row reads back, columns picked and skipped, a short row's new columns NULL")
{
    const type_ref ts[] = {{types::int4, -1}, {types::text, -1}, {types::numeric, -1}, {types::bool_, -1},
                           {types::interval, -1}, {types::int4_array, -1}};
    arena a;
    datum v[6]{};
    bool n[6] = {false, false, false, true, false, false};
    db_error e;
    REQUIRE(from_text(ts[0], "42", a, v[0], e));
    REQUIRE(from_text(ts[1], "hello", a, v[1], e));
    REQUIRE(from_text(ts[2], "12.50", a, v[2], e));
    REQUIRE(from_text(ts[4], "1 day 02:00", a, v[4], e));
    REQUIRE(from_text(ts[5], "{1,NULL,3}", a, v[5], e));
    std::string row;
    encode_row(ts, v, n, row);
    const uint16_t want[] = {5, 1, 2, 3};
    datum out[4]{};
    bool nulls[4];
    arena b;
    REQUIRE(decode_row(ts, row, want, b, out, nulls));
    std::string s;
    to_text(ts[5], out[0], s);
    CHECK(s == "{1,NULL,3}");
    CHECK(out[1].s.view() == "hello");
    CHECK(out[2].num->text() == "12.50");
    CHECK(nulls[3]);
    // A row written before two columns were added has them NULL.
    const type_ref wider[] = {ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], {types::int8, -1}, {types::text, -1}};
    const uint16_t late[] = {6, 7, 0};
    datum o2[3]{};
    bool n2[3];
    REQUIRE(decode_row(wider, row, late, b, o2, n2));
    CHECK(n2[0]);
    CHECK(n2[1]);
    CHECK_FALSE(n2[2]);
    CHECK(o2[2].i32 == 42);
}

TEST_CASE("utf8mb4_0900_ai_ci: weights as MySQL's, and a LIKE prefix's upper bound above every string it begins")
{
    std::string k;
    uca900_key("aB_1\xc3\x86\xef\xac\x81", k);   // aB_1, Æ, the ligature fi
    CHECK(k == std::string("\x1c\x47\x1c\x60\x02\x0b\x1c\x3e\x1c\x47\x1c\xaa\x1c\xe5\x1d\x32", 16));
    CHECK(uca900_compare("_", "1") < 0);
    CHECK(uca900_compare("a:", "a9") < 0);
    CHECK(uca900_compare("a", "a ") < 0);
    const std::vector<std::string> v{"a9", "A9x", "a9\xc3\xa4", "a:", "ab", "a\xc3\xa4", "\xc3\x86", "ae", "aez", "af",
                                      "b", "Z", "\xce\xa9", "\xe4\xb8\x80", "\xea\xb0\x80"};
    for (const std::string& p : {std::string("a9"), std::string("a"), std::string("ae"), std::string("\xce\xa9"),
                                 std::string("A9x")})
    {
        std::string up, kp;
        REQUIRE(uca900_upper(p, up));
        uca900_key(p, kp);
        CHECK(uca900_compare(p, up) < 0);
        for (const std::string& s : v)
        {
            std::string ks;
            uca900_key(s, ks);
            INFO(p, " ", s);
            if (ks.compare(0, kp.size(), kp) == 0)
                CHECK(uca900_compare(s, up) < 0);
        }
    }
}

TEST_CASE("ci_compare orders as the ci_keys do, ASCII compared in place and the rest by its key")
{
    const std::vector<std::string> v{"", "a", "A", "ab", "aB", "Ab", "abc", "abd", "ABD", "b", "Z", "z", "[", "_", "`",
                                     "68487932199-96439406143", "68487932199-96439406144", "e", "é", "É", "ée", "ef",
                                     "e\xcc\x81", "e\xcc\x81x", "ex", "\xcc\x81", "a\xcc\x81", "ß", "ss", "SS", "sß",
                                     "straße", "STRASSE", "strasse", "Ω", "ω", "naïve", "NAIVE", "naive", "\xc3"};
    for (const type_oid t : {types::citext, types::text_ai_ci})
        for (const std::string& a : v)
            for (const std::string& b : v)
            {
                std::string x, y;
                const int c = ci_key(t, a, x).compare(ci_key(t, b, y));
                INFO(t, " ", a, " ", b);
                CHECK(ci_compare(t, a, b) == (c < 0 ? -1 : c > 0 ? 1 : 0));
            }
}
