// The one JSON string writer and the strict reader's accessors every runtime, the daemon and the CLI now share: what
// goes in comes back the same bytes, and a byte JSON has no literal for is escaped rather than written raw or dropped.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdint>
#include <string>

#include "shared/json/json_doc.h"
#include "shared/json/json_escape.h"

using namespace socketley::json;

TEST_CASE("a string is quoted with its quote, backslash and control bytes escaped, the rest as it is")
{
    CHECK(quote("") == "\"\"");
    CHECK(quote("plain text") == "\"plain text\"");
    CHECK(quote("a\"b\\c") == "\"a\\\"b\\\\c\"");
    CHECK(quote("l1\nl2\r\tx") == "\"l1\\nl2\\r\\tx\"");
    CHECK(quote(std::string_view("\x01\x08\x0c\x1f", 4)) == "\"\\u0001\\u0008\\u000c\\u001f\"");
    CHECK(quote(std::string_view("nul\0in", 6)) == "\"nul\\u0000in\"");
    CHECK(quote("ünï \x7f") == "\"ünï \x7f\"");
    CHECK(escape("x\"y") == "x\\\"y");
    std::string out = "{\"k\":";
    quote_into(out, "v");
    CHECK(out == "{\"k\":\"v\"");
}

// Every byte value at every place in strings across several 16-byte blocks, against the escape written a byte at a
// time.
TEST_CASE("a string is escaped byte for byte alike wherever its special bytes fall")
{
    const auto by_byte = [](std::string_view s) {
        static constexpr char hex[] = "0123456789abcdef";
        std::string o;
        for (const char c : s)
        {
            const auto u = static_cast<unsigned char>(c);
            if (u == '"' || u == '\\') { o += '\\'; o += c; }
            else if (u == '\n') o += "\\n";
            else if (u == '\t') o += "\\t";
            else if (u == '\r') o += "\\r";
            else if (u < 0x20) { o += "\\u00"; o += hex[u >> 4]; o += hex[u & 15]; }
            else o += c;
        }
        return o;
    };
    uint32_t x = 777;
    const auto next = [&] { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x; };
    for (int round = 0; round < 20000; ++round)
    {
        std::string s(next() % 60, 'a');
        for (char& c : s)
            if (next() % 8 == 0)
                c = static_cast<char>(next() & 0xff);
        CHECK(escape(s) == by_byte(s));
    }
    for (int c = 0; c < 256; ++c)
        for (size_t at = 0; at < 40; ++at)
        {
            std::string s(40, 'x');
            s[at] = static_cast<char>(c);
            CHECK(escape(s) == by_byte(s));
        }
}

TEST_CASE("every byte comes back from the reader as it was written")
{
    std::string all;
    for (int c = 1; c < 128; ++c)
        all += static_cast<char>(c);
    all += "ü€";
    jvalue doc;
    REQUIRE(json_reader("{\"s\":" + quote(all) + "}").document(doc));
    CHECK(string_of(doc, "s") == all);
}

TEST_CASE("a member is found by name, and a string or a whole number read from it, a default for anything else")
{
    jvalue doc;
    REQUIRE(json_reader(R"({"name":"n1","port":8080,"neg":-3,"frac":1.5,"big":99999999999999999999,"str":"7",)"
                        R"("list":[{"name":"a"},{"name":"b"}],"nested":{"name":"inner"}})")
                .document(doc));
    CHECK(string_of(doc, "name") == "n1");
    CHECK(int_of(doc, "port") == 8080);
    CHECK(int_of(doc, "neg") == -3);
    CHECK(int_of(doc, "frac", -1) == -1);
    CHECK(int_of(doc, "big", -1) == -1);
    CHECK(int_of(doc, "str", -1) == -1);
    CHECK(string_of(doc, "port").empty());
    CHECK(int_of(doc, "missing", 42) == 42);
    CHECK_FALSE(member(doc, "missing"));
    // A member of a nested object is that object's, not its parent's.
    CHECK(string_of(*member(doc, "nested"), "name") == "inner");
    const jvalue* list = member(doc, "list");
    REQUIRE(list);
    REQUIRE(list->items.size() == 2);
    CHECK(string_of(list->items[1], "name") == "b");
    CHECK_FALSE(member(list->items[0], "nope"));
    CHECK_FALSE(member(*list, "name"));
}

// The reader builds each level in room it keeps between documents: what a refused one left there is never part of the
// next, and a document read inside nothing else's reading comes back whole.
TEST_CASE("a document read after a refused one holds only its own members and items")
{
    jvalue doc;
    CHECK_FALSE(json_reader(R"({"a":[1,2,{"b":1,"c":[4,5,)").document(doc));
    CHECK_FALSE(json_reader(R"({"p":{"q":1,"r":)").document(doc));
    REQUIRE(json_reader(R"({"x":[3],"y":{"z":true},"w":[[],[{}],[6,7,8]]})").document(doc));
    REQUIRE(doc.members.size() == 3);
    CHECK(doc.members[0].first == "x");
    CHECK(doc.members[1].first == "y");
    CHECK(doc.members[2].first == "w");
    const jvalue* x = member(doc, "x");
    REQUIRE(x);
    REQUIRE(x->items.size() == 1);
    CHECK(x->items[0].s == "3");
    const jvalue* y = member(doc, "y");
    REQUIRE(y);
    REQUIRE(y->members.size() == 1);
    CHECK(y->members[0].first == "z");
    const jvalue* w = member(doc, "w");
    REQUIRE(w);
    REQUIRE(w->items.size() == 3);
    CHECK(w->items[0].items.empty());
    REQUIRE(w->items[1].items.size() == 1);
    CHECK(w->items[1].items[0].members.empty());
    REQUIRE(w->items[2].items.size() == 3);
    CHECK(w->items[2].items[2].s == "8");
}

TEST_CASE("a name given twice is refused wherever the two fall, in a small object and a large one")
{
    for (int n : {2, 3, 8, 9, 20})
        for (int i = 0; i < n; ++i)
            for (int j = i + 1; j < n; ++j)
            {
                std::string d = "{";
                for (int k = 0; k < n; ++k)
                {
                    if (k)
                        d += ',';
                    d += "\"m" + std::to_string(k == j ? i : k) + "\":" + std::to_string(k);
                }
                d += '}';
                INFO(d);
                jvalue doc;
                CHECK_FALSE(json_reader(d).document(doc));
            }
    jvalue doc;
    std::string d = "{";
    for (int k = 0; k < 9; ++k)
        d += (k ? ",\"m" : "\"m") + std::to_string(k) + "\":0";
    d += '}';
    CHECK(json_reader(d).document(doc));
    CHECK(doc.members.size() == 9);
}
