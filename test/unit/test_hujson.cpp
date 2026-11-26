#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/json/hujson.h"

using namespace socketley::json;

namespace
{

std::string std_of(std::string_view in)
{
    std::string out;
    size_t at = 0;
    REQUIRE(standardize(in, out, at));
    return out;
}

}   // namespace

TEST_CASE("comments and trailing commas become blanks of their length, as tailscale/hujson's Standardize makes them")
{
    CHECK(std_of("{\"a\":1,}") == "{\"a\":1 }");
    CHECK(std_of("[1,2,]") == "[1,2 ]");
    CHECK(std_of("// c\n{}") == "    \n{}");
    CHECK(std_of("{/* x\ny */\"a\":1}") == "{    \n    \"a\":1}");
    CHECK(std_of("[1, // last\n]") == "[1  " + std::string(7, ' ') + "\n]");
    // What looks like a comment or a trailing comma inside a string stays.
    CHECK(std_of("{\"u\":\"http://x/,]\"}") == "{\"u\":\"http://x/,]\"}");
    CHECK(std_of("{\"q\":\"a\\\"//b\"}") == "{\"q\":\"a\\\"//b\"}");
    CHECK(std_of("{}").size() == 2);
}

TEST_CASE("a policy as people write it reads as the JSON it means")
{
    const std::string text = "{\n"
                             "  // who is who\n"
                             "  \"groups\": {\"group:family\": [\"alice@\", \"bob@\",],},\n"
                             "  /* the rules */\n"
                             "  \"acls\": [{\"action\": \"accept\", \"src\": [\"group:family\"], \"dst\": [\"tag:nas:443\"]},],\n"
                             "}\n";
    jvalue v;
    hujson_error err;
    REQUIRE_MESSAGE(read_hujson(text, v, err), err.text());
    const jvalue* g = member(v, "groups");
    REQUIRE(g);
    REQUIRE(member(*g, "group:family"));
    CHECK(member(*g, "group:family")->items.size() == 2);
    CHECK(member(v, "acls")->items.size() == 1);
}

TEST_CASE("an error says its line and column in the file as written")
{
    jvalue v;
    hujson_error err;
    CHECK_FALSE(read_hujson("{\n  // ok\n  \"a\": 1\n  \"b\": 2\n}", v, err));
    CHECK(err.line == 4);
    CHECK(err.column == 3);
    CHECK(err.text().starts_with("line 4, column 3: "));
    CHECK_FALSE(read_hujson("{\"a\": 1 /* never closed", v, err));
    CHECK(err.line == 1);
    CHECK(err.column == 9);
    CHECK(err.why == "a comment is never closed");
    // Strict past the comments: a name given twice, a leading comma.
    CHECK_FALSE(read_hujson("{\"a\":1, \"a\":2}", v, err));
    CHECK_FALSE(read_hujson("[,1]", v, err, json_policy{16, false, true, true}));
}

TEST_CASE("the strict reader says where it stopped")
{
    jvalue v;
    json_reader r("{\"a\": tru}");
    CHECK_FALSE(r.document(v));
    CHECK(r.error_at() == 6);
}
