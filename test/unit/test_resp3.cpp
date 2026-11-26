#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/runtime/cache/resp3.h"

namespace
{
std::string conv(std::string_view in, std::string_view shape)
{
    const auto s = resp3::parse(shape);
    std::string out;
    if (!resp3::convert(in, s.get(), out)) return "<not RESP2>";
    return out;
}
}   // namespace

TEST_CASE("resp3: what is not reshaped is copied, its nulls made _")
{
    CHECK(conv("+OK\r\n", ".") == "+OK\r\n");
    CHECK(conv(":42\r\n", ".") == ":42\r\n");
    CHECK(conv("-ERR no\r\n", "m") == "-ERR no\r\n");
    CHECK(conv("$5\r\nhello\r\n", ".") == "$5\r\nhello\r\n");
    CHECK(conv("$-1\r\n", ".") == "_\r\n");
    CHECK(conv("*-1\r\n", ".") == "_\r\n");
    CHECK(conv("*3\r\n$1\r\na\r\n$-1\r\n:1\r\n", ".") == "*3\r\n$1\r\na\r\n_\r\n:1\r\n");
    // A bulk string holding CRLF is copied by its length, not cut at the CRLF.
    CHECK(conv("$4\r\na\r\nb\r\n", ".") == "$4\r\na\r\nb\r\n");
}

TEST_CASE("resp3: maps, sets, doubles and scored pairs")
{
    // HGETALL
    CHECK(conv("*4\r\n$1\r\nf\r\n$1\r\nv\r\n$1\r\ng\r\n$1\r\nw\r\n", "m") ==
          "%2\r\n$1\r\nf\r\n$1\r\nv\r\n$1\r\ng\r\n$1\r\nw\r\n");
    CHECK(conv("*0\r\n", "m") == "%0\r\n");
    // SMEMBERS
    CHECK(conv("*2\r\n$1\r\na\r\n$1\r\nb\r\n", "s") == "~2\r\n$1\r\na\r\n$1\r\nb\r\n");
    // ZSCORE, and its miss
    CHECK(conv("$3\r\n1.5\r\n", "d") == ",1.5\r\n");
    CHECK(conv("$3\r\ninf\r\n", "d") == ",inf\r\n");
    CHECK(conv("$-1\r\n", "d") == "_\r\n");
    // ZRANGE WITHSCORES
    CHECK(conv("*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$3\r\n2.5\r\n", "p") ==
          "*2\r\n*2\r\n$1\r\na\r\n,1\r\n*2\r\n$1\r\nb\r\n,2.5\r\n");
    // ZMSCORE: an array of doubles, a miss among them
    CHECK(conv("*2\r\n$1\r\n1\r\n$-1\r\n", "a(d)") == "*2\r\n,1\r\n_\r\n");
    // An odd count cannot be a map.
    CHECK(conv("*1\r\n$1\r\na\r\n", "m") == "<not RESP2>");
}

TEST_CASE("resp3: named fields and nesting, as XINFO's")
{
    // XINFO GROUPS: an array of maps.
    CHECK(conv("*1\r\n*4\r\n$4\r\nname\r\n$1\r\ng\r\n$3\r\nlag\r\n$-1\r\n", "a(m)") ==
          "*1\r\n%2\r\n$4\r\nname\r\n$1\r\ng\r\n$3\r\nlag\r\n_\r\n");
    // A map whose one named field is itself an array of maps; another field is left as it is.
    CHECK(conv("*4\r\n$6\r\nlength\r\n:1\r\n$6\r\ngroups\r\n*1\r\n*2\r\n$4\r\nname\r\n$1\r\ng\r\n",
               "{groups:a(m)}") ==
          "%2\r\n$6\r\nlength\r\n:1\r\n$6\r\ngroups\r\n*1\r\n%1\r\n$4\r\nname\r\n$1\r\ng\r\n");
    // m(X): every value of a map reshaped.
    CHECK(conv("*2\r\n$1\r\nk\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n", "m(s)") ==
          "%1\r\n$1\r\nk\r\n~2\r\n$1\r\na\r\n$1\r\nb\r\n");
}

TEST_CASE("resp3: pipelined replies, the first reshaped, and what is not whole refused")
{
    CHECK(conv("*2\r\n$1\r\na\r\n$1\r\nb\r\n+OK\r\n$-1\r\n", "m") == "%1\r\n$1\r\na\r\n$1\r\nb\r\n+OK\r\n_\r\n");
    std::string out = "kept";
    const auto s = resp3::parse("m");
    CHECK_FALSE(resp3::convert("*2\r\n$1\r\na\r\n", s.get(), out));
    CHECK(out == "kept");
    CHECK_FALSE(resp3::convert("$9\r\nshort\r\n", s.get(), out));
    CHECK(out == "kept");
}

TEST_CASE("resp3: verbatim text, keyed maps and arrays by position")
{
    // INFO
    CHECK(conv("$10\r\n# Server\r\n\r\n", "v") == "=14\r\ntxt:# Server\r\n\r\n");
    // XREAD: [key, entries] pairs made a map of key to entries.
    CHECK(conv("*1\r\n*2\r\n$1\r\nx\r\n*0\r\n", "k") == "%1\r\n$1\r\nx\r\n*0\r\n");
    CHECK(conv("*1\r\n*3\r\n$1\r\nx\r\n*0\r\n:1\r\n", "k") == "<not RESP2>");
    // ZPOPMIN without a count: [member, double].
    CHECK(conv("*2\r\n$1\r\na\r\n$1\r\n1\r\n", "[.,d]") == "*2\r\n$1\r\na\r\n,1\r\n");
    // COMMAND INFO: each command's third element, its flags, a set; positions past the shape as they are.
    CHECK(conv("*1\r\n*4\r\n$3\r\nget\r\n:2\r\n*1\r\n+fast\r\n:1\r\n", "a([.,.,s])") ==
          "*1\r\n*4\r\n$3\r\nget\r\n:2\r\n~1\r\n+fast\r\n:1\r\n");
}

TEST_CASE("resp3: a reply already RESP3 passes again unchanged")
{
    const std::string once = conv("*2\r\n$1\r\nf\r\n$-1\r\n", "m");
    CHECK(once == "%1\r\n$1\r\nf\r\n_\r\n");
    CHECK(conv(once, ".") == once);
    CHECK(conv("*2\r\n~1\r\n$1\r\na\r\n,1.5\r\n", ".") == "*2\r\n~1\r\n$1\r\na\r\n,1.5\r\n");
    CHECK(conv("=7\r\ntxt:abc\r\n", ".") == "=7\r\ntxt:abc\r\n");
}

TEST_CASE("resp3: the replies RESP3 leaves as they are are known without a read")
{
    CHECK(resp3::unchanged("+OK\r\n"));
    CHECK(resp3::unchanged(":42\r\n"));
    CHECK(resp3::unchanged("-ERR x\r\n"));
    CHECK(resp3::unchanged("$3\r\nabc\r\n"));
    CHECK(resp3::unchanged("$4\r\na\r\nb\r\n"));       // CRLF inside, read by the length
    CHECK_FALSE(resp3::unchanged("$-1\r\n"));              // a null becomes _
    CHECK_FALSE(resp3::unchanged("*1\r\n$1\r\na\r\n"));   // an array is read for its elements
    CHECK_FALSE(resp3::unchanged("+OK\r\n+OK\r\n"));        // two replies
    CHECK_FALSE(resp3::unchanged("$3\r\nabc\r\n:1\r\n"));
}
