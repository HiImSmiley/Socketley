#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <string_view>

#include "shared/sql/pg_wire.h"
#include "shared/util/byte_codec.h"

namespace pg = socketley::sql::pg;
using namespace std::string_literals;

namespace
{

std::string be32(uint32_t v)
{
    std::string s;
    socketley::bytes::append_be32(s, v);
    return s;
}

// A startup-phase packet of `code` with `rest` after it, its length counting itself.
std::string packet(uint32_t code, std::string_view rest = {})
{
    return be32(static_cast<uint32_t>(8 + rest.size())) + be32(code) + std::string(rest);
}

// A typed message of `type` around `body`.
std::string msg(char type, std::string_view body)
{
    return std::string(1, type) + be32(static_cast<uint32_t>(4 + body.size())) + std::string(body);
}

// The body of the one whole message `m`, checking that its head says exactly its size.
std::string_view body(std::string_view m)
{
    const auto h = pg::peek(m);
    REQUIRE(h);
    REQUIRE(h->total() == m.size());
    return m.substr(pg::head_size);
}

}   // namespace

TEST_CASE("the first bytes of a connection say which packet it opens with")
{
    CHECK(pg::classify("") == pg::first_packet::need_more);
    CHECK(pg::classify("\x16\x03\x01"s) == pg::first_packet::direct_tls);
    CHECK(pg::classify("\0\0\0\x08\x04\xd2"s) == pg::first_packet::need_more);
    CHECK(pg::classify(packet(pg::ssl_request_code)) == pg::first_packet::ssl_request);
    CHECK(pg::classify(be32(9) + be32(pg::ssl_request_code)) == pg::first_packet::bad);
    CHECK(pg::classify(packet(pg::gssenc_request_code)) == pg::first_packet::gssenc_request);
    CHECK(pg::classify(packet(pg::cancel_request_code, be32(7) + "abcd")) == pg::first_packet::cancel);
    CHECK(pg::classify(be32(12 + 256) + be32(pg::cancel_request_code)) == pg::first_packet::cancel);
    CHECK(pg::classify(be32(12 + 257) + be32(pg::cancel_request_code)) == pg::first_packet::bad);
    CHECK(pg::classify(be32(15) + be32(pg::cancel_request_code)) == pg::first_packet::bad);
    CHECK(pg::classify(packet(pg::version_3_0)) == pg::first_packet::startup);
    CHECK(pg::classify(packet(pg::version_3_2)) == pg::first_packet::startup);
    // Protocol 2 is long gone; a length under 8 or over Postgres' bound is no packet.
    CHECK(pg::classify(packet(2u << 16)) == pg::first_packet::bad);
    CHECK(pg::classify(be32(7) + be32(pg::version_3_0)) == pg::first_packet::bad);
    CHECK(pg::classify(be32(10001) + be32(pg::version_3_0)) == pg::first_packet::bad);
    CHECK(pg::classify(be32(10000) + be32(pg::version_3_0)) == pg::first_packet::startup);
    CHECK(pg::startup_length("\0\0\0"s) == 0);
    CHECK(pg::startup_length(be32(42)) == 42);
}

TEST_CASE("a startup packet's parameters are read as sent, and a malformed one is refused")
{
    const pg::kv params[] = {{"user", "alice"}, {"database", "app"}, {"application_name", "psql"}, {"_pq_.x", "1"}};
    std::string p;
    pg::build_startup(p, pg::version_3_2, params, 4);
    CHECK(pg::classify(p) == pg::first_packet::startup);
    CHECK(pg::startup_length(p) == p.size());
    pg::startup_view v;
    std::string why;
    REQUIRE(pg::read_startup(p, v, why));
    CHECK(v.version == pg::version_3_2);
    CHECK(v.count == 4);
    CHECK(v.get("user") == "alice");
    CHECK(v.get("database") == "app");
    CHECK(v.get("application_name") == "psql");
    CHECK(v.get("_pq_.x") == "1");
    CHECK(v.get("options").empty());

    // The terminator missing, or not the last byte.
    std::string cut = p.substr(0, p.size() - 1);
    socketley::bytes::store_be32(cut.data(), static_cast<uint32_t>(cut.size()));
    CHECK_FALSE(pg::read_startup(cut, v, why));
    std::string extra = p + "x"s;
    socketley::bytes::store_be32(extra.data(), static_cast<uint32_t>(extra.size()));
    CHECK_FALSE(pg::read_startup(extra, v, why));
    // A length that is not the packet's.
    CHECK_FALSE(pg::read_startup(p.substr(0, p.size() - 1), v, why));
    // A name without its value.
    CHECK_FALSE(pg::read_startup(packet(pg::version_3_0, "user\0"s), v, why));
    // More parameters than the view holds.
    std::string many;
    for (size_t i = 0; i <= pg::max_startup_params; ++i)
        many += "k" + std::to_string(i) + "\0v\0"s;
    CHECK_FALSE(pg::read_startup(packet(pg::version_3_0, many + "\0"s), v, why));
    CHECK(why.find("too many") != std::string::npos);
    std::string fits;
    for (size_t i = 0; i < pg::max_startup_params; ++i)
        fits += "k" + std::to_string(i) + "\0v\0"s;
    CHECK(pg::read_startup(packet(pg::version_3_0, fits + "\0"s), v, why));
    CHECK(v.count == pg::max_startup_params);
    // Over Postgres' bound.
    CHECK_FALSE(pg::read_startup(packet(pg::version_3_0, std::string(10000 - 8 + 1, 'a')), v, why));
}

TEST_CASE("a CancelRequest carries a 4-byte key under 3.0 and up to 256 bytes under 3.2")
{
    pg::cancel_view c;
    std::string p;
    pg::build_cancel(p, 77, "abcd");
    CHECK(pg::classify(p) == pg::first_packet::cancel);
    REQUIRE(pg::read_cancel(p, c));
    CHECK(c.pid == 77);
    CHECK(c.secret == "abcd");
    p.clear();
    pg::build_cancel(p, 78, std::string(32, 's'));
    REQUIRE(pg::read_cancel(p, c));
    CHECK(c.secret.size() == 32);
    CHECK(pg::read_cancel(packet(pg::cancel_request_code, be32(1) + std::string(256, 'x')), c));
    CHECK_FALSE(pg::read_cancel(packet(pg::cancel_request_code, be32(1) + std::string(257, 'x')), c));
    CHECK_FALSE(pg::read_cancel(packet(pg::cancel_request_code, be32(1) + "abc"), c));
    CHECK_FALSE(pg::read_cancel(packet(pg::version_3_0, be32(1) + "abcd"), c));
}

TEST_CASE("a head needs five bytes, and its length counts itself")
{
    CHECK_FALSE(pg::peek("Q\0\0\0"s));
    const auto h = pg::peek("Q\0\0\0\x05x"s);
    REQUIRE(h);
    CHECK(h->type == 'Q');
    CHECK(h->len == 5);
    CHECK(h->total() == 6);
    // A length below four is handed over for the caller to refuse.
    const auto bad = pg::peek("Q\0\0\0\x03"s);
    REQUIRE(bad);
    CHECK(bad->len < 4);
}

TEST_CASE("Parse, Bind, Describe, Close and Execute are read as sent and built back")
{
    socketley::arena a;
    const std::string types = be32(23) + be32(25);
    const std::string_view parse = pg::build_parse(a, "s1", "SELECT $1, $2", types, 2);
    pg::parse_view pv;
    REQUIRE(pg::read_parse(body(parse), pv));
    CHECK(pv.name == "s1");
    CHECK(pv.query == "SELECT $1, $2");
    CHECK(pv.param_count == 2);
    CHECK(pv.param_types == types);
    // Unnamed and empty, which a builder must take too.
    const std::string_view empty = pg::build_parse(a, "", "", {}, 0);
    REQUIRE(pg::read_parse(body(empty), pv));
    CHECK(pv.name.empty());
    CHECK(pv.query.empty());
    // Types that are not param_count * 4 bytes, and a query without its nul.
    CHECK_FALSE(pg::read_parse("s1\0SELECT 1\0\0\x01\0\0\0"s, pv));
    CHECK_FALSE(pg::read_parse("s1\0SELECT 1\0\0\0x"s, pv));
    CHECK_FALSE(pg::read_parse("s1\0SELECT 1"s, pv));

    // A client's Bind, renamed: the new head and the rest as it came make one message.
    const std::string client = "portal\0s1\0"s + "\0\x01" + "\0\x01" + be32(1) + "7" + "\0\0"s;
    pg::bind_view bv;
    REQUIRE(pg::read_bind(client, bv));
    CHECK(bv.portal == "portal");
    CHECK(bv.statement == "s1");
    const std::string_view rest = std::string_view(client).substr(bv.rest_at);
    const std::string_view head = pg::build_bind_head(a, "portal", "sk_0123456789abcdef", rest.size());
    const std::string renamed = std::string(head) + std::string(rest);
    REQUIRE(pg::read_bind(body(renamed), bv));
    CHECK(bv.statement == "sk_0123456789abcdef");
    CHECK(std::string_view(renamed).substr(pg::head_size + bv.rest_at) == rest);
    CHECK_FALSE(pg::read_bind("portal\0s1"s, bv));

    pg::target_view t;
    REQUIRE(pg::read_describe(body(pg::build_describe(a, 'S', "sk_1")), t));
    CHECK(t.kind == 'S');
    CHECK(t.name == "sk_1");
    REQUIRE(pg::read_close(body(pg::build_close(a, 'P', "")), t));
    CHECK(t.kind == 'P');
    CHECK(t.name.empty());
    CHECK_FALSE(pg::read_close("Xname\0"s, t));
    CHECK_FALSE(pg::read_close("Sname\0x"s, t));
    CHECK_FALSE(pg::read_close("", t));

    std::string_view portal;
    uint32_t max_rows = 0;
    const std::string exec = "p\0"s + be32(100);
    REQUIRE(pg::read_execute(exec, portal, max_rows));
    CHECK(portal == "p");
    CHECK(max_rows == 100);
    CHECK_FALSE(pg::read_execute("p\0\0\0"s, portal, max_rows));

    std::string_view text;
    REQUIRE(pg::read_query(body(pg::build_query(a, "SELECT 1")), text));
    CHECK(text == "SELECT 1");
    CHECK_FALSE(pg::read_query("SELECT 1"s, text));
    CHECK_FALSE(pg::read_query("SELECT 1\0x"s, text));
    CHECK(body(pg::build_sync(a)).empty());
}

TEST_CASE("the server's messages are read field by field, and a broken one is refused")
{
    char status = 0;
    CHECK(pg::read_ready("I", status));
    CHECK(status == 'I');
    CHECK(pg::read_ready("T", status));
    CHECK(pg::read_ready("E", status));
    CHECK_FALSE(pg::read_ready("X", status));
    CHECK_FALSE(pg::read_ready("II", status));
    CHECK_FALSE(pg::read_ready("", status));

    std::string e;
    pg::build_error(e, "FATAL", "28P01", "password authentication failed", "for user alice");
    pg::error_view ev;
    REQUIRE(pg::read_error(body(e), ev));
    CHECK(ev.severity == "FATAL");
    CHECK(ev.severity_v == "FATAL");
    CHECK(ev.sqlstate == "28P01");
    CHECK(ev.message == "password authentication failed");
    CHECK(ev.detail == "for user alice");
    const std::string where = "Wwhere\0Xunknown\0\0"s;
    CHECK(pg::read_error(where, ev));
    CHECK(ev.where == "where");
    CHECK_FALSE(pg::read_error("SERROR\0"s, ev));
    CHECK_FALSE(pg::read_error("SERROR"s, ev));
    CHECK_FALSE(pg::read_error("\0x"s, ev));

    std::string_view n, v;
    const std::string ps = "TimeZone\0UTC\0"s;
    CHECK(pg::read_param_status(ps, n, v));
    CHECK(n == "TimeZone");
    CHECK(v == "UTC");
    CHECK_FALSE(pg::read_param_status("TimeZone\0UTC"s, n, v));

    uint32_t pid = 0;
    std::string_view secret;
    CHECK(pg::read_backend_key(be32(9) + "abcd", pid, secret));
    CHECK(pid == 9);
    CHECK(pg::read_backend_key(be32(9) + std::string(256, 'k'), pid, secret));
    CHECK_FALSE(pg::read_backend_key(be32(9) + std::string(257, 'k'), pid, secret));
    CHECK_FALSE(pg::read_backend_key(be32(9) + "abc", pid, secret));

    std::string_view tag;
    uint64_t rows = 99;
    CHECK(pg::read_command_complete("SELECT 5\0"s, tag, rows));
    CHECK(rows == 5);
    CHECK(pg::read_command_complete("INSERT 0 7\0"s, tag, rows));
    CHECK(rows == 7);
    CHECK(pg::read_command_complete("BEGIN\0"s, tag, rows));
    CHECK(rows == 0);
    CHECK(pg::read_command_complete("SELECT \0"s, tag, rows));
    CHECK(rows == 0);
    CHECK(pg::read_command_complete("SELECT 99999999999999999999999\0"s, tag, rows));
    CHECK(rows == 0);
    CHECK(pg::read_command_complete("COPY 18446744073709551609\0"s, tag, rows));
    CHECK(rows == 18446744073709551609ull);
    CHECK_FALSE(pg::read_command_complete("SELECT 5"s, tag, rows));

    std::string_view channel, payload;
    const std::string note = be32(4) + "jobs\0done\0"s;
    CHECK(pg::read_notification(note, pid, channel, payload));
    CHECK(channel == "jobs");
    CHECK(payload == "done");
    CHECK_FALSE(pg::read_notification(be32(4) + "jobs\0done"s, pid, channel, payload));

    uint32_t code = 0;
    std::string_view data;
    const std::string auth = be32(5) + "salt";
    CHECK(pg::read_auth(auth, code, data));
    CHECK(code == 5);
    CHECK(data == "salt");
    CHECK_FALSE(pg::read_auth("\0\0\0"s, code, data));
}

TEST_CASE("the builders write whole messages a reader takes back")
{
    std::string out;
    pg::build_ready(out, 'T');
    CHECK(out == msg('Z', "T"));
    out.clear();
    pg::build_auth_ok(out);
    CHECK(out == msg('R', be32(0)));
    out.clear();
    pg::build_auth_cleartext(out);
    CHECK(out == msg('R', be32(3)));
    out.clear();
    pg::build_auth_sasl(out, "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256");
    CHECK(out == msg('R', be32(10) + "SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0"s));
    out.clear();
    pg::build_auth_sasl(out, "SCRAM-SHA-256");
    CHECK(out == msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
    out.clear();
    pg::build_auth_sasl_continue(out, "r=x");
    CHECK(out == msg('R', be32(11) + "r=x"));
    out.clear();
    pg::build_auth_sasl_final(out, "v=y");
    CHECK(out == msg('R', be32(12) + "v=y"));
    out.clear();
    pg::build_param_status(out, "a", "b");
    CHECK(out == msg('S', "a\0b\0"s));
    out.clear();
    pg::build_backend_key(out, 5, "abcd");
    CHECK(out == msg('K', be32(5) + "abcd"));
    out.clear();
    pg::build_command_complete(out, "SELECT 1");
    CHECK(out == msg('C', "SELECT 1\0"s));
    out.clear();
    pg::build_empty_query(out);
    CHECK(out == msg('I', ""));
    out.clear();
    pg::build_negotiate_version(out, 2, "_pq_.a\0_pq_.b\0"s, 2);
    CHECK(out == msg('v', be32(2) + be32(2) + "_pq_.a\0_pq_.b\0"s));
    out.clear();
    pg::build_password(out, "pw");
    CHECK(out == msg('p', "pw\0"s));
    out.clear();
    pg::build_sasl_initial(out, "SCRAM-SHA-256", "n,,n=,r=x");
    CHECK(out == msg('p', "SCRAM-SHA-256\0"s + be32(9) + "n,,n=,r=x"));
    out.clear();
    pg::build_sasl_response(out, "c=biws");
    CHECK(out == msg('p', "c=biws"));
    out.clear();
    pg::build_terminate(out);
    CHECK(out == msg('X', ""));
    out.clear();
    pg::build_ssl_request(out);
    CHECK(pg::classify(out) == pg::first_packet::ssl_request);
    out.clear();
    pg::build_notice(out, "WARNING", "01000", "careful");
    pg::error_view ev;
    REQUIRE(pg::read_error(body(out), ev));
    CHECK(ev.severity == "WARNING");
    CHECK(ev.message == "careful");
    CHECK(out[0] == 'N');

    out.clear();
    const std::string_view names[] = {"name", "value"};
    pg::build_row_desc_text(out, names, 2);
    const std::string_view rd = body(out);
    CHECK(out[0] == 'T');
    CHECK(socketley::bytes::load_be16(rd.data()) == 2);
    CHECK(rd.size() == 2 + (4 + 1 + 18) + (5 + 1 + 18));
    out.clear();
    const std::string_view values[] = {"x", {}};
    const bool nulls[] = {false, true};
    pg::build_data_row(out, values, nulls, 2);
    CHECK(out == msg('D', "\0\x02"s + be32(1) + "x" + be32(0xffffffff)));
}
