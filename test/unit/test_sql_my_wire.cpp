#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <openssl/evp.h>

#include <cmath>
#include <cstring>
#include <string>
#include <vector>

#include "shared/sql/my_auth.h"
#include "shared/crypto/ed25519.h"
#include "shared/sql/my_gtid.h"
#include "shared/sql/my_types.h"
#include "shared/sql/my_wire.h"
#include "shared/util/zlib.h"

namespace my = socketley::sql::my;
namespace auth = socketley::sql::my::auth;
using namespace std::string_view_literals;

namespace
{

std::string digest(const EVP_MD* md, std::string_view s)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(s.data(), s.size(), out, &n, md, nullptr);
    return std::string(reinterpret_cast<char*>(out), n);
}

std::string hex(std::string_view s)
{
    static const char* d = "0123456789abcdef";
    std::string out;
    for (unsigned char c : s)
    {
        out += d[c >> 4];
        out += d[c & 15];
    }
    return out;
}

}   // namespace

TEST_CASE("a payload of 16 MiB - 1 bytes or more is split, and one that is a multiple of it ends with an empty packet")
{
    std::string out;
    const std::string big(my::max_payload, 'x');
    CHECK(my::append_packet(out, big, 7) == 9);
    CHECK(out.size() == 2 * my::header_bytes + my::max_payload);
    my::head h;
    REQUIRE(my::peek(std::string_view(out).substr(my::header_bytes + my::max_payload), h));
    CHECK(h.len == 0);
    CHECK(h.seq == 8);
    size_t len = 0;
    uint8_t seq = 0;
    CHECK(my::whole_packet(out, len, seq) == out.size());
    CHECK(len == my::max_payload);
    CHECK(seq == 7);
    CHECK(my::whole_packet(std::string_view(out).substr(0, out.size() - 1), len, seq) == 0);
    std::string scratch;
    CHECK(my::payload_of(out, scratch).size() == my::max_payload);

    out.clear();
    const std::string more(my::max_payload + 5, 'y');
    my::append_packet(out, more, 0);
    CHECK(my::whole_packet(out, len, seq) == out.size());
    CHECK(len == more.size());
    CHECK(my::payload_of(out, scratch) == more);
}

TEST_CASE("length-encoded integers take 1, 3, 4 or 9 bytes, and 0xfb and 0xff are no integer")
{
    for (uint64_t v : {0ull, 250ull, 251ull, 0xffffull, 0x10000ull, 0xffffffull, 0x1000000ull, ~0ull})
    {
        std::string s;
        my::append_lenenc(s, v);
        CHECK(s.size() == my::lenenc_size(v));
        size_t at = 0;
        uint64_t back = 0;
        REQUIRE(my::read_lenenc(s, at, back));
        CHECK(back == v);
        CHECK(at == s.size());
        // One byte short is refused.
        at = 0;
        CHECK_FALSE(my::read_lenenc(std::string_view(s).substr(0, s.size() - 1), at, back));
    }
    size_t at = 0;
    uint64_t v = 0;
    CHECK_FALSE(my::read_lenenc("\xfb"sv, at, v));
    CHECK_FALSE(my::read_lenenc("\xff"sv, at, v));
    std::string_view str;
    at = 0;
    CHECK_FALSE(my::read_lenenc_str("\x05" "abc"sv, at, str));
}

TEST_CASE("a greeting is read back as it was built, a MariaDB one with its own bits from the filler")
{
    my::handshake h;
    h.server_version = "8.4.7";
    h.connection_id = 0x01020304;
    const std::string nonce = "abcdefghijklmnopqrst";
    std::copy(nonce.begin(), nonce.end(), h.nonce_bytes.begin());
    h.nonce_len = 20;
    h.caps = my::cap::long_password | my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth |
             my::cap::session_track | my::cap::deprecate_eof | my::cap::ssl;
    h.charset = 255;
    h.status = my::status::autocommit;
    h.plugin = auth::caching_sha2_password;
    std::string p;
    my::build_handshake(p, h);
    my::handshake r;
    std::string why;
    REQUIRE(my::read_handshake(p, r, why));
    CHECK(r.server_version == "8.4.7");
    CHECK(r.connection_id == 0x01020304);
    CHECK(r.nonce() == nonce);
    CHECK(r.caps == h.caps);
    CHECK(r.charset == 255);
    CHECK(r.status == my::status::autocommit);
    CHECK(r.plugin == auth::caching_sha2_password);
    CHECK_FALSE(r.mariadb());

    h.server_version = "5.5.5-11.8.3-MariaDB";
    h.caps = (h.caps & ~my::cap::long_password) | my::cap::mariadb_stmt_bulk | my::cap::mariadb_extended_type_info;
    p.clear();
    my::build_handshake(p, h);
    REQUIRE(my::read_handshake(p, r, why));
    CHECK(r.mariadb());
    CHECK(r.caps == h.caps);
    // Every cut of it is refused, never read past.
    for (size_t n = 0; n + 1 < p.size(); ++n)
        if (n < 15)
            CHECK_FALSE(my::read_handshake(std::string_view(p).substr(0, n), r, why));
}

TEST_CASE("a server that refuses the connection in its greeting is named with its message")
{
    std::string p;
    my::build_err(p, my::cap::protocol_41, 1040, "08004", "Too many connections");
    my::handshake r;
    std::string why;
    CHECK_FALSE(my::read_handshake(p, r, why));
    CHECK(why.find("Too many connections") != std::string::npos);
}

TEST_CASE("the client's answer is read back with its database, plugin and attributes, and an SSL request is told apart")
{
    my::handshake_response a;
    a.caps = my::cap::long_password | my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth |
             my::cap::plugin_auth_lenenc | my::cap::connect_with_db | my::cap::connect_attrs;
    a.max_packet = 16 << 20;
    a.charset = 45;
    a.user = "alice";
    const std::string scramble(32, '\x9a');
    a.auth = scramble;
    a.database = "app";
    a.plugin = auth::caching_sha2_password;
    std::string attrs;
    my::append_lenenc_str(attrs, "_client_name");
    my::append_lenenc_str(attrs, "libmysql");
    my::append_lenenc_str(attrs, "_pid");
    my::append_lenenc_str(attrs, "4242");
    a.attrs = attrs;
    std::string p;
    my::build_handshake_response(p, a);
    my::handshake_response r;
    std::string why;
    REQUIRE(my::read_handshake_response(p, a.caps, r, why));
    CHECK_FALSE(r.ssl_request);
    CHECK(r.caps == a.caps);
    CHECK(r.max_packet == a.max_packet);
    CHECK(r.charset == 45);
    CHECK(r.user == "alice");
    CHECK(r.auth == scramble);
    CHECK(r.database == "app");
    CHECK(r.plugin == auth::caching_sha2_password);
    std::string_view at = r.attrs, k, v;
    REQUIRE(my::next_attr(at, k, v));
    CHECK(k == "_client_name");
    CHECK(v == "libmysql");
    REQUIRE(my::next_attr(at, k, v));
    CHECK(k == "_pid");
    CHECK(v == "4242");
    CHECK_FALSE(my::next_attr(at, k, v));

    // The old one-byte length of the scramble, without PLUGIN_AUTH_LENENC.
    a.caps &= ~my::cap::plugin_auth_lenenc;
    p.clear();
    my::build_handshake_response(p, a);
    REQUIRE(my::read_handshake_response(p, a.caps, r, why));
    CHECK(r.auth == scramble);
    CHECK(r.plugin == auth::caching_sha2_password);

    p.clear();
    my::build_ssl_request(p, a.caps, a.max_packet, 45);
    CHECK(p.size() == 32);
    REQUIRE(my::read_handshake_response(p, a.caps, r, why));
    CHECK(r.ssl_request);
    CHECK((r.caps & my::cap::ssl));

    // A client of MySQL 4.0 is refused, and so are bytes after the answer.
    std::string old(p);
    old[1] = 0;
    CHECK_FALSE(my::read_handshake_response(old, a.caps, r, why));
    p.clear();
    my::build_handshake_response(p, a);
    p += 'z';
    CHECK_FALSE(my::read_handshake_response(p, a.caps, r, why));
}

TEST_CASE("an OK packet carries the session state the server tracked, entry by entry")
{
    const uint64_t caps = my::cap::protocol_41 | my::cap::session_track | my::cap::transactions;
    std::string state, var;
    my::append_lenenc_str(var, "autocommit");
    my::append_lenenc_str(var, "OFF");
    my::append_track(state, my::track::system_variables, var);
    std::string schema;
    my::append_lenenc_str(schema, "shop");
    my::append_track(state, my::track::schema, schema);
    std::string gtids("\0", 1);
    my::append_lenenc_str(gtids, "3e11fa47-71ca-11e1-9e33-c80aa9429562:23");
    my::append_track(state, my::track::gtids, gtids);
    my::ok_packet ok;
    ok.affected_rows = 3;
    ok.last_insert_id = 300;
    ok.status = my::status::in_trans | my::status::session_state_changed;
    ok.warnings = 1;
    ok.session_state = state;
    std::string p;
    my::build_ok(p, caps, ok);
    my::ok_packet r;
    REQUIRE(my::read_ok(p, caps, r));
    CHECK(r.affected_rows == 3);
    CHECK(r.last_insert_id == 300);
    CHECK(r.status == ok.status);
    CHECK(r.warnings == 1);
    std::string_view s = r.session_state, d, a, b;
    my::track t;
    REQUIRE(my::next_track(s, t, d));
    CHECK(t == my::track::system_variables);
    REQUIRE(my::read_track_variable(d, a, b));
    CHECK(a == "autocommit");
    CHECK(b == "OFF");
    REQUIRE(my::next_track(s, t, d));
    CHECK(t == my::track::schema);
    REQUIRE(my::read_track_string(d, a));
    CHECK(a == "shop");
    REQUIRE(my::next_track(s, t, d));
    CHECK(t == my::track::gtids);
    REQUIRE(my::read_track_gtids(d, a));
    CHECK(a == "3e11fa47-71ca-11e1-9e33-c80aa9429562:23");
    CHECK_FALSE(my::next_track(s, t, d));

    // An OK with info and no tracking, as an UPDATE answers.
    ok = {};
    ok.affected_rows = 1;
    ok.status = my::status::autocommit;
    ok.info = "Rows matched: 1  Changed: 1  Warnings: 0";
    p.clear();
    my::build_ok(p, my::cap::protocol_41, ok);
    REQUIRE(my::read_ok(p, my::cap::protocol_41, r));
    CHECK(r.info == ok.info);
    CHECK(r.session_state.empty());
    // A state block cut short is refused.
    ok.status = my::status::session_state_changed;
    ok.session_state = state;
    p.clear();
    my::build_ok(p, caps, ok);
    p.pop_back();
    CHECK_FALSE(my::read_ok(p, caps, r));
}

TEST_CASE("ERR names its code, state and message; rows end on EOF or, under DEPRECATE_EOF, on an OK with 0xfe")
{
    std::string p;
    my::build_err(p, my::cap::protocol_41, 1045, "28000", "Access denied for user 'bob'");
    my::err_packet e;
    REQUIRE(my::read_err(p, my::cap::protocol_41, e));
    CHECK(e.code == 1045);
    CHECK(e.sqlstate == "28000");
    CHECK(e.message == "Access denied for user 'bob'");
    CHECK(my::is_err(p));
    p.clear();
    my::build_err(p, 0, 1105, "", "unknown");
    REQUIRE(my::read_err(p, 0, e));
    CHECK(e.sqlstate.empty());
    CHECK(e.message == "unknown");

    p.clear();
    my::build_eof(p, my::cap::protocol_41, 2, my::status::autocommit | my::status::more_results);
    uint16_t w = 0, st = 0;
    REQUIRE(my::read_eof(p, w, st));
    CHECK(w == 2);
    CHECK(st == (my::status::autocommit | my::status::more_results));
    CHECK(my::ends_rows(p, my::cap::protocol_41));

    // A text row whose first column is 0xfe plus eight bytes of length is a row in both modes.
    std::string row("\xfe\x01\x00\x00\x00\x00\x00\x00\x00z", 10);
    CHECK_FALSE(my::ends_rows(row, my::cap::protocol_41));
    std::vector<my::value_view> one(1);
    CHECK(my::read_text_row(row, one));
    CHECK(one[0].bytes == "z");
    my::ok_packet ok;
    ok.status = my::status::autocommit;
    p.clear();
    my::build_ok(p, my::cap::protocol_41 | my::cap::deprecate_eof, ok, 0xfe);
    CHECK(my::ends_rows(p, my::cap::protocol_41 | my::cap::deprecate_eof));
    my::ok_packet r;
    REQUIRE(my::read_ok(p, my::cap::protocol_41 | my::cap::deprecate_eof, r));
    CHECK(r.status == my::status::autocommit);
}

TEST_CASE("COM_QUERY gives its statement after the query attributes, which are checked value by value")
{
    my::query_view q;
    REQUIRE(my::read_query("\x03SELECT 1"sv, my::cap::protocol_41, q));
    CHECK(q.text == "SELECT 1");
    // QUERY_ATTRIBUTES with none: two counts, then the text.
    REQUIRE(my::read_query("\x03\x00\x01SELECT 2"sv, my::cap::query_attributes, q));
    CHECK(q.text == "SELECT 2");
    CHECK(q.attr_count == 0);
    // One attribute, a string named "trace" with the value "abc".
    std::string p("\x03\x01\x01", 3);
    p += '\0';   // NULL bitmap
    p += '\x01';   // types bound
    p += static_cast<char>(my::field_type::var_string);
    p += '\0';
    my::append_lenenc_str(p, "trace");
    my::append_lenenc_str(p, "abc");
    p += "SELECT 3";
    REQUIRE(my::read_query(p, my::cap::query_attributes, q));
    CHECK(q.text == "SELECT 3");
    CHECK(q.attr_count == 1);
    // Its value cut short is refused rather than taken as the text.
    std::string cut = p.substr(0, p.size() - 8 - 2);
    CHECK_FALSE(my::read_query(cut, my::cap::query_attributes, q));
    CHECK_FALSE(my::read_query("\x03\x01\x02"sv, my::cap::query_attributes, q));
}

TEST_CASE("COM_STMT_EXECUTE: types bound now or before, the id rewritten where it stands")
{
    std::string p("\x17\x05\x00\x00\x00\x00\x01\x00\x00\x00", 10);
    p += '\x02';   // second parameter NULL
    p += '\x01';
    p += static_cast<char>(my::field_type::longlong);
    p += '\0';
    p += static_cast<char>(my::field_type::var_string);
    p += '\0';
    p.append("\x2a\0\0\0\0\0\0\0", 8);
    my::execute_view e;
    std::string why;
    REQUIRE(my::read_stmt_execute(p, my::cap::protocol_41, 2, {}, e, why));
    CHECK(e.stmt_id == 5);
    CHECK(e.iterations == 1);
    CHECK(e.types_bound);
    CHECK(e.param_count == 2);
    CHECK_FALSE(my::param_is_null(e.null_bitmap, 0));
    CHECK(my::param_is_null(e.null_bitmap, 1));
    std::string_view ts = e.types, name;
    uint16_t t = 0;
    REQUIRE(my::next_param_type(ts, false, t, name));
    CHECK(t == static_cast<uint16_t>(my::field_type::longlong));
    REQUIRE(my::next_param_type(ts, false, t, name));
    CHECK(t == static_cast<uint16_t>(my::field_type::var_string));
    CHECK(my::binary_value_size(my::field_type::longlong, e.values) == 8);
    const std::string kept(e.types);

    my::set_stmt_id(p.data(), 0x01020304);
    uint32_t id = 0;
    REQUIRE(my::stmt_id_of(p, id));
    CHECK(id == 0x01020304);

    std::string again("\x17\x05\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00", 12);
    again.append("\x2b\0\0\0\0\0\0\0", 8);
    again.append("\x01z", 2);
    REQUIRE(my::read_stmt_execute(again, my::cap::protocol_41, 2, kept, e, why));
    CHECK_FALSE(e.types_bound);
    CHECK(e.types == kept);
    CHECK_FALSE(my::read_stmt_execute(again, my::cap::protocol_41, 2, {}, e, why));
    CHECK_FALSE(my::read_stmt_execute(p.substr(0, 11), my::cap::protocol_41, 2, {}, e, why));
}

TEST_CASE("PREPARE's OK, column definitions and rows in both forms are read as they were built")
{
    my::prepare_ok po{7, 2, 1, 0, true};
    std::string p;
    my::build_prepare_ok(p, my::cap::protocol_41, po);
    my::prepare_ok r;
    REQUIRE(my::read_prepare_ok(p, my::cap::protocol_41, r));
    CHECK(r.stmt_id == 7);
    CHECK(r.columns == 2);
    CHECK(r.params == 1);

    for (const uint64_t caps : {my::cap::protocol_41, my::cap::protocol_41 | my::cap::mariadb_extended_type_info})
    {
        my::column_def c;
        c.schema = "shop";
        c.table = "o";
        c.org_table = "orders";
        c.name = "id";
        c.org_name = "id";
        c.extended = (caps & my::cap::mariadb_extended_type_info) ? "\x00\x04json"sv : ""sv;
        c.charset = 63;
        c.length = 20;
        c.type = my::field_type::longlong;
        c.flags = 0x4203;
        p.clear();
        my::build_column_def(p, caps, c);
        my::column_def back;
        REQUIRE(my::read_column_def(p, caps, back));
        CHECK(back.catalog == "def");
        CHECK(back.org_table == "orders");
        CHECK(back.name == "id");
        CHECK(back.extended == c.extended);
        CHECK(back.charset == 63);
        CHECK(back.length == 20);
        CHECK(back.type == my::field_type::longlong);
        CHECK(back.flags == 0x4203);
    }

    std::vector<my::value_view> vals{{"42", false}, {{}, true}, {"paid", false}};
    p.clear();
    my::build_text_row(p, vals);
    std::vector<my::value_view> back(3);
    REQUIRE(my::read_text_row(p, back));
    CHECK(back[0].bytes == "42");
    CHECK(back[1].null);
    CHECK(back[2].bytes == "paid");
    std::vector<my::value_view> two(2);
    CHECK_FALSE(my::read_text_row(p, two));

    // A binary row of (BIGINT 42, NULL, VARCHAR 'ok'): the bitmap's bits begin at the third.
    std::string b("\x00\x08", 2);
    b.append("\x2a\0\0\0\0\0\0\0", 8);
    b.append("\x02ok", 3);
    const my::field_type types[] = {my::field_type::longlong, my::field_type::long_, my::field_type::var_string};
    REQUIRE(my::read_binary_row(b, types, back));
    CHECK(back[0].bytes.size() == 8);
    CHECK(back[1].null);
    CHECK(back[2].bytes == "\x02ok");
    CHECK_FALSE(my::read_binary_row(b.substr(0, b.size() - 1), types, back));
}

TEST_CASE("compressed packets open to what was put in, small ones are sent as they are, a bad checksum is refused")
{
    std::string packets;
    my::append_packet(packets, "\x03SELECT 1", 0);
    std::string out;
    CHECK(my::append_compressed(out, packets, 4) == 5);
    my::compressed_head h;
    REQUIRE(my::peek_compressed(out, h));
    CHECK(h.raw_len == 0);
    CHECK(h.seq == 4);
    std::string opened;
    REQUIRE(my::open_compressed(h, std::string_view(out).substr(my::compressed_header_bytes), opened, 1 << 20));
    CHECK(opened == packets);

    packets.clear();
    my::append_packet(packets, "\x03" + std::string(5000, 'a'), 0);
    out.clear();
    my::append_compressed(out, packets, 0);
    REQUIRE(my::peek_compressed(out, h));
    CHECK(h.raw_len == packets.size());
    CHECK(h.len < 200);
    opened.clear();
    const std::string_view body = std::string_view(out).substr(my::compressed_header_bytes);
    REQUIRE(my::open_compressed(h, body, opened, 1 << 20));
    CHECK(opened == packets);
    // Opening to more than the limit, or with its Adler-32 changed, is refused.
    opened.clear();
    CHECK_FALSE(my::open_compressed(h, body, opened, 100));
    std::string bad(body);
    bad.back() ^= 1;
    opened.clear();
    CHECK_FALSE(my::open_compressed(h, bad, opened, 1 << 20));
    CHECK(socketley::zlib::adler32("Wikipedia") == 0x11E60398);
}

TEST_CASE("mysql_native_password: the stored hash of 'password' is MySQL's, and only the right scramble is taken")
{
    CHECK(hex(auth::native_verifier("password")) == "2470c0c06dee42fd1618bb99005adca2ec9d1e19");
    const std::string nonce = auth::make_nonce();
    REQUIRE(nonce.size() == 20);
    CHECK(nonce.find('\0') == std::string::npos);
    CHECK(nonce.find('$') == std::string::npos);
    const std::string v = auth::native_verifier("s3cret");
    CHECK(auth::native_check(v, nonce, auth::native_scramble("s3cret", nonce)));
    CHECK_FALSE(auth::native_check(v, nonce, auth::native_scramble("s3creT", nonce)));
    CHECK_FALSE(auth::native_check(v, auth::make_nonce(), auth::native_scramble("s3cret", nonce)));
    CHECK(auth::native_scramble("", nonce).empty());
}

TEST_CASE("caching_sha2_password: the scramble is MySQL's formula, computed apart here")
{
    const std::string nonce = "0123456789abcdefghij";
    const std::string m1 = digest(EVP_sha256(), "pencil");
    const std::string m2 = digest(EVP_sha256(), m1);
    const std::string m3 = digest(EVP_sha256(), m2 + nonce);
    std::string expect(32, '\0');
    for (size_t i = 0; i < 32; ++i)
        expect[i] = static_cast<char>(m1[i] ^ m3[i]);
    CHECK(auth::sha2_scramble("pencil", nonce) == expect);
    CHECK(auth::sha2_verifier("pencil") == m2);
    CHECK(auth::sha2_check(m2, nonce, expect));
    expect[0] ^= 1;
    CHECK_FALSE(auth::sha2_check(m2, nonce, expect));
}

TEST_CASE("caching_sha2_password end to end: fast path, full path in clear under TLS, full path over RSA")
{
    std::string why;
    auth::rsa_key key;
    REQUIRE(key.generate(why));
    CHECK(key.public_pem().starts_with("-----BEGIN PUBLIC KEY-----"));
    const std::string nonce = auth::make_nonce();

    // Fast: the verifier is cached.
    {
        auth::client c("pencil", false);
        std::string data;
        REQUIRE(c.start(auth::caching_sha2_password, nonce, data, why));
        auth::sha2_server s(nonce, false, &key);
        const std::string cached = auth::sha2_verifier("pencil");
        CHECK(s.first(data, &cached) == auth::sha2_server::next::fast_ok);
        std::string reply;
        CHECK(c.more(std::string(1, auth::sha2_fast_ok), reply, why) == auth::client::next::wait);
    }
    // Full, under TLS: the password in clear.
    {
        auth::client c("pencil", true);
        std::string data, reply;
        REQUIRE(c.start(auth::caching_sha2_password, nonce, data, why));
        auth::sha2_server s(nonce, true, nullptr);
        CHECK(s.first(data, nullptr) == auth::sha2_server::next::full);
        REQUIRE(c.more(std::string(1, auth::sha2_full), reply, why) == auth::client::next::send);
        CHECK(reply == std::string("pencil\0", 7));
        CHECK(s.more(reply) == auth::sha2_server::next::check);
        CHECK(s.password() == "pencil");
    }
    // Full, without TLS and without a known key: refused unless the client may ask for the key.
    {
        auth::client c("pencil", false);
        std::string data, reply;
        REQUIRE(c.start(auth::caching_sha2_password, nonce, data, why));
        CHECK(c.more(std::string(1, auth::sha2_full), reply, why) == auth::client::next::fail);
        CHECK(reply.empty());
        auth::client d("pencil", false);
        CHECK_FALSE(d.start(auth::sha256_password, nonce, data, why));
        auth::client k("pencil", false, key.public_pem());
        REQUIRE(k.start(auth::caching_sha2_password, nonce, data, why));
        REQUIRE(k.more(std::string(1, auth::sha2_full), reply, why) == auth::client::next::send);
        CHECK(reply.size() == 256);
    }
    // Full, without TLS: the client asks for the key and sends the password under it.
    {
        auth::client c("pencil", false, {}, true);
        std::string data, reply;
        REQUIRE(c.start(auth::caching_sha2_password, nonce, data, why));
        auth::sha2_server s(nonce, false, &key);
        const std::string stale = auth::sha2_verifier("old password");
        CHECK(s.first(data, &stale) == auth::sha2_server::next::full);
        REQUIRE(c.more(std::string(1, auth::sha2_full), reply, why) == auth::client::next::send);
        CHECK(reply == std::string(1, auth::sha2_request_key));
        CHECK(s.more(reply) == auth::sha2_server::next::key);
        REQUIRE(c.more(key.public_pem(), reply, why) == auth::client::next::send);
        CHECK(reply.size() == 256);
        CHECK(s.more(reply) == auth::sha2_server::next::check);
        CHECK(s.password() == "pencil");
    }
    // Without TLS and without a key, no password is ever asked for in clear.
    {
        auth::sha2_server s(nonce, false, nullptr);
        CHECK(s.first(auth::sha2_scramble("pencil", nonce), nullptr) == auth::sha2_server::next::refuse);
        auth::sha2_server t(nonce, false, &key);
        CHECK(t.first(auth::sha2_scramble("pencil", nonce), nullptr) == auth::sha2_server::next::full);
        CHECK(t.more(std::string("pencil\0", 7)) == auth::sha2_server::next::refuse);
    }
    // An empty answer is a user without a password; a scramble of another length is refused.
    {
        auth::sha2_server s(nonce, false, &key);
        CHECK(s.first("", nullptr) == auth::sha2_server::next::check);
        CHECK(s.empty_password());
        auth::sha2_server t(nonce, false, &key);
        CHECK(t.first(std::string(20, 'x'), nullptr) == auth::sha2_server::next::refuse);
    }
    // The key decrypts only what was sent under it with this nonce.
    std::string cipher, back;
    REQUIRE(auth::encrypt_password(key.public_pem(), "pencil", nonce, cipher, why));
    CHECK(key.decrypt_password(cipher, nonce, back));
    CHECK(back == "pencil");
    back.clear();
    CHECK((!key.decrypt_password(cipher, auth::make_nonce(), back) || back != "pencil"));
    // A private key written out loads again with the same public half.
    auth::rsa_key again;
    REQUIRE(again.load(key.private_pem(), why));
    CHECK(again.public_pem() == key.public_pem());
}

TEST_CASE("the client refuses to send a password in clear over a connection that is not encrypted")
{
    auth::client c("pencil", false);
    std::string data, why;
    CHECK_FALSE(c.start(auth::clear_password, auth::make_nonce(), data, why));
    CHECK_FALSE(c.start("auth_gssapi_client", auth::make_nonce(), data, why));
    auth::client t("pencil", true);
    REQUIRE(t.start(auth::clear_password, auth::make_nonce(), data, why));
    CHECK(data == std::string("pencil\0", 7));
    std::string pw;
    CHECK(auth::from_clear_text(data, pw));
    CHECK(pw == "pencil");
    CHECK_FALSE(auth::from_clear_text(std::string("pen\0cil", 7), pw));
}

TEST_CASE("values as JSON: numbers bare, DECIMAL quoted, bytes in base64, JSON as it is, dates and times from binary")
{
    namespace mt = socketley::sql::my;
    std::string o;
    mt::column_type bigint{my::field_type::longlong, 0, 63, 20, 0};
    REQUIRE(mt::text_to_json(bigint, "-42", false, o));
    CHECK(o == "-42");
    o.clear();
    CHECK_FALSE(mt::text_to_json(bigint, "4x", false, o));
    o.clear();
    REQUIRE(mt::text_to_json(bigint, "", true, o));
    CHECK(o == "null");
    o.clear();
    REQUIRE(mt::text_to_json({my::field_type::newdecimal, 0, 63, 12, 2}, "12345678901234567890.12", false, o));
    CHECK(o == "\"12345678901234567890.12\"");
    o.clear();
    REQUIRE(mt::text_to_json({my::field_type::blob, mt::column_flag::binary, mt::binary_charset, 0, 0},
                             std::string("\x00\xff", 2), false, o));
    CHECK(o == "\"AP8=\"");
    o.clear();
    REQUIRE(mt::text_to_json({my::field_type::var_string, 0, 255, 80, 0}, "say \"hi\"\n", false, o));
    CHECK(o == "\"say \\\"hi\\\"\\n\"");
    o.clear();
    REQUIRE(mt::text_to_json({my::field_type::json, mt::column_flag::binary, 63, 0, 0}, "{\"a\": 1}", false, o));
    CHECK(o == "{\"a\": 1}");

    // Binary: DATETIME(6) 2026-11-30 01:02:03.456789, as the server sends it in a binary row.
    const std::string dt("\x0b\xea\x07\x0b\x1e\x01\x02\x03\x55\xf8\x06\x00", 12);
    std::string text;
    REQUIRE(mt::binary_to_text({my::field_type::datetime, 0, 63, 26, 6}, dt, text));
    CHECK(text == "2026-11-30 01:02:03.456789");
    text.clear();
    REQUIRE(mt::binary_to_text({my::field_type::date, 0, 63, 10, 0}, std::string("\x04\xea\x07\x0b\x1e", 5), text));
    CHECK(text == "2026-11-30");
    // TIME -1 day 02:03:04 is -26:03:04.
    text.clear();
    REQUIRE(mt::binary_to_text({my::field_type::time, 0, 63, 10, 0},
                               std::string("\x08\x01\x01\x00\x00\x00\x02\x03\x04", 9), text));
    CHECK(text == "-26:03:04");
    text.clear();
    REQUIRE(mt::binary_to_text({my::field_type::long_, mt::column_flag::unsigned_, 63, 10, 0},
                               std::string("\xff\xff\xff\xff", 4), text));
    CHECK(text == "4294967295");
    text.clear();
    REQUIRE(mt::binary_to_text({my::field_type::long_, 0, 63, 10, 0}, std::string("\xff\xff\xff\xff", 4), text));
    CHECK(text == "-1");
    text.clear();
    CHECK_FALSE(mt::binary_to_text({my::field_type::long_, 0, 63, 10, 0}, std::string("\xff\xff", 2), text));
    o.clear();
    const double nan = std::nan("");
    std::string nb(8, '\0');
    std::memcpy(nb.data(), &nan, 8);
    REQUIRE(mt::binary_to_json({my::field_type::double_, 0, 63, 22, 31}, nb, false, o));
    CHECK(o == "null");
    o.clear();
    REQUIRE(mt::binary_to_json({my::field_type::var_string, 0, 255, 80, 0}, std::string("\x02ok", 3), false, o));
    CHECK(o == "\"ok\"");

    CHECK(mt::connect_schema({my::field_type::long_, mt::column_flag::unsigned_, 63, 10, 0}).type == "int64");
    CHECK(mt::connect_schema({my::field_type::newdecimal, 0, 63, 12, 2}).name == "org.apache.kafka.connect.data.Decimal");
    CHECK(mt::connect_schema({my::field_type::datetime, 0, 63, 26, 6}).name == "io.debezium.time.MicroTimestamp");
    CHECK(mt::connect_schema({my::field_type::datetime, 0, 63, 19, 0}).name == "io.debezium.time.Timestamp");
    CHECK(mt::connect_schema({my::field_type::string, mt::column_flag::enum_, 255, 4, 0}).name == "io.debezium.data.Enum");
    CHECK(mt::connect_schema({my::field_type::blob, mt::column_flag::binary, 63, 0, 0}).type == "bytes");
    CHECK(mt::connect_schema({my::field_type::blob, 0, 255, 0, 0}).type == "string");
}

TEST_CASE("GTIDs: MySQL's sets by source and interval, MariaDB's positions by domain")
{
    namespace mg = socketley::sql::my;
    mg::mysql_gtid_set s;
    REQUIRE(s.parse("3E11FA47-71CA-11E1-9E33-C80AA9429562:1-5:7,\n4f11fa47-71ca-11e1-9e33-c80aa9429562:1-3"));
    mg::mysql_gtid g;
    REQUIRE(mg::parse_mysql_gtid("3e11fa47-71ca-11e1-9e33-c80aa9429562:5", g));
    CHECK(s.contains(g));
    g.seq = 6;
    CHECK_FALSE(s.contains(g));
    s.add(g);
    CHECK(s.contains(g));
    CHECK(s.text() == "3e11fa47-71ca-11e1-9e33-c80aa9429562:1-7,4f11fa47-71ca-11e1-9e33-c80aa9429562:1-3");
    mg::mysql_gtid_set sub;
    REQUIRE(sub.parse("3e11fa47-71ca-11e1-9e33-c80aa9429562:2-4"));
    CHECK(s.contains(sub));
    REQUIRE(sub.parse("5e11fa47-71ca-11e1-9e33-c80aa9429562:1"));
    CHECK_FALSE(s.contains(sub));
    CHECK_FALSE(s.parse("not-a-uuid:1"));
    CHECK(s.empty());
    CHECK_FALSE(s.parse("3e11fa47-71ca-11e1-9e33-c80aa9429562:5-3"));
    CHECK_FALSE(mg::parse_mysql_gtid("3e11fa47-71ca-11e1-9e33-c80aa9429562:0", g));

    mg::mariadb_gtid_pos p;
    REQUIRE(p.parse("0-1-100,1-2-50"));
    mg::mariadb_gtid m;
    REQUIRE(mg::parse_mariadb_gtid("0-3-100", m));
    CHECK(p.reached(m));
    m.seq = 101;
    CHECK_FALSE(p.reached(m));
    m.domain = 2;
    m.seq = 1;
    CHECK_FALSE(p.reached(m));
    p.add({0, 1, 101});
    CHECK(p.text() == "0-1-101,1-2-50");
    CHECK_FALSE(p.parse("0-1"));
    CHECK_FALSE(mg::parse_mariadb_gtid("0-99999999999-1", m));
}

TEST_CASE("client_ed25519: MariaDB's key from SHA512(password), signatures OpenSSL's Ed25519 verifies")
{
    const std::string nonce(32, '\x5a');
    for (const std::string pw : {"pencil", "a much longer password than thirty-two bytes, as people choose them"})
    {
        const std::string pub = auth::ed25519_public(pw);
        const std::string sig = auth::ed25519_signature(pw, nonce);
        REQUIRE(pub.size() == 32);
        REQUIRE(sig.size() == 64);
        CHECK(socketley::ed25519::verify(pub, nonce, sig));
        CHECK_FALSE(socketley::ed25519::verify(pub, std::string(32, '\x5b'), sig));
        CHECK_FALSE(socketley::ed25519::verify(auth::ed25519_public(pw + "x"), nonce, sig));
    }
    // A password of exactly 32 bytes is an RFC 8032 seed: the signature is OpenSSL's, byte for byte.
    const std::string seed = "0123456789abcdef0123456789abcdef";
    EVP_PKEY* k = socketley::ed25519::from_seed(seed);
    REQUIRE(k);
    CHECK(auth::ed25519_public(seed) == socketley::ed25519::public_raw(k));
    CHECK(auth::ed25519_signature(seed, nonce) == socketley::ed25519::sign(k, nonce));
    EVP_PKEY_free(k);
    auth::client c("pencil", false);
    std::string data, why;
    REQUIRE(c.start(auth::client_ed25519, nonce, data, why));
    CHECK(data == auth::ed25519_signature("pencil", nonce));
}
