#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <deque>
#include <functional>
#include <string>
#include <vector>

#include "runtime/sql/sql_adapter.h"
#include "shared/sql/my_auth.h"
#include "shared/sql/my_wire.h"

namespace sql = socketley::sql;
namespace my = socketley::sql::my;
namespace auth = socketley::sql::my::auth;

namespace
{

// Whole packets out of what a side wrote, as (seq, payload).
std::vector<std::pair<uint8_t, std::string>> packets(std::string& stream)
{
    std::vector<std::pair<uint8_t, std::string>> out;
    std::string_view in = stream;
    for (;;)
    {
        size_t len = 0;
        uint8_t seq = 0;
        const size_t n = my::whole_packet(in, len, seq);
        if (n == 0)
            break;
        std::string scratch;
        out.emplace_back(seq, std::string(my::payload_of(in.substr(0, n), scratch)));
        in.remove_prefix(n);
    }
    stream.assign(in);
    return out;
}

std::string framed(std::string_view payload, uint8_t seq)
{
    std::string out;
    my::append_packet(out, payload, seq);
    return out;
}

struct fake_client final : sql::client_core
{
    std::string out, to_srv;
    bool local{false}, tls{false};
    uint32_t id{0x01000007};
    std::string password{"pencil"};
    std::string native;          // a mysql-native verifier for the account, or none
    std::string credential{"c1"};
    std::vector<std::function<void()>> later;
    int failures{0}, wants{0}, statements{0};
    bool quitted{false}, violated{false}, signed_ok{false};
    sql::sign_in who;
    std::vector<sql::session_change> changes;
    std::vector<std::pair<uint32_t, bool>> killed;
    sql::judgement verdict;
    std::unique_ptr<sql::client_session> s;

    void to_client(std::string_view b) override { out.append(b); }
    bool start_tls(std::string_view) override { return tls; }
    std::string_view alpn() const override { return {}; }
    std::string certificate_user() const override { return {}; }
    bool tls_available() const override { return tls; }
    bool is_tls() const override { return false; }
    bool is_local() const override { return local; }
    uint32_t connection_id() const override { return id; }
    std::string_view channel_binding() const override { return {}; }
    sql::client_credential credential_of(std::string_view user) override
    {
        sql::client_credential c;
        c.known = user == "alice";
        c.password_hash = c.known;
        c.scram_sha256 = credential;
        c.mysql_native = native;
        return c;
    }
    void check_password(std::string_view, std::string_view pw, std::function<void(bool, std::string)> done) override
    {
        const bool good = pw == password;
        later.push_back([done, good] { done(good, {}); });
    }
    bool may_sign_in() override { return true; }
    void sign_in_failed(std::string_view, std::string_view) override { ++failures; }
    void signed_in(sql::sign_in w) override
    {
        who = std::move(w);
        signed_ok = true;
        s->accepted("key");
    }
    sql::judgement judge(const sql::statement_facts&) override { return verdict; }
    void want_server(const sql::statement_facts&) override { ++wants; }
    void statement(const sql::statement_facts&) override { ++statements; }
    void to_server(std::string_view b) override { to_srv.append(b); }
    void session_changed(sql::session_change c) override { changes.push_back(c); }
    void cancel(std::string_view) override {}
    bool kill(uint32_t id_, bool whole) override
    {
        killed.emplace_back(id_, whole);
        return id_ == 0x01000009;
    }
    void quit() override { quitted = true; }
    void violation(std::string_view) override { violated = true; }

    void run_later()
    {
        auto l = std::move(later);
        later.clear();
        for (auto& f : l)
            f();
    }
};

struct fake_server final : sql::server_core
{
    std::string to_srv, to_cli;
    std::string key;
    bool is_ready{false}, did_fail{false}, reset{false};
    std::vector<sql::tx_state> ends;
    uint64_t done_rows{0};
    std::string error_class;
    std::unique_ptr<sql::server_session> s;

    void to_server(std::string_view b) override { to_srv.append(b); }
    bool tls_wanted() const override { return false; }
    bool start_tls() override { return false; }
    std::string_view channel_binding() const override { return {}; }
    void ready(std::string_view k) override
    {
        key.assign(k);
        is_ready = true;
    }
    void failed(sql::failure, std::string_view) override { did_fail = true; }
    void to_client(std::string_view b) override { to_cli.append(b); }
    void tx_end(sql::tx_state st) override { ends.push_back(st); }
    void statement_done(uint64_t rows, std::string_view cls) override
    {
        done_rows = rows;
        error_class.assign(cls);
    }
    void session_changed(sql::session_change) override {}
    void async_to_client(std::string_view b) override { to_cli.append(b); }
    void reset_done() override { reset = true; }
};

constexpr uint64_t mysql_caps = my::cap::long_password | my::cap::long_flag | my::cap::connect_with_db |
                                my::cap::protocol_41 | my::cap::transactions | my::cap::secure_connection |
                                my::cap::multi_statements | my::cap::multi_results | my::cap::ps_multi_results |
                                my::cap::plugin_auth | my::cap::connect_attrs | my::cap::plugin_auth_lenenc |
                                my::cap::session_track | my::cap::deprecate_eof | my::cap::ssl | my::cap::compress |
                                my::cap::local_files | my::cap::query_attributes;

// A server connection signed in: greeting, answer, OK, the tracking SET answered.
void sign_in_server(fake_server& f, bool mariadb = false)
{
    my::handshake h;
    h.server_version = mariadb ? "11.8.10-MariaDB" : "8.4.13";
    h.connection_id = 4242;
    const std::string nonce = "abcdefghij0123456789";
    std::copy(nonce.begin(), nonce.end(), h.nonce_bytes.begin());
    h.nonce_len = 20;
    h.caps = mariadb ? (mysql_caps & ~my::cap::long_password) : mysql_caps;
    h.charset = mariadb ? 45 : 255;
    h.status = my::status::autocommit;
    h.plugin = mariadb ? auth::native_password : auth::caching_sha2_password;
    std::string p;
    my::build_handshake(p, h);
    f.s->start("app_user", "app", "secret", {});
    f.s->server_bytes(framed(p, 0));
    auto out = packets(f.to_srv);
    REQUIRE(out.size() == 1);
    my::handshake_response r;
    std::string why;
    REQUIRE(my::read_handshake_response(out[0].second, h.caps, r, why));
    CHECK(r.user == "app_user");
    CHECK(r.database == "app");
    CHECK_FALSE((r.caps & my::cap::compress));
    CHECK_FALSE((r.caps & my::cap::local_files));
    CHECK_FALSE((r.caps & my::cap::query_attributes));
    CHECK((r.caps & my::cap::deprecate_eof));
    CHECK((r.caps & my::cap::session_track));
    if (mariadb)
        CHECK(r.auth == auth::native_scramble("secret", nonce));
    else
        CHECK(r.auth == auth::sha2_scramble("secret", nonce));
    my::ok_packet ok;
    ok.status = my::status::autocommit;
    p.clear();
    my::build_ok(p, r.caps, ok);
    f.s->server_bytes(framed(p, 2));
    out = packets(f.to_srv);
    REQUIRE(out.size() == 1);
    CHECK(out[0].second.find("session_track_system_variables='*'") != std::string::npos);
    CHECK(out[0].second.find("session_track_gtids") == (mariadb ? std::string::npos : out[0].second.find("session_track_gtids")));
    CHECK_FALSE(f.is_ready);
    p.clear();
    my::build_ok(p, r.caps, ok);
    f.s->server_bytes(framed(p, 1));
    CHECK(f.is_ready);
    CHECK(f.key == "4242");
}

// A client with its own capabilities through greeting and sign-in, on the full path over RSA or in clear.
struct client_side
{
    fake_client c;
    uint64_t caps{0};
    std::string nonce;
    std::string server_version;
    uint8_t seq{0};
};

void greet(sql::adapter& a, client_side& cs)
{
    cs.c.s = a.open_client(cs.c);
    auto out = packets(cs.c.out);
    REQUIRE(out.size() == 1);
    my::handshake h;
    std::string why;
    REQUIRE(my::read_handshake(out[0].second, h, why));
    cs.nonce.assign(h.nonce());
    cs.caps = h.caps;
    cs.server_version.assign(h.server_version);
    CHECK(h.connection_id == cs.c.id);
    CHECK(h.plugin == auth::caching_sha2_password);
}

std::string answer(const client_side& cs, uint64_t caps, std::string_view plugin, std::string_view auth_data)
{
    my::handshake_response r;
    r.caps = caps;
    r.max_packet = 1 << 24;
    r.charset = 255;
    r.user = "alice";
    r.auth = auth_data;
    r.database = "app";
    r.plugin = plugin;
    std::string p;
    my::build_handshake_response(p, r);
    (void)cs;
    return framed(p, 1);
}

constexpr uint64_t client_caps = my::cap::long_password | my::cap::protocol_41 | my::cap::secure_connection |
                                 my::cap::plugin_auth | my::cap::plugin_auth_lenenc | my::cap::connect_with_db |
                                 my::cap::transactions | my::cap::multi_results | my::cap::session_track |
                                 my::cap::deprecate_eof | my::cap::multi_statements;

// Signs `cs` in: full path in clear when local, else over the adapter's RSA key; true when OK came.
bool sign_in_client(sql::adapter& a, client_side& cs, uint64_t caps = client_caps, std::string_view pw = "pencil")
{
    greet(a, cs);
    auth::client cl(pw, cs.c.local);
    std::string data, why;
    REQUIRE(cl.start(auth::caching_sha2_password, cs.nonce, data, why));
    cs.c.s->client_bytes(answer(cs, caps, auth::caching_sha2_password, data));
    uint8_t seq = 2;
    for (int step = 0; step < 4; ++step)
    {
        cs.c.run_later();
        auto out = packets(cs.c.out);
        if (out.empty())
            return false;
        for (auto& [s, p] : out)
        {
            CHECK(s == seq);
            seq = static_cast<uint8_t>(s + 1);
            if (my::is_ok(p))
                return true;
            if (my::is_err(p))
                return false;
            std::string_view more;
            REQUIRE(my::read_auth_more(p, more));
            std::string reply;
            const auth::client::next n = cl.more(more, reply, why);
            if (n == auth::client::next::send)
            {
                cs.c.s->client_bytes(framed(reply, seq));
                seq = static_cast<uint8_t>(seq + 1);
            }
        }
    }
    return false;
}

}   // namespace

TEST_CASE("the greeting carries the core's connection number and offers nothing the adapter cannot convert")
{
    auto a = sql::make_mysql_adapter();
    REQUIRE(a);
    CHECK(std::string(a->name()) == "mysql");
    CHECK(a->default_port() == 3306);
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    client_side cs;
    greet(*a, cs);
    CHECK(cs.server_version == "8.4.13");
    CHECK_FALSE((cs.caps & my::cap::ssl));
    CHECK_FALSE((cs.caps & my::cap::local_files));
    CHECK((cs.caps & my::cap::compress));
    CHECK_FALSE((cs.caps & my::cap::query_attributes));
    CHECK_FALSE((cs.caps & my::cap::found_rows));
    CHECK((cs.caps & my::cap::deprecate_eof));
    client_side t;
    t.c.tls = true;
    greet(*a, t);
    CHECK((t.caps & my::cap::ssl));
}

TEST_CASE("caching_sha2_password: the full path over RSA, then the fast path from the cache, a wrong password refused")
{
    auto a = sql::make_mysql_adapter();
    client_side first;
    REQUIRE(sign_in_client(*a, first));
    CHECK(first.c.who.user == "alice");
    CHECK(first.c.who.database == "app");
    CHECK(first.c.failures == 0);
    client_side second;
    REQUIRE(sign_in_client(*a, second));
    CHECK(second.c.who.method == "caching_sha2_password");
    client_side wrong;
    CHECK_FALSE(sign_in_client(*a, wrong, client_caps, "pencil2"));
    CHECK(wrong.c.failures == 1);
    CHECK_FALSE(wrong.c.signed_ok);
    // A password changed in --users is never let in through the cache of the old one.
    client_side stale;
    stale.c.credential = "c2";
    stale.c.password = "new";
    CHECK_FALSE(sign_in_client(*a, stale, client_caps, "pencil"));
    CHECK(stale.c.failures == 1);
}

TEST_CASE("over a Unix socket or loopback the password comes in clear; mysql_native_password only with its field")
{
    auto a = sql::make_mysql_adapter();
    client_side local;
    local.c.local = true;
    REQUIRE(sign_in_client(*a, local));
    CHECK(local.c.who.method == "password");

    client_side n;
    n.c.native = auth::native_verifier("pencil");
    greet(*a, n);
    n.c.s->client_bytes(answer(n, client_caps, auth::native_password, auth::native_scramble("pencil", n.nonce)));
    auto out = packets(n.c.out);
    REQUIRE(out.size() == 1);
    CHECK(my::is_ok(out[0].second));
    CHECK(n.c.who.method == "mysql_native_password");

    client_side bad;
    bad.c.native = auth::native_verifier("pencil");
    greet(*a, bad);
    bad.c.s->client_bytes(answer(bad, client_caps, auth::native_password, auth::native_scramble("nope", bad.nonce)));
    out = packets(bad.c.out);
    REQUIRE(out.size() == 1);
    my::err_packet e;
    REQUIRE(my::read_err(out[0].second, client_caps, e));
    CHECK(e.code == 1045);
    CHECK(bad.c.quitted);

    // A native client that sent no scramble with its answer is asked for it by an auth switch.
    client_side late;
    late.c.native = auth::native_verifier("pencil");
    greet(*a, late);
    late.c.s->client_bytes(answer(late, client_caps, auth::native_password, {}));
    out = packets(late.c.out);
    REQUIRE(out.size() == 1);
    my::auth_switch ls;
    REQUIRE(my::read_auth_switch(out[0].second, ls));
    CHECK(ls.plugin == auth::native_password);
    late.c.s->client_bytes(framed(auth::native_scramble("pencil", late.nonce), 3));
    out = packets(late.c.out);
    REQUIRE(out.size() == 1);
    CHECK(out[0].first == 4);
    CHECK(my::is_ok(out[0].second));

        // Without the field, a native client is switched to caching_sha2_password.
    client_side sw;
    greet(*a, sw);
    sw.c.s->client_bytes(answer(sw, client_caps, auth::native_password, auth::native_scramble("pencil", sw.nonce)));
    out = packets(sw.c.out);
    REQUIRE(out.size() == 1);
    my::auth_switch as;
    REQUIRE(my::read_auth_switch(out[0].second, as));
    CHECK(as.plugin == auth::caching_sha2_password);
}

TEST_CASE("a result set reaches a client without DEPRECATE_EOF with its EOFs put in and its numbers made right")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    client_side cs;
    const uint64_t old_caps = client_caps & ~my::cap::deprecate_eof & ~my::cap::session_track;
    REQUIRE(sign_in_client(*a, cs, old_caps));
    cs.c.s->client_bytes(framed("\x03SELECT id FROM t", 0));
    CHECK(cs.c.wants == 1);
    CHECK(f.to_srv.empty());
    cs.c.s->bound(*f.s);
    auto sent = packets(f.to_srv);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].second == "\x03SELECT id FROM t");
    // The server answers as it was asked to, without EOF: count, definition, two rows, OK 0xfe with tracking.
    std::string ans;
    std::string p;
    my::build_column_count(p, 0, 1);
    ans += framed(p, 1);
    my::column_def c;
    c.name = "id";
    c.type = my::field_type::longlong;
    p.clear();
    my::build_column_def(p, 0, c);
    ans += framed(p, 2);
    ans += framed("\x01" "1", 3);
    ans += framed("\x01" "2", 4);
    my::ok_packet ok;
    ok.status = my::status::autocommit | my::status::session_state_changed;
    std::string st;
    std::string var;
    my::append_lenenc_str(var, "sql_mode");
    my::append_lenenc_str(var, "ANSI");
    my::append_track(st, my::track::system_variables, var);
    ok.session_state = st;
    p.clear();
    my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok, 0xfe);
    ans += framed(p, 5);
    // Delivered in two pieces, cut inside a packet.
    // What the adapter did not use the core keeps and hands in again with the next bytes.
    std::string held = ans.substr(0, 9);
    const size_t used = f.s->server_bytes(held);
    CHECK(used == 5);
    held.erase(0, used);
    held += ans.substr(9);
    CHECK(f.s->server_bytes(held) == held.size());
    auto got = packets(f.to_cli);
    REQUIRE(got.size() == 6);
    for (size_t i = 0; i < got.size(); ++i)
        CHECK(got[i].first == i + 1);
    uint16_t w = 0, status = 0;
    CHECK(my::read_eof(got[2].second, w, status));
    CHECK(got[3].second == "\x01" "1");
    REQUIRE(my::read_eof(got[5].second, w, status));
    CHECK((status & my::status::autocommit));
    REQUIRE(f.ends.size() == 1);
    CHECK(f.ends[0] == sql::tx_state::idle);
    CHECK(f.done_rows == 2);
}

TEST_CASE("an OK loses the session state a client did not ask for; one that asked gets it")
{
    auto a = sql::make_mysql_adapter();
    for (const bool track : {false, true})
    {
        fake_server f;
        f.s = a->open_server(f);
        sign_in_server(f);
        client_side cs;
        const uint64_t caps = track ? client_caps : client_caps & ~my::cap::session_track;
        REQUIRE(sign_in_client(*a, cs, caps));
        cs.c.s->client_bytes(framed("\x03SET autocommit=0", 0));
        cs.c.s->bound(*f.s);
        packets(f.to_srv);
        my::ok_packet ok;
        ok.status = my::status::session_state_changed;
        std::string st, var;
        my::append_lenenc_str(var, "autocommit");
        my::append_lenenc_str(var, "OFF");
        my::append_track(st, my::track::system_variables, var);
        ok.session_state = st;
        std::string p;
        my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok);
        f.s->server_bytes(framed(p, 1));
        auto got = packets(f.to_cli);
        REQUIRE(got.size() == 1);
        my::ok_packet r;
        REQUIRE(my::read_ok(got[0].second, caps, r));
        CHECK(r.session_state.empty() == !track);
        cs.c.s->unbound();
        f.ends.clear();
    }
}

TEST_CASE("binding brings the server connection up to the client's state, after a reset when another client changed it")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    const auto run = [&](client_side& cs, std::string_view query, std::string_view var, std::string_view value) {
        cs.c.s->client_bytes(framed(std::string("\x03") + std::string(query), 0));
        cs.c.s->bound(*f.s);
        my::ok_packet ok;
        std::string st, v;
        if (!var.empty())
        {
            ok.status = my::status::session_state_changed;
            my::append_lenenc_str(v, var);
            my::append_lenenc_str(v, value);
            my::append_track(st, my::track::system_variables, v);
            ok.session_state = st;
        }
        std::string p;
        my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok);
        return framed(p, 1);
    };
    client_side x;
    REQUIRE(sign_in_client(*a, x));
    f.s->server_bytes(run(x, "SET sql_mode='ANSI'", "sql_mode", "ANSI"));
    CHECK(packets(f.to_srv).size() == 1);
    CHECK(packets(f.to_cli).size() == 1);
    x.c.s->unbound();

    // Another client with no state of its own: the connection is reset first, and its command waits for that.
    client_side y;
    REQUIRE(sign_in_client(*a, y));
    const std::string okp = run(y, "SELECT 1", {}, {});
    auto pre = packets(f.to_srv);
    REQUIRE(pre.size() == 3);
    CHECK(pre[0].second == "\x1f");
    CHECK(pre[1].second.find("session_track") != std::string::npos);
    CHECK(pre[2].second == "\x02" "app");
    CHECK(f.to_srv.empty());
    std::string p;
    my::ok_packet ok;
    my::build_ok(p, my::cap::protocol_41, ok);
    f.s->server_bytes(framed(p, 1) + framed(p, 1) + framed(p, 1));
    auto held = packets(f.to_srv);
    REQUIRE(held.size() == 1);
    CHECK(held[0].second == "\x03SELECT 1");
    CHECK(packets(f.to_cli).empty());   // the prelude's answers reach no client
    f.s->server_bytes(okp);
    CHECK(packets(f.to_cli).size() == 1);
    y.c.s->unbound();

    // The first client again: its sql_mode is set on the connection, which holds none now.
    x.c.s->client_bytes(framed("\x03SELECT 2", 0));
    x.c.s->bound(*f.s);
    pre = packets(f.to_srv);
    REQUIRE(pre.size() == 1);
    CHECK(pre[0].second == "\x03SET SESSION sql_mode = 'ANSI'");
}

TEST_CASE("a state the server refuses on binding answers the client's command with an error, and frees the connection")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    client_side x;
    REQUIRE(sign_in_client(*a, x));
    // The client's schema is one the connection does not have.
    x.c.s->client_bytes(framed("\x03USE gone", 0));
    x.c.s->bound(*f.s);
    packets(f.to_srv);
    my::ok_packet ok;
    ok.status = my::status::session_state_changed;
    std::string st, v;
    my::append_lenenc_str(v, "gone");
    my::append_track(st, my::track::schema, v);
    ok.session_state = st;
    std::string p;
    my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok);
    f.s->server_bytes(framed(p, 1));
    packets(f.to_cli);
    x.c.s->unbound();
    fake_server g;
    g.s = a->open_server(g);
    sign_in_server(g);
    x.c.s->client_bytes(framed("\x03SELECT 3", 0));
    x.c.s->bound(*g.s);
    auto pre = packets(g.to_srv);
    REQUIRE(pre.size() == 1);
    CHECK(pre[0].second == "\x02gone");
    p.clear();
    my::build_err(p, my::cap::protocol_41, 1049, "42000", "Unknown database 'gone'");
    g.ends.clear();
    g.s->server_bytes(framed(p, 1));
    auto got = packets(x.c.out);
    REQUIRE(got.size() == 1);
    CHECK(got[0].first == 1);
    my::err_packet e;
    REQUIRE(my::read_err(got[0].second, client_caps, e));
    CHECK(e.message.find("Unknown database 'gone'") != std::string_view::npos);
    REQUIRE(g.ends.size() == 1);
    CHECK(g.ends[0] == sql::tx_state::idle);
    CHECK(packets(g.to_srv).empty());
}

TEST_CASE("the adapter answers itself: PING unbound, LAST_INSERT_ID, KILL of its own number, more statements than asked")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    client_side cs;
    REQUIRE(sign_in_client(*a, cs));
    cs.c.s->client_bytes(framed("\x0e", 0));
    auto got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    CHECK(got[0].first == 1);
    CHECK(my::is_ok(got[0].second));
    CHECK(cs.c.wants == 0);

    // An INSERT's id, then SELECT LAST_INSERT_ID() after its connection went back.
    cs.c.s->client_bytes(framed("\x03INSERT INTO t VALUES (NULL)", 0));
    cs.c.s->bound(*f.s);
    packets(f.to_srv);
    my::ok_packet ok;
    ok.affected_rows = 1;
    ok.last_insert_id = 77;
    ok.status = my::status::autocommit;
    std::string p;
    my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok);
    f.s->server_bytes(framed(p, 1));
    packets(f.to_cli);
    cs.c.s->unbound();
    cs.c.s->client_bytes(framed("\x03select  LAST_INSERT_ID()", 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 4);
    std::vector<my::value_view> v(1);
    REQUIRE(my::read_text_row(got[2].second, v));
    CHECK(v[0].bytes == "77");

    cs.c.s->client_bytes(framed("\x03KILL QUERY " + std::to_string(cs.c.id), 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    CHECK(my::is_ok(got[0].second));
    cs.c.s->client_bytes(framed("\x03KILL 12345", 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    my::err_packet e;
    REQUIRE(my::read_err(got[0].second, client_caps, e));
    CHECK(e.code == 1094);
    // Another connection's number goes to the core, which knows whether it is this user's.
    cs.c.s->client_bytes(framed("\x03KILL QUERY " + std::to_string(0x01000009), 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    CHECK(my::is_ok(got[0].second));
    REQUIRE(cs.c.killed.size() == 2);
    CHECK(cs.c.killed[1] == std::make_pair(uint32_t(0x01000009), false));

    client_side single;
    REQUIRE(sign_in_client(*a, single, client_caps & ~my::cap::multi_statements));
    single.c.s->client_bytes(framed("\x03SELECT 1; DROP TABLE t", 0));
    got = packets(single.c.out);
    REQUIRE(got.size() == 1);
    REQUIRE(my::read_err(got[0].second, client_caps, e));
    CHECK(e.code == 1064);
    CHECK(single.c.wants == 0);

    // A rule's refusal is answered, nothing sent.
    cs.c.verdict = {true, "no DELETE without WHERE"};
    cs.c.s->client_bytes(framed("\x03" "DELETE FROM t", 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    REQUIRE(my::read_err(got[0].second, client_caps, e));
    CHECK(e.message == "no DELETE without WHERE");
}

TEST_CASE("pins: a user variable and a temporary table do; a prepared statement does not")
{
    auto a = sql::make_mysql_adapter();
    client_side cs;
    REQUIRE(sign_in_client(*a, cs));
    cs.c.s->client_bytes(framed("\x16" "SELECT ?", 0));
    CHECK(cs.c.changes.empty());
    cs.c.s->client_bytes(framed("\x03SET @x = 1", 0));
    cs.c.s->client_bytes(framed("\x03" "CREATE TEMPORARY TABLE tt (a int)", 0));
    REQUIRE(cs.c.changes.size() == 2);
    CHECK(cs.c.changes[0] == sql::session_change::prepared_sql);
    CHECK(cs.c.changes[1] == sql::session_change::temp_table);
}

namespace
{

// A PREPARE's answer for one parameter and no columns: OK with `id`, then the parameter's definition.
std::string prepare_answer(uint32_t id)
{
    std::string p, out;
    my::build_prepare_ok(p, my::cap::protocol_41, {id, 0, 1, 0, true});
    out += framed(p, 1);
    my::column_def c;
    c.name = "?";
    c.type = my::field_type::longlong;
    p.clear();
    my::build_column_def(p, my::cap::protocol_41, c);
    out += framed(p, 2);
    return out;
}

std::string ok_answer(uint8_t seq)
{
    std::string p;
    my::ok_packet ok;
    ok.status = my::status::autocommit;
    my::build_ok(p, my::cap::protocol_41, ok);
    return framed(p, seq);
}

}   // namespace

TEST_CASE("a statement prepared on one server connection runs on another: prepared there first, its types sent again")
{
    auto a = sql::make_mysql_adapter();
    fake_server f1, f2;
    f1.s = a->open_server(f1);
    sign_in_server(f1);
    f2.s = a->open_server(f2);
    sign_in_server(f2);
    client_side cs;
    REQUIRE(sign_in_client(*a, cs));
    // PREPARE on the first: the client is given its own id, not the server's 900.
    cs.c.s->client_bytes(framed("\x16" "SELECT ?", 0));
    cs.c.s->bound(*f1.s);
    auto sent = packets(f1.to_srv);
    REQUIRE(sent.size() == 1);
    f1.s->server_bytes(prepare_answer(900));
    auto got = packets(f1.to_cli);
    REQUIRE(got.size() == 2);
    my::prepare_ok po;
    REQUIRE(my::read_prepare_ok(got[0].second, my::cap::protocol_41, po));
    CHECK(po.stmt_id == 1);
    // An execution there with its types: the id becomes the server's.
    std::string ex("\x17\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01\x08\x00", 14);
    ex.append("\x2a\0\0\0\0\0\0\0", 8);
    cs.c.s->client_bytes(framed(ex, 0));
    sent = packets(f1.to_srv);
    REQUIRE(sent.size() == 1);
    uint32_t id = 0;
    REQUIRE(my::stmt_id_of(sent[0].second, id));
    CHECK(id == 900);
    f1.s->server_bytes(ok_answer(1));
    CHECK(packets(f1.to_cli).size() == 1);
    cs.c.s->unbound();

    // The next execution, without types, on the second connection: PREPARE there first, then the execution with
    // the second's id and the types the first was sent; nothing reaches the server before its PREPARE is answered.
    std::string again("\x17\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00", 12);
    again.append("\x2b\0\0\0\0\0\0\0", 8);
    cs.c.s->client_bytes(framed(again, 0));
    cs.c.s->bound(*f2.s);
    sent = packets(f2.to_srv);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].second == "\x16" "SELECT ?");
    f2.s->server_bytes(prepare_answer(7));
    CHECK(packets(f2.to_cli).empty());
    sent = packets(f2.to_srv);
    REQUIRE(sent.size() == 1);
    my::execute_view e;
    std::string why;
    REQUIRE(my::read_stmt_execute(sent[0].second, my::cap::protocol_41, 1, {}, e, why));
    CHECK(e.stmt_id == 7);
    CHECK(e.types_bound);
    CHECK(e.values == std::string("\x2b\0\0\0\0\0\0\0", 8));
    f2.s->server_bytes(ok_answer(1));
    got = packets(f2.to_cli);
    REQUIRE(got.size() == 1);
    CHECK(got[0].first == 1);
    CHECK(my::is_ok(got[0].second));
    CHECK(f2.ends.back() == sql::tx_state::idle);
    // CLOSE is the client's own; an execution after it is refused without a server.
    cs.c.s->unbound();
    cs.c.s->client_bytes(framed(std::string("\x19\x01\x00\x00\x00", 5), 0));
    cs.c.s->client_bytes(framed(again, 0));
    got = packets(cs.c.out);
    REQUIRE(got.size() == 1);
    my::err_packet er;
    REQUIRE(my::read_err(got[0].second, client_caps, er));
    CHECK(er.code == 1243);
}

TEST_CASE("a server connection: KILL QUERY for cancel, a reset swallowed whole, a ROLLBACK for a client gone mid-transaction")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    CHECK(f.s->cancel_is_query());
    CHECK(f.s->cancel_request("x") == "KILL QUERY 4242");
    f.s->reset();
    auto out = packets(f.to_srv);
    REQUIRE(out.size() == 3);
    CHECK(out[0].second == "\x1f");
    std::string p;
    my::ok_packet ok;
    my::build_ok(p, my::cap::protocol_41, ok);
    f.s->server_bytes(framed(p, 1) + framed(p, 1));
    CHECK_FALSE(f.reset);
    f.s->server_bytes(framed(p, 1));
    CHECK(f.reset);
    CHECK(f.to_cli.empty());
    f.s->abort_tx();
    out = packets(f.to_srv);
    REQUIRE(out.size() == 1);
    CHECK(out[0].second == "\x03ROLLBACK");
    f.s->server_bytes(framed(p, 1));
    REQUIRE(f.ends.size() == 1);
    CHECK(f.ends[0] == sql::tx_state::idle);
}

TEST_CASE("the core's own query: ? filled in quoted, its rows heard as text")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    struct sink final : sql::query_sink
    {
        std::vector<std::string> names, cells;
        bool ended{false}, good{false};
        uint64_t rows{0};
        void columns(const std::string_view* n, const uint32_t*, size_t k) override
        {
            for (size_t i = 0; i < k; ++i)
                names.emplace_back(n[i]);
        }
        void row(const std::string_view* v, const bool* nulls, size_t k) override
        {
            for (size_t i = 0; i < k; ++i)
                cells.push_back(nulls[i] ? "NULL" : std::string(v[i]));
        }
        void done(bool ok, std::string_view, uint64_t r, std::string_view, std::string_view) override
        {
            ended = true;
            good = ok;
            rows = r;
        }
    } s;
    const sql::query_param params[] = {{"it's", false}, {{}, true}};
    f.s->query("SELECT ? AS a, ? AS b, '?' AS c", params, 2, s);
    auto out = packets(f.to_srv);
    REQUIRE(out.size() == 1);
    CHECK(out[0].second == "\x03SELECT 'it''s' AS a, NULL AS b, '?' AS c");
    std::string ans, p;
    my::build_column_count(p, 0, 2);
    ans += framed(p, 1);
    for (const char* n : {"a", "b"})
    {
        my::column_def c;
        c.name = n;
        p.clear();
        my::build_column_def(p, 0, c);
        ans += framed(p, 2);
    }
    const my::value_view row[] = {{"it's", false}, {{}, true}};
    p.clear();
    my::build_text_row(p, row);
    ans += framed(p, 4);
    my::ok_packet ok;
    p.clear();
    my::build_ok(p, my::cap::protocol_41, ok, 0xfe);
    ans += framed(p, 5);
    f.s->server_bytes(ans);
    CHECK(s.ended);
    CHECK(s.good);
    CHECK(s.rows == 1);
    REQUIRE(s.names.size() == 2);
    CHECK(s.names[1] == "b");
    REQUIRE(s.cells.size() == 2);
    CHECK(s.cells[0] == "it's");
    CHECK(s.cells[1] == "NULL");
    REQUIRE(f.ends.size() == 1);
}

TEST_CASE("a MariaDB server: its greeting repeated to clients, mysql_native_password signing the pooler in")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f, true);
    client_side cs;
    greet(*a, cs);
    CHECK(cs.server_version == "11.8.10-MariaDB");
    CHECK_FALSE((cs.caps & my::cap::long_password));
}

TEST_CASE("a client that asked for compression: its commands opened, every answer after the sign-in compressed")
{
    auto a = sql::make_mysql_adapter();
    fake_server f;
    f.s = a->open_server(f);
    sign_in_server(f);
    client_side cs;
    REQUIRE(sign_in_client(*a, cs, client_caps | my::cap::compress));
    // The sign-in's OK was plain; from here on both ways go in compressed packets.
    std::string cmd;
    my::append_compressed(cmd, framed("\x03SELECT '" + std::string(200, 'x') + "'", 0), 0);
    // Cut in two, as a socket may deliver it: the rest the core keeps and hands in again.
    std::string held = cmd.substr(0, 10);
    const size_t used = cs.c.s->client_bytes(held);
    CHECK(used == 0);
    held += cmd.substr(10);
    CHECK(cs.c.s->client_bytes(held) == held.size());
    CHECK(cs.c.wants == 1);
    cs.c.s->bound(*f.s);
    auto sent = packets(f.to_srv);
    REQUIRE(sent.size() == 1);
    CHECK(sent[0].second == "\x03SELECT '" + std::string(200, 'x') + "'");
    std::string p;
    my::ok_packet ok;
    ok.status = my::status::autocommit;
    const std::string info(300, 'i');
    ok.info = info;
    my::build_ok(p, my::cap::protocol_41 | my::cap::session_track, ok);
    f.s->server_bytes(framed(p, 1));
    my::compressed_head h;
    REQUIRE(my::peek_compressed(f.to_cli, h));
    CHECK(h.raw_len > 0);
    CHECK(h.seq == 1);
    std::string opened;
    REQUIRE(my::open_compressed(h, std::string_view(f.to_cli).substr(my::compressed_header_bytes, h.len), opened, 1 << 20));
    auto got = packets(opened);
    REQUIRE(got.size() == 1);
    CHECK(got[0].first == 1);
    my::ok_packet r;
    REQUIRE(my::read_ok(got[0].second, client_caps, r));
    CHECK(r.info == ok.info);
}
