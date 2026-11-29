#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "runtime/sql/sql_pg_adapter.h"
#include "shared/crypto/sasl.h"
#include "shared/sql/pg_auth.h"
#include "shared/sql/pg_wire.h"
#include "shared/util/byte_codec.h"

namespace sql = socketley::sql;
namespace pg = socketley::sql::pg;
namespace sasl = socketley::sasl;
using namespace std::string_literals;

namespace
{

std::string be32(uint32_t v)
{
    std::string s;
    socketley::bytes::append_be32(s, v);
    return s;
}

std::string msg(char type, std::string_view body)
{
    return std::string(1, type) + be32(static_cast<uint32_t>(4 + body.size())) + std::string(body);
}

// The messages of a byte run as (type, body), the startup-phase single bytes 'S' and 'N' as themselves.
struct message
{
    char type;
    std::string body;
};
std::vector<message> messages(std::string_view in)
{
    std::vector<message> out;
    while (!in.empty())
    {
        const auto h = pg::peek(in);
        if (!h || h->len < 4 || in.size() < h->total())
        {
            out.push_back({'?', std::string(in)});
            break;
        }
        out.push_back({h->type, std::string(in.substr(pg::head_size, h->len - 4))});
        in.remove_prefix(h->total());
    }
    return out;
}
std::string types(const std::vector<message>& m)
{
    std::string t;
    for (const auto& x : m)
        t += x.type;
    return t;
}

// The core's side of a client connection, recording what the adapter does.
struct fake_client : sql::client_core
{
    std::string to_client_bytes, to_server_bytes;
    bool tls{false}, local{false}, quitted{false}, has_tls{false}, started_tls{false};
    std::string tls_first, negotiated, cert_user;
    std::string violated, cancel_key;
    sql::client_credential cred;
    std::vector<sql::sign_in> signed_ins;
    std::vector<sql::statement_facts> wants, statements;
    std::vector<std::string> want_texts, statement_texts;
    std::vector<sql::session_change> changes;
    std::function<void(bool, std::string)> pending_check;
    std::string checked_password;
    int failures{0};

    void to_client(std::string_view b) override { to_client_bytes.append(b); }
    bool start_tls(std::string_view first) override
    {
        started_tls = true;
        tls_first = std::string(first);
        if (has_tls)
            tls = true;
        return has_tls;
    }
    std::string_view alpn() const override { return negotiated; }
    std::string certificate_user() const override { return cert_user; }
    bool tls_available() const override { return has_tls; }
    bool is_tls() const override { return tls; }
    bool is_local() const override { return local; }
    uint32_t connection_id() const override { return 0x01020304; }
    std::string_view channel_binding() const override { return {}; }
    sql::client_credential credential_of(std::string_view) override { return cred; }
    void check_password(std::string_view, std::string_view password, std::function<void(bool, std::string)> done) override
    {
        checked_password = std::string(password);
        pending_check = std::move(done);
    }
    bool may_sign_in() override { return true; }
    void sign_in_failed(std::string_view, std::string_view) override { ++failures; }
    void signed_in(sql::sign_in who) override { signed_ins.push_back(std::move(who)); }
    void want_server(const sql::statement_facts& f) override
    {
        wants.push_back(f);
        want_texts.emplace_back(f.text);
    }
    void statement(const sql::statement_facts& f) override
    {
        statements.push_back(f);
        statement_texts.emplace_back(f.text);
    }
    void to_server(std::string_view b) override { to_server_bytes.append(b); }
    void session_changed(sql::session_change c) override { changes.push_back(c); }
    void cancel(std::string_view key) override { cancel_key = std::string(key); }
    void quit() override { quitted = true; }
    void violation(std::string_view why) override { violated = std::string(why); }
};

// The core's side of a server connection.
struct fake_server : sql::server_core
{
    std::string to_server_bytes, to_client_bytes, async_bytes, ready_key;
    bool is_ready{false}, resets{false};
    std::vector<sql::tx_state> tx_ends;
    std::vector<uint64_t> rows;
    std::vector<std::string> errors;
    std::string failed_why;

    void to_server(std::string_view b) override { to_server_bytes.append(b); }
    bool start_tls() override { return false; }
    std::string_view channel_binding() const override { return {}; }
    void ready(std::string_view key) override
    {
        is_ready = true;
        ready_key = std::string(key);
    }
    void failed(sql::failure, std::string_view why) override { failed_why = std::string(why); }
    void to_client(std::string_view b) override { to_client_bytes.append(b); }
    void tx_end(sql::tx_state s) override { tx_ends.push_back(s); }
    void statement_done(uint64_t r, std::string_view e) override
    {
        rows.push_back(r);
        if (!e.empty())
            errors.emplace_back(e);
    }
    void session_changed(sql::session_change) override {}
    void async_to_client(std::string_view b) override { async_bytes.append(b); }
    void reset_done() override { resets = true; }
};

// A client's startup packet; with an application name, the first server bound to it is sent a SET of it.
std::string startup(std::string_view user, std::string_view db, std::string_view app = {})
{
    const pg::kv params[] = {{"user", user}, {"database", db}, {"application_name", app}};
    std::string out;
    pg::build_startup(out, pg::version_3_0, params, app.empty() ? 2 : 3);
    return out;
}

const sasl::scram_credential& pencil()
{
    static const sasl::scram_credential c = sasl::scram_make(sasl::scram_hash::sha256, "pencil", "0123456789abcdef", 4096);
    return c;
}

// A client session signed in with SCRAM as libpq would, through `core`; accepted with an 8-byte key.
std::unique_ptr<sql::client_session> signed_in_client(sql::pg_adapter& a, fake_client& core)
{
    core.cred.known = true;
    core.cred.scram_sha256 = sasl::scram_text(pencil());
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    pg::scram_client libpq("pencil");
    const std::string_view mech = libpq.choose(m[0].body.substr(4));
    REQUIRE(mech == "SCRAM-SHA-256");
    std::string out;
    pg::build_sasl_initial(out, mech, libpq.client_first());
    core.to_client_bytes.clear();
    s->client_bytes(out);
    m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    std::string fin, why;
    REQUIRE(libpq.server_first(m[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    s->client_bytes(out);
    m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    REQUIRE(libpq.server_final(m[0].body.substr(4), why));
    REQUIRE(core.signed_ins.size() == 1);
    core.to_client_bytes.clear();
    s->accepted(be32(0x01020304) + "abcd");
    core.to_client_bytes.clear();
    return s;
}

// The server's answers to a pipeline, as Postgres writes them.
std::string ready(char status = 'I') { return msg('Z', std::string(1, status)); }
std::string complete(std::string_view tag) { return msg('C', std::string(tag) + "\0"s); }

}   // namespace

TEST_CASE("a client signs in with SCRAM as libpq does, as the user its startup named")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    CHECK(core.signed_ins[0].user == "alice");
    CHECK(core.signed_ins[0].database == "app");
    CHECK(core.signed_ins[0].method == "scram-sha-256");
    CHECK_FALSE(core.signed_ins[0].replication);
}

TEST_CASE("accepted() hands the client the core's key, the server's parameters and its own")
{
    sql::pg_adapter a;
    fake_server sc;
    auto server = a.open_server(sc);
    server->start("pooler", "app", "");
    server->server_bytes(msg('R', be32(0)) + msg('S', "server_version\0" "18.1\0"s) + msg('K', be32(7) + "wxyz") + ready());
    fake_client core;
    core.cred.known = true;
    core.cred.scram_sha256 = sasl::scram_text(pencil());
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app", "psql"));
    // Straight to the accept, past the exchange the previous case walks.
    pg::scram_client libpq("pencil");
    auto m = messages(core.to_client_bytes);
    std::string out;
    pg::build_sasl_initial(out, libpq.choose(m[0].body.substr(4)), libpq.client_first());
    core.to_client_bytes.clear();
    s->client_bytes(out);
    std::string fin, why;
    REQUIRE(libpq.server_first(messages(core.to_client_bytes)[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    s->client_bytes(out);
    core.to_client_bytes.clear();
    s->accepted(be32(0x01020304) + "abcd");
    m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "RSSKZ");
    CHECK(m[0].body == be32(0));
    CHECK(m[1].body == "server_version\0" "18.1\0"s);
    CHECK(m[2].body == "application_name\0psql\0"s);
    CHECK(m[3].body == be32(0x01020304) + "abcd");
    CHECK(m[4].body == "I");
}

TEST_CASE("a wrong SCRAM proof is refused with 28P01 and counted")
{
    sql::pg_adapter a;
    fake_client core;
    core.cred.known = true;
    core.cred.scram_sha256 = sasl::scram_text(pencil());
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    pg::scram_client libpq("not-pencil");
    auto m = messages(core.to_client_bytes);
    std::string out;
    pg::build_sasl_initial(out, libpq.choose(m[0].body.substr(4)), libpq.client_first());
    core.to_client_bytes.clear();
    s->client_bytes(out);
    std::string fin, why;
    REQUIRE(libpq.server_first(messages(core.to_client_bytes)[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    s->client_bytes(out);
    m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "E");
    pg::error_view e;
    REQUIRE(pg::read_error(m[0].body, e));
    CHECK(e.sqlstate == "28P01");
    CHECK(core.failures == 1);
    CHECK(core.quitted);
    CHECK(core.signed_ins.empty());
}

TEST_CASE("an unknown user meets a SCRAM exchange too, and fails it")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = a.open_client(core);
    s->client_bytes(startup("nobody", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    CHECK(socketley::bytes::load_be32(m[0].body.data()) == 10);
}

TEST_CASE("a cleartext password goes to the core's check over a local socket, and signs in when it holds")
{
    sql::pg_adapter a;
    fake_client core;
    core.local = true;
    core.cred.known = true;
    core.cred.password_hash = true;
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    CHECK(m[0].body == be32(3));
    std::string out;
    pg::build_password(out, "token-123");
    s->client_bytes(out);
    CHECK(core.checked_password == "token-123");
    REQUIRE(core.pending_check);
    CHECK(core.signed_ins.empty());
    core.pending_check(true, "admins");
    REQUIRE(core.signed_ins.size() == 1);
    CHECK(core.signed_ins[0].method == "token");
    CHECK(core.signed_ins[0].groups == "admins");
}

TEST_CASE("a check that answers after the session is gone does nothing")
{
    sql::pg_adapter a;
    fake_client core;
    core.local = true;
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    std::string out;
    pg::build_password(out, "pw");
    s->client_bytes(out);
    auto check = core.pending_check;
    s.reset();
    check(true, {});
    CHECK(core.signed_ins.empty());
}

TEST_CASE("an account with only a scrypt line over a public connection is told to write a SCRAM credential")
{
    sql::pg_adapter a;
    fake_client core;
    core.cred.known = true;
    core.cred.password_hash = true;
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "E");
    pg::error_view e;
    REQUIRE(pg::read_error(m[0].body, e));
    CHECK(e.sqlstate == "28P01");
    CHECK(std::string(e.message).find("sql passwd") != std::string::npos);
    CHECK(core.quitted);
}

TEST_CASE("SSLRequest without TLS is answered N, GSSENCRequest N, and bytes behind an SSLRequest end the connection")
{
    {
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        std::string ssl;
        pg::build_ssl_request(ssl);
        s->client_bytes(ssl);
        CHECK(core.to_client_bytes == "N");
        core.to_client_bytes.clear();
        s->client_bytes(startup("alice", "app"));
        CHECK(types(messages(core.to_client_bytes)) == "R");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        const std::string gss = be32(8) + be32(pg::gssenc_request_code);
        s->client_bytes(gss + startup("alice", "app"));
        CHECK(core.to_client_bytes.substr(0, 1) == "N");
        CHECK(types(messages(core.to_client_bytes.substr(1))) == "R");
    }
    {
        // CVE-2021-23214: what follows an SSLRequest in the same read was sent before any handshake.
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        std::string ssl;
        pg::build_ssl_request(ssl);
        s->client_bytes(ssl + startup("alice", "app"));
        CHECK_FALSE(core.violated.empty());
        CHECK(core.to_client_bytes.empty());
    }
    {
        // The startup packet in two pieces.
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        const std::string p = startup("alice", "app");
        s->client_bytes(p.substr(0, 3));
        CHECK(core.to_client_bytes.empty());
        s->client_bytes(p.substr(3, 7));
        CHECK(core.to_client_bytes.empty());
        s->client_bytes(p.substr(10));
        CHECK(types(messages(core.to_client_bytes)) == "R");
    }
}

TEST_CASE("a CancelRequest is the core's to find, by the key as the client sent it")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = a.open_client(core);
    std::string c;
    pg::build_cancel(c, 0x01020304, "abcd");
    s->client_bytes(c);
    CHECK(core.cancel_key == be32(0x01020304) + "abcd");
    CHECK(core.quitted);
}

TEST_CASE("a protocol newer than 3.2 or a _pq_ option is answered with NegotiateProtocolVersion")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = a.open_client(core);
    const pg::kv params[] = {{"user", "alice"}, {"_pq_.compress", "zstd"}};
    std::string out;
    pg::build_startup(out, (3u << 16) | 5, params, 2);
    s->client_bytes(out);
    const auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "vR");
    CHECK(m[0].body == be32(2) + be32(1) + "_pq_.compress\0"s);
}

TEST_CASE("a simple query waits for a server, goes to it whole, and its answer ends the transaction")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "SELECT 1\0"s));
    REQUIRE(core.want_texts.size() == 1);
    CHECK(core.want_texts[0] == "SELECT 1");
    CHECK(core.to_server_bytes.empty());
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    CHECK(core.to_server_bytes == msg('Q', "SELECT 1\0"s));
    // The first statement was told the core by want_server, not again by statement().
    CHECK(core.statements.empty());
    server->server_bytes(msg('T', "\0\x01?column?\0"s + std::string(18, '\0')) + msg('D', "\0\x01"s + be32(1) + "1") +
                         complete("SELECT 1") + ready());
    CHECK(types(messages(sc.to_client_bytes)) == "TDCZ");
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.tx_ends[0] == sql::tx_state::idle);
    CHECK(sc.rows == std::vector<uint64_t>{1});
}

TEST_CASE("a DataRow larger than one read passes through in pieces")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "SELECT big\0"s));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    const std::string row = msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'x'));
    const std::string all = row + complete("SELECT 1") + ready();
    for (size_t at = 0; at < all.size(); at += 4096)
        server->server_bytes(std::string_view(all).substr(at, 4096));
    CHECK(sc.to_client_bytes == all);
    CHECK(sc.tx_ends.size() == 1);
}

TEST_CASE("a transaction keeps its server until ReadyForQuery says idle")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "BEGIN\0"s));
    REQUIRE(core.wants.size() == 1);
    CHECK(core.wants[0].begins_tx);
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    server->server_bytes(complete("BEGIN") + ready('T'));
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.tx_ends[0] == sql::tx_state::in_tx);
    CHECK(s->state() == sql::tx_state::in_tx);
    s->client_bytes(msg('Q', "INSERT INTO t VALUES (1)\0"s));
    REQUIRE(core.statement_texts.size() == 1);
    CHECK(core.statement_texts[0] == "INSERT INTO t VALUES (1)");
    server->server_bytes(complete("INSERT 0 1") + ready('T'));
    s->client_bytes(msg('Q', "COMMIT\0"s));
    server->server_bytes(complete("COMMIT") + ready('I'));
    CHECK(sc.tx_ends.back() == sql::tx_state::idle);
    CHECK(s->state() == sql::tx_state::idle);
}

TEST_CASE("a named statement is renamed for the server, parsed again where it is missing, and answered in order")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    const std::string parse = msg('P', "s1\0SELECT $1\0\0\x01"s + be32(23));
    const std::string bind = msg('B', "\0s1\0\0\0\0\x01"s + be32(1) + "7" + "\0\0"s);
    const std::string exec = msg('E', "\0"s + be32(0));
    const std::string sync = msg('S', "");
    s->client_bytes(parse + bind + exec + sync);
    REQUIRE(core.wants.size() == 1);
    CHECK(core.want_texts[0] == "SELECT $1");
    fake_server one;
    auto first = a.open_server(one);
    s->bound(*first);
    auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "PBES");
    pg::parse_view pv;
    REQUIRE(pg::read_parse(sent[0].body, pv));
    CHECK(pv.name.substr(0, 3) == "sk_");
    CHECK(pv.name.size() == 19);
    const std::string sk(pv.name);
    pg::bind_view bv;
    REQUIRE(pg::read_bind(sent[1].body, bv));
    CHECK(bv.statement == sk);
    first->server_bytes(msg('1', "") + msg('2', "") + msg('D', "\0\x01"s + be32(1) + "7") + complete("SELECT 1") + ready());
    CHECK(types(messages(one.to_client_bytes)) == "12DCZ");
    CHECK(one.tx_ends.size() == 1);
    s->unbound();

    // The next transaction on another server: the statement is parsed there first and its ParseComplete swallowed.
    core.to_server_bytes.clear();
    s->client_bytes(bind + exec + sync);
    REQUIRE(core.wants.size() == 2);
    const size_t told = core.statements.size();
    fake_server two;
    auto second = a.open_server(two);
    s->bound(*second);
    sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "PBES");
    REQUIRE(pg::read_parse(sent[0].body, pv));
    CHECK(pv.name == sk);
    CHECK(pv.query == "SELECT $1");
    second->server_bytes(msg('1', "") + msg('2', "") + msg('D', "\0\x01"s + be32(1) + "7") + complete("SELECT 1") + ready());
    CHECK(types(messages(two.to_client_bytes)) == "2DCZ");
    // The Bind that wanted the server was told the core once.
    CHECK(core.statements.size() == told);
    s->unbound();

    // The same statement parsed again on a server that holds it: nothing is sent for it, ParseComplete is made here.
    core.to_server_bytes.clear();
    s->client_bytes(parse + sync);
    s->bound(*second);
    sent = messages(core.to_server_bytes);
    CHECK(types(sent) == "S");
    second->server_bytes(ready());
    CHECK(types(messages(two.to_client_bytes)).substr(4) == "1Z");
}

TEST_CASE("a Close of a named statement while idle is answered by the pooler, and a Bind of it then fails on the server")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('C', "Ss1\0"s));
    CHECK(types(messages(core.to_client_bytes)) == "3");
    CHECK(core.wants.empty());
    // A name this client never prepared reaches the server as one no server holds.
    s->client_bytes(msg('B', "\0s1\0\0\0\0\0\0\0"s) + msg('S', ""));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    const auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "BS");
    pg::bind_view bv;
    REQUIRE(pg::read_bind(sent[0].body, bv));
    CHECK(bv.statement == "sk_unknown");
}

TEST_CASE("an error in a pipeline skips the server's answers to Sync, and the client reads the error and Z")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('P', "\0SELECT nope\0\0\0"s) + msg('B', "\0\0\0\0\0\0\0\0"s) + msg('E', "\0"s + be32(0)) +
                    msg('S', ""));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    std::string err;
    pg::build_error(err, "ERROR", "42703", "column \"nope\" does not exist");
    server->server_bytes(err + ready());
    CHECK(types(messages(sc.to_client_bytes)) == "EZ");
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.errors == std::vector<std::string>{"42"});
}

TEST_CASE("a SET is carried to the next server in one swallowed query, and taken back by a rollback")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "SET search_path = app, public\0"s));
    fake_server one;
    auto first = a.open_server(one);
    s->bound(*first);
    first->server_bytes(complete("SET") + ready());
    s->unbound();

    core.to_server_bytes.clear();
    s->client_bytes(msg('Q', "SELECT 1\0"s));
    fake_server two;
    auto second = a.open_server(two);
    s->bound(*second);
    auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "QQ");
    std::string_view text;
    REQUIRE(pg::read_query(sent[0].body, text));
    CHECK(text == "SET search_path = app, public;");
    second->server_bytes(complete("SET") + ready() + complete("SELECT 1") + ready());
    CHECK(types(messages(two.to_client_bytes)) == "CZ");
    REQUIRE(two.tx_ends.size() == 1);
    s->unbound();

    // The same server again: it holds the client's state, nothing is sent ahead.
    core.to_server_bytes.clear();
    s->client_bytes(msg('Q', "BEGIN\0"s));
    s->bound(*second);
    CHECK(types(messages(core.to_server_bytes)) == "Q");
    second->server_bytes(complete("BEGIN") + ready('T'));
    // A SET inside a transaction that rolls back is taken back as the server takes it back.
    s->client_bytes(msg('Q', "SET statement_timeout = 5\0"s));
    second->server_bytes(complete("SET") + ready('T'));
    s->client_bytes(msg('Q', "ROLLBACK\0"s));
    second->server_bytes(complete("ROLLBACK") + ready('I'));
    s->unbound();
    core.to_server_bytes.clear();
    s->client_bytes(msg('Q', "SELECT 2\0"s));
    fake_server three;
    auto third = a.open_server(three);
    s->bound(*third);
    sent = messages(core.to_server_bytes);
    REQUIRE(sent.size() == 2);
    REQUIRE(pg::read_query(sent[0].body, text));
    CHECK(text == "SET search_path = app, public;");

    // RESET takes a parameter back off the next server.
    third->server_bytes(complete("SET") + ready() + complete("SELECT 1") + ready());
    s->client_bytes(msg('Q', "RESET search_path\0"s));
    third->server_bytes(complete("RESET") + ready());
    s->unbound();
    core.to_server_bytes.clear();
    s->client_bytes(msg('Q', "SELECT 3\0"s));
    s->bound(*first);
    sent = messages(core.to_server_bytes);
    REQUIRE(sent.size() == 2);
    REQUIRE(pg::read_query(sent[0].body, text));
    CHECK(text == "RESET search_path;");
}

TEST_CASE("a client gone mid-transaction leaves the server rolled back, its answers swallowed")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "BEGIN\0"s));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    server->server_bytes(complete("BEGIN") + ready('T'));
    sc.to_client_bytes.clear();
    s->client_bytes(msg('Q', "SELECT pg_sleep(10)\0"s));
    s.reset();
    server->abort_tx();
    const auto sent = messages(sc.to_server_bytes);
    REQUIRE(sent.size() >= 2);
    CHECK(sent[sent.size() - 2].type == 'S');
    CHECK(sent.back().type == 'Q');
    CHECK(sent.back().body == "ROLLBACK\0"s);
    sc.tx_ends.clear();
    std::string canceled;
    pg::build_error(canceled, "ERROR", "57014", "canceling statement due to user request");
    server->server_bytes(canceled + ready('E') + ready('E') + complete("ROLLBACK") + ready('I'));
    CHECK(sc.to_client_bytes.empty());
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.tx_ends[0] == sql::tx_state::idle);
}

TEST_CASE("reset() sends DISCARD ALL and forgets the server's statements and parameters")
{
    sql::pg_adapter a;
    fake_server sc;
    auto server = a.open_server(sc);
    server->reset();
    CHECK(sc.to_server_bytes == msg('Q', "DISCARD ALL\0"s));
    server->server_bytes(complete("DISCARD ALL") + ready());
    CHECK(sc.resets);
    CHECK(sc.to_client_bytes.empty());
}

TEST_CASE("the pooler signs in to a server with SCRAM, md5 or cleartext, and reports its key")
{
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "appdb", "pencil");
        // The startup packet has no type byte; its parameters name the user and the database.
        pg::startup_view v;
        std::string why;
        REQUIRE(pg::read_startup(sc.to_server_bytes, v, why));
        CHECK(v.get("user") == "app");
        CHECK(v.get("database") == "appdb");
        sc.to_server_bytes.clear();
        // Postgres' side of the exchange.
        sasl::scram_server pgsrv(sasl::scram_hash::sha256);
        pgsrv.take_user("app");
        server->server_bytes(msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
        auto m = messages(sc.to_server_bytes);
        REQUIRE(types(m) == "p");
        const size_t nul = m[0].body.find('\0');
        REQUIRE(m[0].body.substr(0, nul) == "SCRAM-SHA-256");
        std::string user;
        REQUIRE(pgsrv.client_first(std::string_view(m[0].body).substr(nul + 5), user, why));
        sc.to_server_bytes.clear();
        server->server_bytes(msg('R', be32(11) + pgsrv.server_first(pencil())));
        m = messages(sc.to_server_bytes);
        REQUIRE(types(m) == "p");
        std::string server_final;
        REQUIRE(pgsrv.client_final(m[0].body, server_final, why));
        server->server_bytes(msg('R', be32(12) + server_final) + msg('R', be32(0)) + msg('K', be32(9) + "abcd") + ready());
        CHECK(sc.is_ready);
        CHECK(sc.ready_key == be32(9) + "abcd");
        CHECK(server->cancel_request(sc.ready_key) == be32(16) + be32(pg::cancel_request_code) + be32(9) + "abcd");
    }
    {
        // A server that says OK without SCRAM's last message never proved it holds the credential.
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "appdb", "pencil");
        server->server_bytes(msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
        server->server_bytes(msg('R', be32(0)));
        CHECK_FALSE(sc.failed_why.empty());
        CHECK_FALSE(sc.is_ready);
    }
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("postgres", "x", "secret");
        sc.to_server_bytes.clear();
        server->server_bytes(msg('R', be32(5) + "\x01\x02\x03\x04"));
        CHECK(sc.to_server_bytes == msg('p', "md5bb41a296aab6baccb36ff243a562abff\0"s));
        sc.to_server_bytes.clear();
        server->server_bytes(msg('R', be32(3)));
        CHECK(sc.to_server_bytes == msg('p', "secret\0"s));
    }
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "x", "pw");
        std::string err;
        pg::build_error(err, "FATAL", "28P01", "password authentication failed for user \"app\"");
        server->server_bytes(err);
        CHECK(sc.failed_why.find("password authentication failed") != std::string::npos);
    }
}

namespace
{
struct recording_sink : sql::query_sink
{
    std::vector<std::string> names;
    std::vector<uint32_t> oids;
    std::vector<std::vector<std::string>> rows;
    bool finished{false}, ok{false};
    std::string tag, code, message;
    uint64_t count{0};

    void columns(const std::string_view* n, const uint32_t* t, size_t k) override
    {
        for (size_t i = 0; i < k; ++i)
        {
            names.emplace_back(n[i]);
            oids.push_back(t[i]);
        }
    }
    void row(const std::string_view* v, const bool* nulls, size_t k) override
    {
        std::vector<std::string> r;
        for (size_t i = 0; i < k; ++i)
            r.push_back(nulls[i] ? std::string("<null>") : std::string(v[i]));
        rows.push_back(std::move(r));
    }
    void done(bool o, std::string_view t, uint64_t c, std::string_view e, std::string_view m) override
    {
        finished = true;
        ok = o;
        tag = std::string(t);
        count = c;
        code = std::string(e);
        message = std::string(m);
    }
};

std::string row_desc(std::string_view name, uint32_t oid)
{
    return msg('T', "\0\x01"s + std::string(name) + "\0"s + be32(0) + "\0\0"s + be32(oid) + "\xff\xff"s + be32(0xffffffff) + "\0\0"s);
}
}   // namespace

TEST_CASE("the core's own query runs as a simple query without parameters and its rows reach the sink")
{
    sql::pg_adapter a;
    fake_server sc;
    auto server = a.open_server(sc);
    recording_sink sink;
    server->query("SELECT pg_is_in_recovery()", nullptr, 0, sink);
    CHECK(sc.to_server_bytes == msg('Q', "SELECT pg_is_in_recovery()\0"s));
    server->server_bytes(row_desc("pg_is_in_recovery", 16) + msg('D', "\0\x01"s + be32(1) + "f") + complete("SELECT 1") + ready());
    REQUIRE(sink.finished);
    CHECK(sink.ok);
    CHECK(sink.names == std::vector<std::string>{"pg_is_in_recovery"});
    CHECK(sink.oids == std::vector<uint32_t>{16});
    REQUIRE(sink.rows.size() == 1);
    CHECK(sink.rows[0][0] == "f");
    CHECK(a.is_primary(sink.rows[0][0]));
    CHECK(sink.tag == "SELECT 1");
    CHECK(sink.count == 1);
    CHECK(sc.to_client_bytes.empty());
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.tx_ends[0] == sql::tx_state::idle);
}

TEST_CASE("the core's own query with parameters is Parse, Bind, Describe, Execute and Sync, its error at the sink")
{
    sql::pg_adapter a;
    fake_server sc;
    auto server = a.open_server(sc);
    recording_sink sink;
    const sql::query_param params[] = {{"42", false}, {{}, true}};
    server->query("SELECT $1::int, $2::text", params, 2, sink);
    const auto sent = messages(sc.to_server_bytes);
    REQUIRE(types(sent) == "PBDES");
    CHECK(sent[1].body == "\0\0\0\0\0\x02"s + be32(2) + "42" + be32(0xffffffff) + "\0\0"s);
    server->server_bytes(msg('1', "") + msg('2', "") + row_desc("int4", 23) + msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'r')).substr(0, 7));
    server->server_bytes(msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'r')).substr(7) + complete("SELECT 1") + ready());
    REQUIRE(sink.finished);
    CHECK(sink.ok);
    REQUIRE(sink.rows.size() == 1);
    CHECK(sink.rows[0][0].size() == 100000);

    recording_sink bad;
    sc.to_server_bytes.clear();
    server->query("SELECT nope($1)", params, 1, bad);
    std::string err;
    pg::build_error(err, "ERROR", "42883", "function nope does not exist");
    server->server_bytes(err + ready());
    REQUIRE(bad.finished);
    CHECK_FALSE(bad.ok);
    CHECK(bad.code == "42883");
    CHECK(bad.message == "function nope does not exist");
    CHECK(sc.tx_ends.size() == 2);
}

TEST_CASE("the core's answer to a statement it took is a table, its tag and ReadyForQuery")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    s->client_bytes(msg('Q', "SHOW POOLS\0"s));
    REQUIRE(core.want_texts.size() == 1);
    const std::string_view names[] = {"database", "user"};
    const std::string_view cells[] = {"app", "alice", "app", "bob"};
    s->answer_rows(names, 2, cells, 2, "SHOW");
    const auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "TDDCZ");
    CHECK(m[1].body == "\0\x02"s + be32(3) + "app" + be32(5) + "alice");
    CHECK(m[3].body == "SHOW\0"s);
    // Nothing was kept for a server.
    fake_server sc;
    auto server = a.open_server(sc);
    core.to_server_bytes.clear();
    s->client_bytes(msg('Q', "SHOW STATS\0"s));
    s->bound(*server);
    CHECK(core.to_server_bytes == msg('Q', "SHOW STATS\0"s));
}

TEST_CASE("direct TLS hands the core the ClientHello and serves only a client that asked for postgresql by ALPN")
{
    const std::string hello = "\x16\x03\x01\x00\x05hello"s;
    {
        sql::pg_adapter a;
        fake_client core;
        core.has_tls = true;
        auto s = a.open_client(core);
        s->client_bytes(hello);
        CHECK(core.started_tls);
        CHECK(core.tls_first == hello);
        core.negotiated = "postgresql";
        s->client_bytes(startup("alice", "app"));
        CHECK(types(messages(core.to_client_bytes)) == "R");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        core.has_tls = true;
        auto s = a.open_client(core);
        s->client_bytes(hello);
        s->client_bytes(startup("alice", "app"));
        CHECK_FALSE(core.violated.empty());
        CHECK(types(messages(core.to_client_bytes)) == "E");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        s->client_bytes(hello);
        CHECK_FALSE(core.violated.empty());
    }
    {
        // SSLRequest with TLS: S, then the handshake.
        sql::pg_adapter a;
        fake_client core;
        core.has_tls = true;
        auto s = a.open_client(core);
        std::string ssl;
        pg::build_ssl_request(ssl);
        s->client_bytes(ssl);
        CHECK(core.to_client_bytes == "S");
        CHECK(core.started_tls);
        CHECK(core.tls_first.empty());
    }
}

TEST_CASE("a verified client certificate naming the user signs it in, another name does not")
{
    sql::pg_adapter a;
    fake_client core;
    core.tls = true;
    core.cert_user = "alice";
    auto s = a.open_client(core);
    s->client_bytes(startup("alice", "app"));
    REQUIRE(core.signed_ins.size() == 1);
    CHECK(core.signed_ins[0].method == "cert");
    fake_client other;
    other.tls = true;
    other.cert_user = "mallory";
    auto t = a.open_client(other);
    t->client_bytes(startup("alice", "app"));
    CHECK(other.signed_ins.empty());
    CHECK(types(messages(other.to_client_bytes)) == "R");
}

TEST_CASE("the adapter's constants")
{
    sql::pg_adapter a;
    CHECK(a.unix_name(6432) == ".s.PGSQL.6432");
    CHECK(a.is_console("socketley"));
    CHECK(a.is_console("pgbouncer"));
    CHECK_FALSE(a.is_console("app"));
    CHECK(a.default_port() == 5432);
    CHECK(std::string(a.name()) == "postgres");
}
