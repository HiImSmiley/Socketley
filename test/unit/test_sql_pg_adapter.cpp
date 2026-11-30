#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <functional>
#include <map>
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
bool& tls_took_buffer();

struct fake_client : sql::client_core
{
    std::string to_client_bytes, to_server_bytes;
    bool tls{false}, local{false}, quitted{false}, has_tls{false}, started_tls{false};
    std::string tls_first, negotiated, cert_user, refuse_text;
    std::vector<std::string> judged, normalized;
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
    sql::judgement judge(const sql::statement_facts& f) override
    {
        judged.emplace_back(f.text);
        normalized.emplace_back(f.normalized);
        sql::judgement j;
        if (!refuse_text.empty() && std::string_view(f.text).find(refuse_text) != std::string_view::npos)
        {
            j.refuse = true;
            j.text = "refused by rule 3";
        }
        return j;
    }
    bool kill(uint32_t, bool) override { return false; }
    // As the core: the plain answer goes out first, and every byte the session did not consume is the handshake's.
    bool start_tls(std::string_view plain_answer) override
    {
        started_tls = true;
        tls_first = std::string(plain_answer);
        if (!has_tls)
            return false;
        to_client_bytes.append(plain_answer);
        tls = true;
        tls_took_buffer() = true;
        return true;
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
    bool tls_wanted() const override { return false; }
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
bool& tls_took_buffer()
{
    static bool took = false;
    return took;
}

// The core's buffer: what a session did not consume is handed in again with the next bytes.
std::map<const void*, std::string>& pending()
{
    static std::map<const void*, std::string> p;
    return p;
}
void feed(sql::client_session& s, std::string_view bytes)
{
    std::string& in = pending()[&s];
    in.append(bytes);
    tls_took_buffer() = false;
    const size_t used = s.client_bytes(in);
    REQUIRE(used <= in.size());
    in.erase(0, used);
    if (tls_took_buffer())
        in.clear();
}
void feed(sql::server_session& s, std::string_view bytes)
{
    std::string& in = pending()[&s];
    in.append(bytes);
    const size_t used = s.server_bytes(in);
    REQUIRE(used <= in.size());
    in.erase(0, used);
}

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
    feed(*s, startup("alice", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    pg::scram_client libpq("pencil");
    const std::string_view mech = libpq.choose(m[0].body.substr(4));
    REQUIRE(mech == "SCRAM-SHA-256");
    std::string out;
    pg::build_sasl_initial(out, mech, libpq.client_first());
    core.to_client_bytes.clear();
    feed(*s, out);
    m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    std::string fin, why;
    REQUIRE(libpq.server_first(m[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    feed(*s, out);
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
    server->start("pooler", "app", "", {});
    feed(*server, msg('R', be32(0)) + msg('S', "server_version\0" "18.1\0"s) + msg('K', be32(7) + "wxyz") + ready());
    fake_client core;
    core.cred.known = true;
    core.cred.scram_sha256 = sasl::scram_text(pencil());
    auto s = a.open_client(core);
    feed(*s, startup("alice", "app", "psql"));
    // Straight to the accept, past the exchange the previous case walks.
    pg::scram_client libpq("pencil");
    auto m = messages(core.to_client_bytes);
    std::string out;
    pg::build_sasl_initial(out, libpq.choose(m[0].body.substr(4)), libpq.client_first());
    core.to_client_bytes.clear();
    feed(*s, out);
    std::string fin, why;
    REQUIRE(libpq.server_first(messages(core.to_client_bytes)[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    feed(*s, out);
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
    feed(*s, startup("alice", "app"));
    pg::scram_client libpq("not-pencil");
    auto m = messages(core.to_client_bytes);
    std::string out;
    pg::build_sasl_initial(out, libpq.choose(m[0].body.substr(4)), libpq.client_first());
    core.to_client_bytes.clear();
    feed(*s, out);
    std::string fin, why;
    REQUIRE(libpq.server_first(messages(core.to_client_bytes)[0].body.substr(4), fin, why));
    out.clear();
    pg::build_sasl_response(out, fin);
    core.to_client_bytes.clear();
    feed(*s, out);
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
    feed(*s, startup("nobody", "app"));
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
    feed(*s, startup("alice", "app"));
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "R");
    CHECK(m[0].body == be32(3));
    std::string out;
    pg::build_password(out, "token-123");
    feed(*s, out);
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
    feed(*s, startup("alice", "app"));
    std::string out;
    pg::build_password(out, "pw");
    feed(*s, out);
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
    feed(*s, startup("alice", "app"));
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
        feed(*s, ssl);
        CHECK(core.to_client_bytes == "N");
        core.to_client_bytes.clear();
        feed(*s, startup("alice", "app"));
        CHECK(types(messages(core.to_client_bytes)) == "R");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        const std::string gss = be32(8) + be32(pg::gssenc_request_code);
        feed(*s, gss + startup("alice", "app"));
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
        feed(*s, ssl + startup("alice", "app"));
        CHECK_FALSE(core.violated.empty());
        CHECK(core.to_client_bytes.empty());
    }
    {
        // The startup packet in two pieces.
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        const std::string p = startup("alice", "app");
        feed(*s, p.substr(0, 3));
        CHECK(core.to_client_bytes.empty());
        feed(*s, p.substr(3, 7));
        CHECK(core.to_client_bytes.empty());
        feed(*s, p.substr(10));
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
    feed(*s, c);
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
    feed(*s, out);
    const auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "vR");
    CHECK(m[0].body == be32(2) + be32(1) + "_pq_.compress\0"s);
}

TEST_CASE("a simple query waits for a server, goes to it whole, and its answer ends the transaction")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    feed(*s, msg('Q', "SELECT 1\0"s));
    REQUIRE(core.want_texts.size() == 1);
    CHECK(core.want_texts[0] == "SELECT 1");
    CHECK(core.to_server_bytes.empty());
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    CHECK(core.to_server_bytes == msg('Q', "SELECT 1\0"s));
    // The first statement was told the core by want_server, not again by statement().
    CHECK(core.statements.empty());
    feed(*server, msg('T', "\0\x01?column?\0"s + std::string(18, '\0')) + msg('D', "\0\x01"s + be32(1) + "1") +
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
    feed(*s, msg('Q', "SELECT big\0"s));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    const std::string row = msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'x'));
    const std::string all = row + complete("SELECT 1") + ready();
    for (size_t at = 0; at < all.size(); at += 4096)
        feed(*server, std::string_view(all).substr(at, 4096));
    CHECK(sc.to_client_bytes == all);
    CHECK(sc.tx_ends.size() == 1);
}

TEST_CASE("a transaction keeps its server until ReadyForQuery says idle")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    feed(*s, msg('Q', "BEGIN\0"s));
    REQUIRE(core.wants.size() == 1);
    CHECK(core.wants[0].begins_tx);
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    feed(*server, complete("BEGIN") + ready('T'));
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.tx_ends[0] == sql::tx_state::in_tx);
    CHECK(s->state() == sql::tx_state::in_tx);
    feed(*s, msg('Q', "INSERT INTO t VALUES (1)\0"s));
    REQUIRE(core.statement_texts.size() == 1);
    CHECK(core.statement_texts[0] == "INSERT INTO t VALUES (1)");
    feed(*server, complete("INSERT 0 1") + ready('T'));
    feed(*s, msg('Q', "COMMIT\0"s));
    feed(*server, complete("COMMIT") + ready('I'));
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
    feed(*s, parse + bind + exec + sync);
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
    feed(*first, msg('1', "") + msg('2', "") + msg('D', "\0\x01"s + be32(1) + "7") + complete("SELECT 1") + ready());
    CHECK(types(messages(one.to_client_bytes)) == "12DCZ");
    CHECK(one.tx_ends.size() == 1);
    s->unbound();

    // The next transaction on another server: the statement is parsed there first and its ParseComplete swallowed.
    core.to_server_bytes.clear();
    feed(*s, bind + exec + sync);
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
    feed(*second, msg('1', "") + msg('2', "") + msg('D', "\0\x01"s + be32(1) + "7") + complete("SELECT 1") + ready());
    CHECK(types(messages(two.to_client_bytes)) == "2DCZ");
    // The Bind that wanted the server was told the core once.
    CHECK(core.statements.size() == told);
    s->unbound();

    // The same statement parsed again on a server that holds it: nothing is sent for it, ParseComplete is made here.
    core.to_server_bytes.clear();
    feed(*s, parse + sync);
    s->bound(*second);
    sent = messages(core.to_server_bytes);
    CHECK(types(sent) == "S");
    feed(*second, ready());
    CHECK(types(messages(two.to_client_bytes)).substr(4) == "1Z");
}

TEST_CASE("a Close of a named statement while idle is answered by the pooler, and a Bind of it then fails on the server")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    feed(*s, msg('C', "Ss1\0"s));
    CHECK(types(messages(core.to_client_bytes)) == "3");
    CHECK(core.wants.empty());
    // A name this client never prepared reaches the server as one no server holds.
    feed(*s, msg('B', "\0s1\0\0\0\0\0\0\0"s) + msg('S', ""));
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
    feed(*s, msg('P', "\0SELECT nope\0\0\0"s) + msg('B', "\0\0\0\0\0\0\0\0"s) + msg('E', "\0"s + be32(0)) +
                    msg('S', ""));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    std::string err;
    pg::build_error(err, "ERROR", "42703", "column \"nope\" does not exist");
    feed(*server, err + ready());
    CHECK(types(messages(sc.to_client_bytes)) == "EZ");
    REQUIRE(sc.tx_ends.size() == 1);
    CHECK(sc.errors == std::vector<std::string>{"42"});
}

TEST_CASE("a SET is carried to the next server in one swallowed query, and taken back by a rollback")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    feed(*s, msg('Q', "SET search_path = app, public\0"s));
    fake_server one;
    auto first = a.open_server(one);
    s->bound(*first);
    feed(*first, complete("SET") + ready());
    s->unbound();

    core.to_server_bytes.clear();
    feed(*s, msg('Q', "SELECT 1\0"s));
    fake_server two;
    auto second = a.open_server(two);
    s->bound(*second);
    auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "QQ");
    std::string_view text;
    REQUIRE(pg::read_query(sent[0].body, text));
    CHECK(text == "SET search_path = app, public;");
    feed(*second, complete("SET") + ready() + complete("SELECT 1") + ready());
    CHECK(types(messages(two.to_client_bytes)) == "CZ");
    REQUIRE(two.tx_ends.size() == 1);
    s->unbound();

    // The same server again: it holds the client's state, nothing is sent ahead.
    core.to_server_bytes.clear();
    feed(*s, msg('Q', "BEGIN\0"s));
    s->bound(*second);
    CHECK(types(messages(core.to_server_bytes)) == "Q");
    feed(*second, complete("BEGIN") + ready('T'));
    // A SET inside a transaction that rolls back is taken back as the server takes it back.
    feed(*s, msg('Q', "SET statement_timeout = 5\0"s));
    feed(*second, complete("SET") + ready('T'));
    feed(*s, msg('Q', "ROLLBACK\0"s));
    feed(*second, complete("ROLLBACK") + ready('I'));
    s->unbound();
    core.to_server_bytes.clear();
    feed(*s, msg('Q', "SELECT 2\0"s));
    fake_server three;
    auto third = a.open_server(three);
    s->bound(*third);
    sent = messages(core.to_server_bytes);
    REQUIRE(sent.size() == 2);
    REQUIRE(pg::read_query(sent[0].body, text));
    CHECK(text == "SET search_path = app, public;");

    // RESET takes a parameter back off the next server.
    feed(*third, complete("SET") + ready() + complete("SELECT 1") + ready());
    feed(*s, msg('Q', "RESET search_path\0"s));
    feed(*third, complete("RESET") + ready());
    s->unbound();
    core.to_server_bytes.clear();
    feed(*s, msg('Q', "SELECT 3\0"s));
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
    feed(*s, msg('Q', "BEGIN\0"s));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    feed(*server, complete("BEGIN") + ready('T'));
    sc.to_client_bytes.clear();
    feed(*s, msg('Q', "SELECT pg_sleep(10)\0"s));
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
    feed(*server, canceled + ready('E') + ready('E') + complete("ROLLBACK") + ready('I'));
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
    feed(*server, complete("DISCARD ALL") + ready());
    CHECK(sc.resets);
    CHECK(sc.to_client_bytes.empty());
}

TEST_CASE("the pooler signs in to a server with SCRAM, md5 or cleartext, and reports its key")
{
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "appdb", "pencil", {});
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
        feed(*server, msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
        auto m = messages(sc.to_server_bytes);
        REQUIRE(types(m) == "p");
        const size_t nul = m[0].body.find('\0');
        REQUIRE(m[0].body.substr(0, nul) == "SCRAM-SHA-256");
        std::string user;
        REQUIRE(pgsrv.client_first(std::string_view(m[0].body).substr(nul + 5), user, why));
        sc.to_server_bytes.clear();
        feed(*server, msg('R', be32(11) + pgsrv.server_first(pencil())));
        m = messages(sc.to_server_bytes);
        REQUIRE(types(m) == "p");
        std::string server_final;
        REQUIRE(pgsrv.client_final(m[0].body, server_final, why));
        feed(*server, msg('R', be32(12) + server_final) + msg('R', be32(0)) + msg('K', be32(9) + "abcd") + ready());
        CHECK(sc.is_ready);
        CHECK(sc.ready_key == be32(9) + "abcd");
        CHECK(server->cancel_request(sc.ready_key) == be32(16) + be32(pg::cancel_request_code) + be32(9) + "abcd");
    }
    {
        // A server that says OK without SCRAM's last message never proved it holds the credential.
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "appdb", "pencil", {});
        feed(*server, msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
        feed(*server, msg('R', be32(0)));
        CHECK_FALSE(sc.failed_why.empty());
        CHECK_FALSE(sc.is_ready);
    }
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("postgres", "x", "secret", {});
        sc.to_server_bytes.clear();
        feed(*server, msg('R', be32(5) + "\x01\x02\x03\x04"));
        CHECK(sc.to_server_bytes == msg('p', "md5bb41a296aab6baccb36ff243a562abff\0"s));
        sc.to_server_bytes.clear();
        feed(*server, msg('R', be32(3)));
        CHECK(sc.to_server_bytes == msg('p', "secret\0"s));
    }
    {
        sql::pg_adapter a;
        fake_server sc;
        auto server = a.open_server(sc);
        server->start("app", "x", "pw", {});
        std::string err;
        pg::build_error(err, "FATAL", "28P01", "password authentication failed for user \"app\"");
        feed(*server, err);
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
    feed(*server, row_desc("pg_is_in_recovery", 16) + msg('D', "\0\x01"s + be32(1) + "f") + complete("SELECT 1") + ready());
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
    feed(*server, msg('1', "") + msg('2', "") + row_desc("int4", 23) + msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'r')).substr(0, 7));
    feed(*server, msg('D', "\0\x01"s + be32(100000) + std::string(100000, 'r')).substr(7) + complete("SELECT 1") + ready());
    REQUIRE(sink.finished);
    CHECK(sink.ok);
    REQUIRE(sink.rows.size() == 1);
    CHECK(sink.rows[0][0].size() == 100000);

    recording_sink bad;
    sc.to_server_bytes.clear();
    server->query("SELECT nope($1)", params, 1, bad);
    std::string err;
    pg::build_error(err, "ERROR", "42883", "function nope does not exist");
    feed(*server, err + ready());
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
    feed(*s, msg('Q', "SHOW POOLS\0"s));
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
    feed(*s, msg('Q', "SHOW STATS\0"s));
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
        feed(*s, hello);
        CHECK(core.started_tls);
        // Nothing consumed: the ClientHello in the core's buffer is the handshake.
        CHECK(core.tls_first.empty());
        CHECK(pending()[s.get()].empty());
        core.negotiated = "postgresql";
        feed(*s, startup("alice", "app"));
        CHECK(types(messages(core.to_client_bytes)) == "R");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        core.has_tls = true;
        auto s = a.open_client(core);
        feed(*s, hello);
        feed(*s, startup("alice", "app"));
        CHECK_FALSE(core.violated.empty());
        CHECK(types(messages(core.to_client_bytes)) == "E");
    }
    {
        sql::pg_adapter a;
        fake_client core;
        auto s = a.open_client(core);
        feed(*s, hello);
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
        feed(*s, ssl);
        CHECK(core.to_client_bytes == "S");
        CHECK(core.started_tls);
        CHECK(core.tls_first == "S");
    }
}

TEST_CASE("a verified client certificate naming the user signs it in, another name does not")
{
    sql::pg_adapter a;
    fake_client core;
    core.tls = true;
    core.cert_user = "alice";
    auto s = a.open_client(core);
    feed(*s, startup("alice", "app"));
    REQUIRE(core.signed_ins.size() == 1);
    CHECK(core.signed_ins[0].method == "cert");
    fake_client other;
    other.tls = true;
    other.cert_user = "mallory";
    auto t = a.open_client(other);
    feed(*t, startup("alice", "app"));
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

TEST_CASE("a message not whole yet is left in the core's buffer, a large row streams")
{
    sql::pg_adapter a;
    fake_client core;
    auto s = signed_in_client(a, core);
    const std::string q = msg('Q', "SELECT 1\0"s);
    CHECK(s->client_bytes(q.substr(0, 3)) == 0);
    CHECK(s->client_bytes(q.substr(0, 9)) == 0);
    CHECK(s->client_bytes(q + q.substr(0, 2)) == q.size());
    CHECK(core.want_texts.size() == 1);
}

TEST_CASE("a refused statement is answered 42501 with the rule's words, by the pooler when idle and by the server in a transaction")
{
    sql::pg_adapter a;
    fake_client core;
    core.refuse_text = "DROP";
    auto s = signed_in_client(a, core);
    // Idle and unbound: no server is asked.
    feed(*s, msg('Q', "DROP TABLE t\0"s));
    CHECK(core.wants.empty());
    auto m = messages(core.to_client_bytes);
    REQUIRE(types(m) == "EZ");
    pg::error_view e;
    REQUIRE(pg::read_error(m[0].body, e));
    CHECK(e.sqlstate == "42501");
    CHECK(e.message == "refused by rule 3");
    CHECK(m[1].body == "I");
    // The extended form: the error, then ReadyForQuery at the client's Sync.
    core.to_client_bytes.clear();
    feed(*s, msg('P', "\0DROP TABLE t\0\0\0"s) + msg('B', "\0\0\0\0\0\0\0\0"s) + msg('E', "\0"s + be32(0)) + msg('S', ""));
    CHECK(core.wants.empty());
    CHECK(types(messages(core.to_client_bytes)) == "EZ");

    // In a transaction: the server is sent a statement that fails, so it stands at 'E' with the client.
    core.to_client_bytes.clear();
    feed(*s, msg('Q', "BEGIN\0"s));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    feed(*server, complete("BEGIN") + ready('T'));
    core.to_server_bytes.clear();
    feed(*s, msg('Q', "DROP TABLE t\0"s));
    auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "Q");
    CHECK(sent[0].body.find("RAISE EXCEPTION") != std::string::npos);
    std::string err;
    pg::build_error(err, "ERROR", "42501", "socketley refused");
    sc.to_client_bytes.clear();
    feed(*server, err + ready('E'));
    m = messages(sc.to_client_bytes);
    REQUIRE(types(m) == "EZ");
    REQUIRE(pg::read_error(m[0].body, e));
    CHECK(e.message == "refused by rule 3");
    CHECK(m[1].body == "E");
    CHECK(s->state() == sql::tx_state::failed);
    // Extended in a transaction: the rest up to and with the Sync is the refused statement's, answered by the server.
    core.to_server_bytes.clear();
    feed(*s, msg('P', "\0DROP TABLE u\0\0\0"s) + msg('B', "\0\0\0\0\0\0\0\0"s) + msg('E', "\0"s + be32(0)) +
                 msg('S', "") + msg('Q', "ROLLBACK\0"s));
    sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "QQ");
    CHECK(sent[1].body == "ROLLBACK\0"s);
    // Every statement was judged, and with its normalised text.
    CHECK(core.judged.size() >= 4);
    CHECK_FALSE(core.normalized.back().empty());
}

TEST_CASE("two statements whose hash collides are two statements on the server")
{
    sql::pg_adapter a;
    a.m_hash_override = [](std::string_view, std::string_view) { return uint64_t(0x1234); };
    fake_client core;
    auto s = signed_in_client(a, core);
    feed(*s, msg('P', "s1\0SELECT 1\0\0\0"s) + msg('P', "s2\0SELECT 2\0\0\0"s) +
                 msg('B', "\0s2\0\0\0\0\0\0\0"s) + msg('S', ""));
    fake_server sc;
    auto server = a.open_server(sc);
    s->bound(*server);
    const auto sent = messages(core.to_server_bytes);
    REQUIRE(types(sent) == "PPBS");
    pg::parse_view one, two;
    REQUIRE(pg::read_parse(sent[0].body, one));
    REQUIRE(pg::read_parse(sent[1].body, two));
    CHECK(one.name == "sk_0000000000001234");
    CHECK(two.name == "sk_0000000000001234_1");
    CHECK(two.query == "SELECT 2");
    pg::bind_view bv;
    REQUIRE(pg::read_bind(sent[2].body, bv));
    CHECK(bv.statement == two.name);
}

TEST_CASE("SOCKETLEY_SQL_STATEMENT_HASH fixes the hash for a test that makes names collide")
{
    setenv("SOCKETLEY_SQL_STATEMENT_HASH", "4660", 1);
    sql::pg_adapter fixed;
    unsetenv("SOCKETLEY_SQL_STATEMENT_HASH");
    sql::pg_adapter free;
    CHECK(fixed.statement_hash("SELECT 1", {}) == 4660);
    CHECK(fixed.statement_hash("SELECT 2", {}) == 4660);
    CHECK(free.statement_hash("SELECT 1", {}) != free.statement_hash("SELECT 2", {}));
}

TEST_CASE("socketley.sql's values and type names come from pg_types, and NOTIFY is pg_notify")
{
    sql::pg_adapter a;
    std::string out;
    a.value_json(20, "42", out);
    a.value_json(16, "t", out);
    a.value_json(25, "x\"y", out);
    CHECK(out == "42true\"x\\\"y\"");
    CHECK(a.type_name(20) == "int8");
    const std::string_view n = a.type_name(999999);
    CHECK(a.type_name(999999).data() == n.data());
    CHECK(a.notify_sql() == "SELECT pg_notify($1, $2)");
}
