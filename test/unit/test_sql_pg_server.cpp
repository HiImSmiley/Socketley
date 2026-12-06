// shared/sql/pg_server: Postgres' server side as a session over bytes, driven by hand-built client messages against
// the test engine -- the startup and its TLS requests, every sign-in, the simple and the extended protocol with
// binary formats and row limits, transactions, COPY both ways, a statement that parks, cancel, notifications, the
// protocol versions and the bounds.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <deque>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "pg_test_engine.h"
#include "shared/crypto/sasl.h"
#include "shared/sql/pg_auth.h"
#include "shared/sql/pg_server.h"
#include "shared/sql/pg_wire.h"
#include "shared/util/byte_codec.h"

namespace pg = socketley::sql::pg;
using namespace std::string_literals;

namespace
{

std::string be16(uint16_t v)
{
    std::string s;
    socketley::bytes::append_be16(s, v);
    return s;
}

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

std::string cstr(std::string_view s)
{
    return std::string(s) + '\0';
}

std::string startup(std::string_view user, std::string_view db = "app", uint32_t version = pg::version_3_0,
                    std::string_view extra_key = {}, std::string_view extra_value = {})
{
    std::vector<pg::kv> kvs = {{"user", user}, {"database", db}};
    if (!extra_key.empty())
        kvs.push_back({extra_key, extra_value});
    std::string out;
    pg::build_startup(out, version, kvs.data(), kvs.size());
    return out;
}

std::string query(std::string_view q) { return msg('Q', cstr(q)); }
std::string sync_msg() { return msg('S', ""); }
std::string parse(std::string_view name, std::string_view q, std::vector<uint32_t> types = {})
{
    std::string b = cstr(name) + cstr(q) + be16(static_cast<uint16_t>(types.size()));
    for (const uint32_t t : types)
        b += be32(t);
    return msg('P', b);
}
// A Bind with its parameters' formats, values (nullopt for NULL) and the results' formats.
std::string bind(std::string_view portal, std::string_view stmt, std::vector<uint16_t> formats,
                 std::vector<std::optional<std::string>> values, std::vector<uint16_t> result_formats = {})
{
    std::string b = cstr(portal) + cstr(stmt) + be16(static_cast<uint16_t>(formats.size()));
    for (const uint16_t f : formats)
        b += be16(f);
    b += be16(static_cast<uint16_t>(values.size()));
    for (const auto& v : values)
        b += v ? be32(static_cast<uint32_t>(v->size())) + *v : be32(0xffffffffu);
    b += be16(static_cast<uint16_t>(result_formats.size()));
    for (const uint16_t f : result_formats)
        b += be16(f);
    return msg('B', b);
}
std::string describe(char kind, std::string_view name) { return msg('D', std::string(1, kind) + cstr(name)); }
std::string execute(std::string_view portal, uint32_t max_rows = 0) { return msg('E', cstr(portal) + be32(max_rows)); }
std::string close_msg(char kind, std::string_view name) { return msg('C', std::string(1, kind) + cstr(name)); }

// One message the session sent.
struct reply
{
    char type{0};
    std::string body;
};

// What the session sees of its connection and the runtime, recorded.
struct fake_io final : pg::server_io
{
    std::string out;
    bool tls_ok{false}, tls_on{false}, local{true};
    int tls_starts{0};
    std::string tls_plain, alpn_v, cert, cbind;
    std::map<std::string, pg::account> accounts;
    std::map<std::string, std::string> passwords;   // what check_password takes
    bool bar{false};
    std::vector<std::string> failures;
    bool defer{false};                               // check_password and open answer when the test says
    std::deque<std::function<void()>> later;
    bool refuse_open{false};
    pg_test::engine* eng{nullptr};
    std::string opened_method;
    uint32_t pid{7};
    std::string sec = std::string(32, 'k');
    std::vector<std::pair<uint32_t, std::string>> cancels;
    int wakes{0};
    bool closed{false};

    void send(std::string_view b) override { out.append(b); }
    bool start_tls(std::string_view plain) override
    {
        if (!tls_ok)
            return false;
        tls_plain.assign(plain);
        ++tls_starts;
        return true;
    }
    bool tls_available() const override { return tls_ok; }
    bool is_tls() const override { return tls_on; }
    bool is_local() const override { return local; }
    std::string_view alpn() const override { return alpn_v; }
    std::string certificate_user() const override { return cert; }
    std::string_view channel_binding() const override { return cbind; }
    pg::account account_of(std::string_view u) override
    {
        const auto it = accounts.find(std::string(u));
        return it == accounts.end() ? pg::account{} : it->second;
    }
    void check_password(std::string_view u, std::string_view pw, std::function<void(bool)> done) override
    {
        const auto it = passwords.find(std::string(u));
        const bool ok = it != passwords.end() && it->second == pw;
        if (defer)
            later.push_back([done, ok] { done(ok); });
        else
            done(ok);
    }
    bool may_sign_in() override { return !bar; }
    void sign_in_failed(std::string_view u, std::string_view method) override
    {
        failures.push_back(std::string(u) + " " + std::string(method));
    }
    void open(std::string_view, std::string_view db, std::string_view method,
              std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done) override
    {
        opened_method.assign(method);
        auto go = [this, db = std::string(db), done] {
            if (refuse_open)
            {
                pg::sql_error e;
                e.sqlstate = "3D000";
                e.message = "database \"" + db + "\" does not exist";
                done(nullptr, e);
                return;
            }
            auto e = std::make_unique<pg_test::engine>();
            eng = e.get();
            done(std::move(e), {});
        };
        if (defer)
            later.push_back(go);
        else
            go();
    }
    uint32_t process_id() const override { return pid; }
    std::string_view secret() const override { return sec; }
    void cancel(uint32_t p, std::string_view s) override { cancels.emplace_back(p, std::string(s)); }
    void wake() override { ++wakes; }
    void close() override { closed = true; }

    void run_later()
    {
        while (!later.empty())
        {
            auto f = std::move(later.front());
            later.pop_front();
            f();
        }
    }

    // Every whole message sent since the last call; a lone byte of the startup phase ('S'/'N') comes as itself.
    std::vector<reply> take()
    {
        std::vector<reply> r;
        size_t at = 0;
        while (at < out.size())
        {
            if (out.size() - at < 5)
            {
                r.push_back({out[at], {}});
                ++at;
                continue;
            }
            const uint32_t len = socketley::bytes::load_be32(out.data() + at + 1);
            r.push_back({out[at], out.substr(at + 5, len - 4)});
            at += 1 + len;
        }
        out.clear();
        return r;
    }
};

std::string types_of(const std::vector<reply>& r)
{
    std::string t;
    for (const auto& m : r)
        t += m.type;
    return t;
}

// The SQLSTATE of an ErrorResponse or NoticeResponse body.
std::string sqlstate_of(const reply& m)
{
    for (size_t i = 0; i < m.body.size();)
    {
        const char f = m.body[i];
        const size_t nul = m.body.find('\0', i + 1);
        if (f == 'C')
            return m.body.substr(i + 1, nul - i - 1);
        if (f == '\0' || nul == std::string::npos)
            break;
        i = nul + 1;
    }
    return {};
}

std::string field_of(const reply& m, char want)
{
    for (size_t i = 0; i < m.body.size();)
    {
        const char f = m.body[i];
        const size_t nul = m.body.find('\0', i + 1);
        if (f == want)
            return m.body.substr(i + 1, nul - i - 1);
        if (f == '\0' || nul == std::string::npos)
            break;
        i = nul + 1;
    }
    return {};
}

// The values of a DataRow, NULL as "<null>".
std::vector<std::string> row_of(const reply& m)
{
    std::vector<std::string> v;
    const uint16_t n = socketley::bytes::load_be16(m.body.data());
    size_t at = 2;
    for (uint16_t i = 0; i < n; ++i)
    {
        const uint32_t len = socketley::bytes::load_be32(m.body.data() + at);
        at += 4;
        if (len == 0xffffffffu)
        {
            v.emplace_back("<null>");
            continue;
        }
        v.push_back(m.body.substr(at, len));
        at += len;
    }
    return v;
}

std::map<std::string, std::string> params_of(const std::vector<reply>& r)
{
    std::map<std::string, std::string> p;
    for (const auto& m : r)
        if (m.type == 'S' && !m.body.empty())
        {
            const size_t nul = m.body.find('\0');
            p[m.body.substr(0, nul)] = m.body.substr(nul + 1, m.body.find('\0', nul + 1) - nul - 1);
        }
    return p;
}

// A session signed in as app by cleartext over a local connection, its greeting taken.
struct signed_in
{
    fake_io io;
    pg::server_session s{io};
    signed_in()
    {
        io.accounts["app"] = {true, {}, true};
        io.passwords["app"] = "app-pw";
        const std::string su = startup("app");
        CHECK(s.feed(su) == su.size());
        auto r = io.take();
        REQUIRE(types_of(r) == "R");
        std::string pw;
        pg::build_password(pw, "app-pw");
        CHECK(s.feed(pw) == pw.size());
        r = io.take();
        REQUIRE(!r.empty());
        REQUIRE(r.back().type == 'Z');
        REQUIRE(io.eng);
    }
    // Feeds `bytes` whole and answers what came back.
    std::vector<reply> say(const std::string& bytes)
    {
        CHECK(s.feed(bytes) == bytes.size());
        return io.take();
    }
};

}   // namespace

// ── the startup ─────────────────────────────────────────────────────────────

TEST_CASE("a cleartext sign-in over a local connection answers AuthenticationOk, the parameters, the key and ready")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    io.passwords["app"] = "app-pw";
    pg::server_session s(io);
    const std::string su = startup("app", "shop", pg::version_3_0, "application_name", "web");
    CHECK(s.feed(su) == su.size());
    auto r = io.take();
    REQUIRE(types_of(r) == "R");
    CHECK(socketley::bytes::load_be32(r[0].body.data()) == 3);   // AuthenticationCleartextPassword
    std::string pw;
    pg::build_password(pw, "app-pw");
    CHECK(s.feed(pw) == pw.size());
    r = io.take();
    REQUIRE(r.size() >= 4);
    CHECK(r.front().type == 'R');
    CHECK(socketley::bytes::load_be32(r.front().body.data()) == 0);
    const auto p = params_of(r);
    CHECK(p.at("server_version").starts_with("19.0 (socketley "));
    CHECK(p.at("application_name") == "web");
    CHECK(p.at("session_authorization") == "app");
    CHECK(p.at("server_encoding") == "UTF8");
    CHECK(p.at("integer_datetimes") == "on");
    // 3.0: the key carries four bytes of the secret.
    const auto k = std::find_if(r.begin(), r.end(), [](const reply& m) { return m.type == 'K'; });
    REQUIRE(k != r.end());
    CHECK(k->body.size() == 8);
    CHECK(socketley::bytes::load_be32(k->body.data()) == 7);
    CHECK(k->body.substr(4) == "kkkk");
    CHECK(s.key_bytes(32) == 4);
    CHECK(r.back().type == 'Z');
    CHECK(r.back().body == "I");
    CHECK(s.signed_in());
    CHECK(s.user() == "app");
    CHECK(s.database() == "shop");
    CHECK(io.opened_method == "password");
}

TEST_CASE("protocol 3.2 hands the whole secret; a newer minor is negotiated down")
{
    for (const uint32_t version : {pg::version_3_2, pg::version_3_0 + 3})
    {
        fake_io io;
        io.accounts["app"] = {true, {}, true};
        io.passwords["app"] = "app-pw";
        pg::server_session s(io);
        const std::string su = startup("app", "app", version, "_pq_.unknown", "x");
        CHECK(s.feed(su) == su.size());
        auto r = io.take();
        // NegotiateProtocolVersion names the newest minor and the _pq_ option it does not know.
        REQUIRE(r.size() == 2);
        CHECK(r[0].type == 'v');
        CHECK(socketley::bytes::load_be32(r[0].body.data()) == (pg::version_3_0 | 2));
        CHECK(r[0].body.find("_pq_.unknown") != std::string::npos);
        std::string pw;
        pg::build_password(pw, "app-pw");
        s.feed(pw);
        r = io.take();
        const auto k = std::find_if(r.begin(), r.end(), [](const reply& m) { return m.type == 'K'; });
        REQUIRE(k != r.end());
        CHECK(k->body.size() == 4 + 32);
        // A cancel for this session must bring the whole key.
        CHECK(s.key_bytes(32) == 32);
    }
}

TEST_CASE("a startup that arrives in pieces is read once whole")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    io.passwords["app"] = "app-pw";
    pg::server_session s(io);
    const std::string su = startup("app");
    CHECK(s.feed(su.substr(0, 3)) == 0);
    CHECK(s.feed(su.substr(0, 9)) == 0);
    CHECK(s.feed(su) == su.size());
    CHECK(types_of(io.take()) == "R");
}

TEST_CASE("SCRAM-SHA-256 signs in with the right password and is refused 28P01 with a wrong one")
{
    socketley::sasl::scram_credential cred;
    REQUIRE(pg::parse_verifier(pg::make_verifier("s3cret"), cred));
    for (const bool right : {true, false})
    {
        fake_io io;
        io.local = false;
        io.accounts["alice"] = {true, socketley::sasl::scram_text(cred), true};
        pg::server_session s(io);
        s.feed(startup("alice"));
        auto r = io.take();
        REQUIRE(types_of(r) == "R");
        CHECK(socketley::bytes::load_be32(r[0].body.data()) == 10);
        const std::string offered = r[0].body.substr(4);
        CHECK(offered.find("SCRAM-SHA-256"s + '\0') != std::string::npos);
        CHECK(offered.find("PLUS") == std::string::npos);   // no TLS, no channel binding
        pg::scram_client c(right ? "s3cret" : "nope");
        std::string first;
        pg::build_sasl_initial(first, c.choose(offered), c.client_first());
        s.feed(first);
        r = io.take();
        REQUIRE(types_of(r) == "R");
        CHECK(socketley::bytes::load_be32(r[0].body.data()) == 11);
        std::string final_msg, why;
        REQUIRE(c.server_first(r[0].body.substr(4), final_msg, why));
        std::string fin;
        pg::build_sasl_response(fin, final_msg);
        s.feed(fin);
        r = io.take();
        if (right)
        {
            REQUIRE(!r.empty());
            CHECK(r.front().type == 'R');
            CHECK(socketley::bytes::load_be32(r.front().body.data()) == 12);
            CHECK(r.back().type == 'Z');
            CHECK(io.opened_method == "scram-sha-256");
            CHECK(io.failures.empty());
        }
        else
        {
            REQUIRE(types_of(r) == "E");
            CHECK(sqlstate_of(r[0]) == "28P01");
            CHECK(io.closed);
            CHECK(io.failures == std::vector<std::string>{"alice scram-sha-256"});
        }
    }
}

TEST_CASE("over TLS SCRAM-SHA-256-PLUS is offered beside SCRAM-SHA-256")
{
    socketley::sasl::scram_credential cred;
    REQUIRE(pg::parse_verifier(pg::make_verifier("s3cret"), cred));
    fake_io io;
    io.local = false;
    io.tls_on = true;
    io.cbind = std::string(32, 'h');
    io.accounts["alice"] = {true, socketley::sasl::scram_text(cred), true};
    pg::server_session s(io);
    s.feed(startup("alice"));
    const auto r = io.take();
    REQUIRE(types_of(r) == "R");
    CHECK(r[0].body.find("SCRAM-SHA-256-PLUS") != std::string::npos);
}

TEST_CASE("an unknown user meets a SCRAM exchange that fails as a wrong password does")
{
    fake_io io;
    io.local = false;
    pg::server_session s(io);
    s.feed(startup("ghost"));
    auto r = io.take();
    REQUIRE(types_of(r) == "R");
    CHECK(socketley::bytes::load_be32(r[0].body.data()) == 10);
    pg::scram_client c("whatever");
    std::string first;
    pg::build_sasl_initial(first, c.choose(r[0].body.substr(4)), c.client_first());
    s.feed(first);
    r = io.take();
    std::string final_msg, why;
    REQUIRE(c.server_first(r[0].body.substr(4), final_msg, why));
    std::string fin;
    pg::build_sasl_response(fin, final_msg);
    s.feed(fin);
    r = io.take();
    REQUIRE(types_of(r) == "E");
    CHECK(sqlstate_of(r[0]) == "28P01");
}

TEST_CASE("an account without SCRAM over a connection that is not private is refused with how to fix it")
{
    fake_io io;
    io.local = false;
    io.accounts["old"] = {true, {}, true};
    pg::server_session s(io);
    s.feed(startup("old"));
    const auto r = io.take();
    REQUIRE(types_of(r) == "E");
    CHECK(sqlstate_of(r[0]) == "28P01");
    CHECK(field_of(r[0], 'M').find("sql passwd") != std::string::npos);
    CHECK(io.closed);
}

TEST_CASE("a client certificate naming the user signs it in without a password")
{
    fake_io io;
    io.tls_on = true;
    io.local = false;
    io.cert = "app";
    pg::server_session s(io);
    s.feed(startup("app"));
    const auto r = io.take();
    REQUIRE(!r.empty());
    CHECK(r.front().type == 'R');
    CHECK(socketley::bytes::load_be32(r.front().body.data()) == 0);
    CHECK(io.opened_method == "cert");
}

TEST_CASE("a barred address is refused 28000 before any exchange")
{
    fake_io io;
    io.bar = true;
    pg::server_session s(io);
    s.feed(startup("app"));
    const auto r = io.take();
    REQUIRE(types_of(r) == "E");
    CHECK(sqlstate_of(r[0]) == "28000");
    CHECK(io.closed);
}

TEST_CASE("a refused open ends the session with its SQLSTATE")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    io.passwords["app"] = "app-pw";
    io.refuse_open = true;
    pg::server_session s(io);
    s.feed(startup("app", "missing"));
    io.take();
    std::string pw;
    pg::build_password(pw, "app-pw");
    s.feed(pw);
    const auto r = io.take();
    REQUIRE(types_of(r) == "E");
    CHECK(sqlstate_of(r[0]) == "3D000");
    CHECK(field_of(r[0], 'S') == "FATAL");
    CHECK(io.closed);
}

TEST_CASE("a check and an open that answer later hold the client's next bytes until they do")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    io.passwords["app"] = "app-pw";
    io.defer = true;
    pg::server_session s(io);
    s.feed(startup("app"));
    io.take();
    std::string pw;
    pg::build_password(pw, "app-pw");
    const std::string both = pw + query("select 1");
    // The password is taken, the query waits.
    CHECK(s.feed(both) == pw.size());
    CHECK(s.busy());
    CHECK(io.take().empty());
    io.run_later();   // the scrypt answer, which asks for the open
    io.run_later();   // the open's answer
    CHECK(!s.busy());
    CHECK(io.wakes >= 1);
    const auto r = io.take();
    REQUIRE(!r.empty());
    CHECK(r.back().type == 'Z');
    CHECK(s.feed(query("select 1")) > 0);
    CHECK(types_of(io.take()) == "TDCZ");
}

TEST_CASE("SSLRequest: S and TLS when the runtime has it, N without; bytes behind it end the connection")
{
    std::string ssl;
    pg::build_ssl_request(ssl);
    {
        fake_io io;
        io.tls_ok = true;
        pg::server_session s(io);
        CHECK(s.feed(ssl) == ssl.size());
        CHECK(io.tls_starts == 1);
        CHECK(io.tls_plain == "S");
    }
    {
        fake_io io;
        pg::server_session s(io);
        CHECK(s.feed(ssl) == ssl.size());
        CHECK(io.out == "N");
        CHECK(!io.closed);
    }
    {
        // CVE-2021-23214: a startup queued behind the SSLRequest is never read as if it came over TLS.
        fake_io io;
        io.tls_ok = true;
        pg::server_session s(io);
        const std::string both = ssl + startup("app");
        CHECK(s.feed(both) == both.size());
        CHECK(io.tls_starts == 0);
        CHECK(io.closed);
        CHECK(io.out.empty());
    }
}

TEST_CASE("GSSENCRequest is answered N and the startup goes on")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    pg::server_session s(io);
    const std::string gss = be32(8) + be32(pg::gssenc_request_code);
    CHECK(s.feed(gss) == gss.size());
    CHECK(io.out == "N");
    io.out.clear();
    s.feed(startup("app"));
    CHECK(types_of(io.take()) == "R");
}

TEST_CASE("direct TLS starts TLS on the ClientHello and requires ALPN postgresql")
{
    const std::string hello = "\x16\x03\x01\x00\x10"s + std::string(16, 'x');
    {
        fake_io io;
        io.tls_ok = true;
        pg::server_session s(io);
        CHECK(s.feed(hello) == 0);   // the ClientHello stays where it is, the handshake's
        CHECK(io.tls_starts == 1);
        CHECK(io.tls_plain.empty());
        // After the handshake without ALPN the startup is refused.
        io.tls_on = true;
        s.feed(startup("app"));
        const auto r = io.take();
        REQUIRE(types_of(r) == "E");
        CHECK(sqlstate_of(r[0]) == "08P01");
    }
    {
        fake_io io;
        io.tls_ok = true;
        io.accounts["app"] = {true, {}, true};
        pg::server_session s(io);
        s.feed(hello);
        io.tls_on = true;
        io.alpn_v = "postgresql";
        s.feed(startup("app"));
        CHECK(types_of(io.take()) == "R");
    }
    {
        fake_io io;   // no TLS here: the connection ends
        pg::server_session s(io);
        s.feed(hello);
        CHECK(io.closed);
    }
}

TEST_CASE("a CancelRequest is handed on with its key and ends the connection")
{
    fake_io io;
    pg::server_session s(io);
    std::string c;
    pg::build_cancel(c, 99, "abcd");
    CHECK(s.feed(c) == c.size());
    REQUIRE(io.cancels.size() == 1);
    CHECK(io.cancels[0].first == 99);
    CHECK(io.cancels[0].second == "abcd");
    CHECK(io.closed);
}

TEST_CASE("physical replication, a missing user and a broken startup are refused")
{
    {
        fake_io io;
        pg::server_session s(io);
        s.feed(startup("app", "app", pg::version_3_0, "replication", "true"));
        const auto r = io.take();
        REQUIRE(types_of(r) == "E");
        CHECK(sqlstate_of(r[0]) == "0A000");
    }
    {
        // Logical replication is served: the startup goes on to authentication.
        fake_io io;
        pg::server_session s(io);
        s.feed(startup("app", "app", pg::version_3_0, "replication", "database"));
        const auto r = io.take();
        REQUIRE(!r.empty());
        CHECK(types_of(r)[0] == 'R');
        CHECK(s.replication());
    }
    {
        fake_io io;
        pg::server_session s(io);
        std::vector<pg::kv> kvs = {{"database", "app"}};
        std::string su;
        pg::build_startup(su, pg::version_3_0, kvs.data(), kvs.size());
        s.feed(su);
        const auto r = io.take();
        REQUIRE(types_of(r) == "E");
        CHECK(sqlstate_of(r[0]) == "28000");
    }
    {
        fake_io io;
        pg::server_session s(io);
        const std::string bad = be32(8) + be32(1234);
        s.feed(bad);
        CHECK(io.closed);
    }
}

// ── the simple protocol ─────────────────────────────────────────────────────

TEST_CASE("a simple query answers its rows, an empty one EmptyQueryResponse, an error ends the query")
{
    signed_in c;
    auto r = c.say(query("select 1"));
    CHECK(types_of(r) == "TDCZ");
    CHECK(row_of(r[1]) == std::vector<std::string>{"1"});
    CHECK(r[2].body == cstr("SELECT 1"));
    r = c.say(query("select 1; select 2"));
    CHECK(types_of(r) == "TDCTDCZ");
    CHECK(row_of(r[4]) == std::vector<std::string>{"2"});
    r = c.say(query(""));
    CHECK(types_of(r) == "IZ");
    r = c.say(query("select * from nope; select 1"));
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "42P01");
    CHECK(field_of(r[0], 'S') == "ERROR");
}

TEST_CASE("ReadyForQuery carries the transaction's state: idle, in one, in a failed one")
{
    signed_in c;
    auto r = c.say(query("begin"));
    CHECK(r.back().body == "T");
    r = c.say(query("select * from nope"));
    CHECK(r.back().body == "E");
    r = c.say(query("select 1"));
    CHECK(sqlstate_of(r[0]) == "25P02");
    CHECK(r.back().body == "E");
    r = c.say(query("rollback"));
    CHECK(r.back().body == "I");
    // BEGIN inside a transaction is a notice, not an error.
    c.say(query("begin"));
    r = c.say(query("begin"));
    CHECK(types_of(r) == "NCZ");
    CHECK(sqlstate_of(r[0]) == "25001");
}

// ── the extended protocol ───────────────────────────────────────────────────

TEST_CASE("Parse, Bind, Describe, Execute, Sync with a text parameter")
{
    signed_in c;
    const auto r = c.say(parse("", "select $1", {23}) + bind("", "", {}, {"5"s}) + describe('P', "") + execute("") +
                         sync_msg());
    CHECK(types_of(r) == "12TDCZ");
    CHECK(row_of(r[3]) == std::vector<std::string>{"5"});
    REQUIRE(!c.io.eng->params.empty());
    CHECK(c.io.eng->params.back() == std::vector<std::string>{"5"});
    CHECK(c.io.eng->syncs == 1);
}

TEST_CASE("Describe of a statement answers its parameters' types and its row shape")
{
    signed_in c;
    auto r = c.say(parse("s1", "select $1", {0}) + describe('S', "s1") + sync_msg());
    CHECK(types_of(r) == "1tTZ");
    CHECK(socketley::bytes::load_be16(r[1].body.data()) == 1);
    CHECK(socketley::bytes::load_be32(r[1].body.data() + 2) == 25);   // an unspecified type is text
    r = c.say(parse("s2", "insert into t values (1)") + describe('S', "s2") + sync_msg());
    CHECK(types_of(r) == "1tnZ");
}

TEST_CASE("an error in the extended protocol skips to Sync, which answers once")
{
    signed_in c;
    const auto r = c.say(parse("", "select * from nope") + bind("", "", {}, {}) + execute("") + sync_msg());
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "42P01");
    CHECK(field_of(r[0], 'P') == "15");
    // and after Sync the next message is answered again
    CHECK(types_of(c.say(query("select 1"))) == "TDCZ");
}

TEST_CASE("a named statement that exists is 42P05; a closed one is 26000 to Bind")
{
    signed_in c;
    auto r = c.say(parse("dup", "select 1") + sync_msg());
    CHECK(types_of(r) == "1Z");
    r = c.say(parse("dup", "select 2") + sync_msg());
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "42P05");
    r = c.say(close_msg('S', "dup") + sync_msg());
    CHECK(types_of(r) == "3Z");
    CHECK(c.io.eng->closed == std::vector<std::string>{"S dup"});
    r = c.say(bind("", "dup", {}, {}) + sync_msg());
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "26000");
}

TEST_CASE("a Bind with the wrong number of parameters is 08P01")
{
    signed_in c;
    const auto r = c.say(parse("", "select $1") + bind("", "", {}, {"1"s, "2"s}) + sync_msg());
    CHECK(types_of(r) == "1EZ");
    CHECK(sqlstate_of(r[1]) == "08P01");
}

TEST_CASE("a binary parameter reaches the engine as its text; binary results go out in binary")
{
    signed_in c;
    auto r = c.say(parse("", "select $1", {23}) + bind("", "", {1}, {be32(42)}) + execute("") + sync_msg());
    CHECK(types_of(r) == "12DCZ");
    CHECK(c.io.eng->params.back() == std::vector<std::string>{"42"});
    // The types row with every result in binary: int4 42 is 0000002a, bool t is 01.
    r = c.say(parse("", "select * from types") + bind("", "", {}, {}, {1}) + execute("") + sync_msg());
    REQUIRE(types_of(r) == "12DCZ");
    const auto v = row_of(r[2]);
    REQUIRE(v.size() == pg_test::types_row().size());
    CHECK(v[0] == "\x01"s);
    CHECK(v[2] == be32(42));
    // A binary parameter that is not one of its type's values is 22P03.
    r = c.say(parse("", "select $1", {23}) + bind("", "", {1}, {"abc"s}) + sync_msg());
    CHECK(types_of(r) == "1EZ");
    CHECK(sqlstate_of(r[1]) == "22P03");
}

TEST_CASE("an Execute with a row limit suspends and goes on where it stopped")
{
    signed_in c;
    auto r = c.say(parse("", "select generate_series(1, 5)") + bind("p", "", {}, {}) + execute("p", 2));
    CHECK(types_of(r) == "12DDs");
    r = c.say(execute("p", 2));
    CHECK(types_of(r) == "DDs");
    r = c.say(execute("p", 2) + sync_msg());
    CHECK(types_of(r) == "DCZ");
    CHECK(row_of(r[0]) == std::vector<std::string>{"5"});
}

TEST_CASE("Execute of a portal that does not exist is 34000")
{
    signed_in c;
    const auto r = c.say(execute("none") + sync_msg());
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "34000");
}

// ── COPY ────────────────────────────────────────────────────────────────────

TEST_CASE("COPY FROM STDIN takes the client's data to the engine; CopyFail ends it with the client's words")
{
    signed_in c;
    auto r = c.say(query("copy t from stdin"));
    CHECK(types_of(r) == "G");
    r = c.say(msg('d', "1\tone\n") + msg('H', "") + msg('d', "2\ttwo\n") + msg('c', ""));
    CHECK(types_of(r) == "CZ");
    CHECK(r[0].body == cstr("COPY 2"));
    CHECK(c.io.eng->copied == "1\tone\n2\ttwo\n");
    c.say(query("copy t from stdin"));
    r = c.say(msg('d', "x\n") + msg('f', cstr("client gave up")));
    CHECK(types_of(r) == "EZ");
    CHECK(field_of(r[0], 'M').find("client gave up") != std::string::npos);
}

TEST_CASE("COPY TO STDOUT sends CopyOutResponse, the data and its end")
{
    signed_in c;
    const auto r = c.say(query("copy t to stdout"));
    CHECK(types_of(r) == "HddcCZ");
    CHECK(r[1].body == "1\tone\n");
}

TEST_CASE("another message during COPY FROM STDIN is 08P01 and ends the COPY")
{
    signed_in c;
    c.say(query("copy t from stdin"));
    const auto r = c.say(query("select 1"));
    REQUIRE(!r.empty());
    CHECK(sqlstate_of(r[0]) == "08P01");
}

// ── statements that answer later ────────────────────────────────────────────

TEST_CASE("a statement that parks holds the next messages until it finishes, then wakes the runtime")
{
    signed_in c;
    const std::string first = query("slow");
    const std::string second = query("select 1");
    const std::string both = first + second;
    CHECK(c.s.feed(both) == first.size());
    CHECK(c.s.busy());
    CHECK(c.io.take().empty());
    const int wakes = c.io.wakes;
    c.io.eng->finish_held();
    CHECK(!c.s.busy());
    CHECK(c.io.wakes == wakes + 1);
    CHECK(types_of(c.io.take()) == "CZ");
    CHECK(c.s.feed(second) == second.size());
    CHECK(types_of(c.io.take()) == "TDCZ");
}

TEST_CASE("cancel stops a running statement with 57014; cancel while idle does nothing")
{
    signed_in c;
    c.s.cancel();
    CHECK(!c.io.eng->canceled);
    c.s.feed(query("slow"));
    c.s.cancel();
    CHECK(c.io.eng->canceled);
    const auto r = c.io.take();
    CHECK(types_of(r) == "EZ");
    CHECK(sqlstate_of(r[0]) == "57014");
}

TEST_CASE("terminate ends the session with a FATAL error and cancels what runs")
{
    signed_in c;
    c.s.feed(query("slow"));
    pg::sql_error why;
    why.sqlstate = "57P01";
    why.message = "terminating connection due to administrator command";
    c.s.terminate(why);
    CHECK(c.io.eng->canceled);
    CHECK(c.io.closed);
    const auto r = c.io.take();
    REQUIRE(!r.empty());
    CHECK(sqlstate_of(r.back()) == "57P01");
    CHECK(field_of(r.back(), 'S') == "FATAL");
    CHECK(c.s.closed());
}

// ── notifications ───────────────────────────────────────────────────────────

TEST_CASE("a notification reaches an idle session at once and one in a transaction at its end")
{
    signed_in c;
    c.s.notify(3, "jobs", "now");
    auto r = c.io.take();
    REQUIRE(types_of(r) == "A");
    CHECK(socketley::bytes::load_be32(r[0].body.data()) == 3);
    CHECK(r[0].body.substr(4) == cstr("jobs") + cstr("now"));
    c.say(query("begin"));
    c.s.notify(3, "jobs", "later");
    CHECK(c.io.take().empty());
    c.io.eng->status = 'T';
    r = c.say(query("commit"));
    CHECK(types_of(r) == "CAZ");
}

TEST_CASE("Describe of a DECLAREd cursor's name answers its columns, as Postgres keeps cursors among the portals")
{
    // psycopg's server-side cursor describes the cursor so after its DECLARE; here it was 34000 for Django's iterator().
    signed_in c;
    pg::column id;
    id.name = "id";
    id.type_oid = 23;
    c.io.eng->cursors["_django_curs_1"] = {id};
    auto r = c.say(describe('P', "_django_curs_1") + sync_msg());
    CHECK(types_of(r) == "TZ");
    r = c.say(describe('P', "nope") + sync_msg());
    CHECK(types_of(r) == "EZ");
}

TEST_CASE("a reported setting that changed is sent as ParameterStatus before ReadyForQuery, once")
{
    // psycopg reads timestamptz into the zone the server reported: a SET TIME ZONE never reported shifted Django's
    // datetimes by the zone's offset.
    signed_in c;
    c.io.eng->reports = {{"TimeZone", "UTC"}, {"DateStyle", "ISO, MDY"}};
    CHECK(types_of(c.say(query("select 1"))) == "TDCZ");
    c.io.eng->reports = {{"TimeZone", "America/Chicago"}, {"DateStyle", "ISO, MDY"}};
    auto r = c.say(query("set time zone 'America/Chicago'"));
    CHECK(types_of(r) == "CSZ");
    CHECK(params_of(r) == std::map<std::string, std::string>{{"TimeZone", "America/Chicago"}});
    CHECK(types_of(c.say(query("select 1"))) == "TDCZ");
}

// ── bounds ──────────────────────────────────────────────────────────────────

TEST_CASE("a message over the bound or under its own length ends the session with 08P01")
{
    for (const uint32_t len : {uint32_t(3), uint32_t(pg::max_message + 1)})
    {
        signed_in c;
        const std::string m = "Q"s + be32(len);
        c.s.feed(m);
        const auto r = c.io.take();
        REQUIRE(!r.empty());
        CHECK(sqlstate_of(r[0]) == "08P01");
        CHECK(c.io.closed);
    }
}

TEST_CASE("an unknown message type, a fastpath call and Terminate")
{
    {
        signed_in c;
        const auto r = c.say(msg('F', "x") + sync_msg());
        CHECK(types_of(r) == "EZ");
        CHECK(sqlstate_of(r[0]) == "0A000");
    }
    {
        signed_in c;
        c.s.feed(msg('?', ""));
        const auto r = c.io.take();
        REQUIRE(!r.empty());
        CHECK(sqlstate_of(r[0]) == "08P01");
        CHECK(c.io.closed);
    }
    {
        signed_in c;
        c.s.feed(msg('X', ""));
        CHECK(c.io.closed);
        CHECK(c.io.take().empty());
    }
}

TEST_CASE("a password message before the startup asked for one is a protocol violation")
{
    fake_io io;
    io.accounts["app"] = {true, {}, true};
    pg::server_session s(io);
    s.feed(startup("app"));
    io.take();
    s.feed(query("select 1"));
    const auto r = io.take();
    REQUIRE(types_of(r) == "E");
    CHECK(sqlstate_of(r[0]) == "08P01");
}
