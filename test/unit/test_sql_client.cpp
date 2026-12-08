#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shared/crypto/sasl.h"
#include "shared/loop/event_loop.h"
#include "shared/sql/pg_repl.h"
#include "shared/sql/pg_wire.h"
#include "shared/sql/sql_client.h"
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
std::string be64(uint64_t v)
{
    std::string s;
    socketley::bytes::append_be64(s, v);
    return s;
}
std::string msg(char type, std::string_view body)
{
    return std::string(1, type) + be32(static_cast<uint32_t>(4 + body.size())) + std::string(body);
}
std::string ready(char s = 'I') { return msg('Z', std::string(1, s)); }
std::string complete(std::string_view tag) { return msg('C', std::string(tag) + "\0"s); }
std::string row_desc(std::string_view name, uint32_t oid)
{
    return msg('T', "\0\x01"s + std::string(name) + "\0"s + be32(0) + "\0\0"s + be32(oid) + "\xff\xff"s +
                        be32(0xffffffff) + "\0\0"s);
}
std::string data_row(std::string_view v) { return msg('D', "\0\x01"s + be32(static_cast<uint32_t>(v.size())) + std::string(v)); }
std::string signed_in() { return msg('R', be32(0)) + msg('S', "server_version\0" "18.1\0"s) + msg('K', be32(77) + "wxyz") + ready(); }

// A Postgres stand-in on a loopback port, one scripted conversation per accepted connection, on a thread of its own.
struct fake_server
{
    int listen_fd{-1};
    uint16_t port{0};
    std::thread t;
    std::atomic<bool> done{false};
    std::string failure;

    using script = std::function<void(fake_server&, int fd)>;

    explicit fake_server(std::vector<script> scripts)
    {
        listen_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(listen_fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        REQUIRE(::listen(listen_fd, 8) == 0);
        socklen_t len = sizeof a;
        ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
        t = std::thread([this, scripts = std::move(scripts)] {
            for (const auto& s : scripts)
            {
                const int fd = ::accept(listen_fd, nullptr, nullptr);
                if (fd < 0)
                    break;
                timeval tv{5, 0};
                ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                s(*this, fd);
                ::close(fd);
            }
            done = true;
        });
    }
    ~fake_server()
    {
        ::shutdown(listen_fd, SHUT_RDWR);
        ::close(listen_fd);
        if (t.joinable())
            t.join();
    }

    static bool read_exact(int fd, std::string& out, size_t n)
    {
        out.resize(n);
        size_t got = 0;
        while (got < n)
        {
            const ssize_t r = ::recv(fd, out.data() + got, n - got, 0);
            if (r <= 0)
                return false;
            got += static_cast<size_t>(r);
        }
        return true;
    }
    // The startup-phase packet: its length first, no type.
    std::string startup(int fd)
    {
        std::string len, rest;
        if (!read_exact(fd, len, 4))
            return failure = "no startup", std::string{};
        const uint32_t n = socketley::bytes::load_be32(len.data());
        read_exact(fd, rest, n - 4);
        return len + rest;
    }
    // A typed message: (type, body).
    std::pair<char, std::string> next(int fd)
    {
        std::string head, body;
        if (!read_exact(fd, head, 5))
            return {0, {}};
        const uint32_t n = socketley::bytes::load_be32(head.data() + 1);
        read_exact(fd, body, n - 4);
        return {head[0], body};
    }
    static void send_all(int fd, std::string_view b) { ::send(fd, b.data(), b.size(), MSG_NOSIGNAL); }
};

struct rig
{
    event_loop loop;
    rig() { REQUIRE(loop.init()); }
    // A client let go keeps its connection until the ring has answered what it had out: answered before the loop goes.
    ~rig()
    {
        for (int i = 0; i < 200; ++i)
            loop.poll_completions(1);
    }
    bool until(const std::function<bool()>& f, int ms = 8000)
    {
        const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (!f() && std::chrono::steady_clock::now() < end)
            loop.poll_completions(5);
        return f();
    }
};

sql::target to(uint16_t port, std::string user = "app", std::string pw = "pw")
{
    sql::target t;
    t.host_or_path = "127.0.0.1";
    t.port = port;
    t.user = std::move(user);
    t.db = "appdb";
    t.password = std::move(pw);
    return t;
}

struct collected
{
    std::vector<std::string> columns;
    std::vector<uint32_t> oids;
    std::vector<std::vector<std::string>> rows;
    bool done{false};
    sql::result res;
};
void ask(sql::sql_client& c, std::string_view q, collected& out, std::span<const sql::param> params = {}, uint32_t timeout = 0)
{
    c.query(
        q, params,
        [&out](std::span<const sql::column_desc> cols) {
            for (const auto& d : cols)
            {
                out.columns.emplace_back(d.name);
                out.oids.push_back(d.type_oid);
            }
        },
        [&out](const sql::row_view& r) {
            std::vector<std::string> row;
            for (size_t i = 0; i < r.count; ++i)
                row.push_back(r.nulls[i] ? "<null>" : std::string(r.values[i]));
            out.rows.push_back(std::move(row));
        },
        [&out](const sql::result& r) {
            out.res = r;
            out.done = true;
        },
        timeout);
}

}   // namespace

TEST_CASE("a query before the sign-in waits for it, and its rows and tag come back")
{
    std::string seen_startup;
    fake_server s({[&](fake_server& f, int fd) {
        seen_startup = f.startup(fd);
        f.send_all(fd, msg('R', be32(3)));
        auto [t, pw] = f.next(fd);
        if (t != 'p' || pw != "pw\0"s)
            f.failure = "no cleartext password";
        f.send_all(fd, signed_in());
        auto [q, text] = f.next(fd);
        if (q != 'Q' || text != "SELECT 1\0"s)
            f.failure = "not the query";
        f.send_all(fd, row_desc("?column?", 23) + data_row("1") + complete("SELECT 1") + ready());
        auto [x, _] = f.next(fd);
        if (x != 'X')
            f.failure = "no Terminate";
    }});
    rig r;
    sql::sql_client c(r.loop, to(s.port));
    collected got;
    ask(c, "SELECT 1", got);
    REQUIRE(r.until([&] { return got.done; }));
    CHECK(got.res.ok);
    CHECK(got.res.tag == "SELECT 1");
    CHECK(got.res.rows == 1);
    CHECK(got.columns == std::vector<std::string>{"?column?"});
    CHECK(got.oids == std::vector<uint32_t>{23});
    REQUIRE(got.rows.size() == 1);
    CHECK(got.rows[0][0] == "1");
    CHECK(c.connected());
    CHECK(c.idle());
    CHECK(c.server_param("server_version") == "18.1");
    pg::startup_view v;
    std::string why;
    REQUIRE(pg::read_startup(seen_startup, v, why));
    CHECK(v.get("user") == "app");
    CHECK(v.get("database") == "appdb");
    CHECK(v.get("application_name") == "socketley");
    CHECK(v.get("replication").empty());
    c.close();
    REQUIRE(r.until([&] { return s.done.load(); }));
    CHECK(s.failure.empty());
}

TEST_CASE("SCRAM signs in, a wrong password ends every query with 28P01")
{
    const auto cred = sasl::scram_make(sasl::scram_hash::sha256, "pw", "salt-0123456789a", 4096);
    const auto scram_server = [&](fake_server& f, int fd, bool accept) {
        f.startup(fd);
        f.send_all(fd, msg('R', be32(10) + "SCRAM-SHA-256\0\0"s));
        auto [t1, b1] = f.next(fd);
        const size_t nul = b1.find('\0');
        sasl::scram_server srv(sasl::scram_hash::sha256);
        srv.take_user("app");
        std::string user, why, fin;
        if (t1 != 'p' || !srv.client_first(std::string_view(b1).substr(nul + 5), user, why))
            return void(f.failure = "bad SASLInitialResponse: " + why);
        f.send_all(fd, msg('R', be32(11) + srv.server_first(cred)));
        auto [t2, b2] = f.next(fd);
        if (!srv.client_final(b2, fin, why))
        {
            std::string e;
            pg::build_error(e, "FATAL", "28P01", "password authentication failed for user \"app\"");
            f.send_all(fd, e);
            return;
        }
        if (!accept)
            return;
        f.send_all(fd, msg('R', be32(12) + fin) + signed_in());
        auto [q, text] = f.next(fd);
        f.send_all(fd, complete("SELECT 0") + ready());
    };
    {
        fake_server s({[&](fake_server& f, int fd) { scram_server(f, fd, true); }});
        rig r;
        sql::sql_client c(r.loop, to(s.port));
        collected got;
        ask(c, "SELECT 0", got);
        REQUIRE(r.until([&] { return got.done; }));
        CHECK(got.res.ok);
        CHECK(s.failure.empty());
    }
    {
        fake_server s({[&](fake_server& f, int fd) { scram_server(f, fd, true); }});
        rig r;
        sql::sql_client c(r.loop, to(s.port, "app", "not-pw"));
        collected one, two;
        ask(c, "SELECT 0", one);
        ask(c, "SELECT 1", two);
        REQUIRE(r.until([&] { return one.done && two.done; }));
        CHECK_FALSE(one.res.ok);
        CHECK(one.res.sqlstate == "28P01");
        CHECK(two.res.sqlstate == "28P01");
        CHECK_FALSE(c.connected());
    }
}

TEST_CASE("parameters go as Parse, Bind, Describe, Execute and Sync of the unnamed statement, in text")
{
    std::vector<std::pair<char, std::string>> seen;
    fake_server s({[&](fake_server& f, int fd) {
        f.startup(fd);
        f.send_all(fd, signed_in());
        for (int i = 0; i < 5; ++i)
            seen.push_back(f.next(fd));
        f.send_all(fd, msg('1', "") + msg('2', "") + row_desc("int4", 23) + data_row("42") + complete("SELECT 1") + ready());
        auto [q, text] = f.next(fd);
        std::string e;
        pg::build_error(e, "ERROR", "42P01", "relation \"nope\" does not exist");
        f.send_all(fd, e + ready());
        f.next(fd);
    }});
    rig r;
    sql::sql_client c(r.loop, to(s.port));
    collected got, bad;
    const sql::param params[] = {{"42", false}, {{}, true}};
    ask(c, "SELECT $1::int, $2::text", got, params);
    ask(c, "SELECT * FROM nope", bad);
    REQUIRE(r.until([&] { return got.done && bad.done; }));
    REQUIRE(seen.size() == 5);
    std::string types;
    for (const auto& m : seen)
        types += m.first;
    CHECK(types == "PBDES");
    pg::parse_view pv;
    REQUIRE(pg::read_parse(seen[0].second, pv));
    CHECK(pv.name.empty());
    CHECK(pv.query == "SELECT $1::int, $2::text");
    CHECK(seen[1].second == "\0\0\0\0\0\x02"s + be32(2) + "42" + be32(0xffffffff) + "\0\0"s);
    CHECK(got.res.ok);
    REQUIRE(got.rows.size() == 1);
    CHECK(got.rows[0][0] == "42");
    CHECK_FALSE(bad.res.ok);
    CHECK(bad.res.sqlstate == "42P01");
    CHECK(bad.res.message == "relation \"nope\" does not exist");
    c.close();
}

TEST_CASE("a statement past its deadline is cancelled on a connection of its own, with the server's key")
{
    std::string cancel;
    std::atomic<int> stage{0};
    int first_fd = -1;
    fake_server s({[&](fake_server& f, int fd) {
                       f.startup(fd);
                       f.send_all(fd, signed_in());
                       f.next(fd);
                       first_fd = ::dup(fd);
                       stage = 1;
                   },
                   [&](fake_server& f, int fd) {
                       std::string len, rest;
                       fake_server::read_exact(fd, len, 4);
                       fake_server::read_exact(fd, rest, socketley::bytes::load_be32(len.data()) - 4);
                       cancel = len + rest;
                       std::string e;
                       pg::build_error(e, "ERROR", "57014", "canceling statement due to user request");
                       f.send_all(first_fd, e + ready());
                       stage = 2;
                   }});
    rig r;
    sql::sql_client c(r.loop, to(s.port));
    collected got;
    ask(c, "SELECT pg_sleep(60)", got, {}, 200);
    REQUIRE(r.until([&] { return got.done; }));
    CHECK(got.res.sqlstate == "57014");
    pg::cancel_view cv;
    REQUIRE(pg::read_cancel(cancel, cv));
    CHECK(cv.pid == 77);
    CHECK(cv.secret == "wxyz");
    c.close();
    REQUIRE(r.until([&] { return s.done.load(); }));
    if (first_fd >= 0)
        ::close(first_fd);
}

TEST_CASE("a replication connection streams XLogData, answers a keepalive that asks, and reports what was confirmed")
{
    std::string seen_startup, command;
    std::vector<std::string> statuses;
    std::atomic<int> nstatus{0};
    fake_server s({[&](fake_server& f, int fd) {
        seen_startup = f.startup(fd);
        f.send_all(fd, signed_in());
        auto [q, text] = f.next(fd);
        command = text;
        f.send_all(fd, msg('W', "\0\0\0"s));
        f.send_all(fd, msg('d', "w"s + be64(0x100) + be64(0x180) + be64(5) + "BEGIN-MSG"));
        f.send_all(fd, msg('d', "k"s + be64(0x200) + be64(6) + "\x01"s));
        auto [d1, s1] = f.next(fd);
        statuses.push_back(s1);
        ++nstatus;
        auto [d2, s2] = f.next(fd);
        statuses.push_back(s2);
        ++nstatus;
        f.send_all(fd, msg('c', ""));
        auto [c1, _] = f.next(fd);
        f.send_all(fd, complete("COPY 0") + ready());
        f.next(fd);
    }});
    rig r;
    sql::target t = to(s.port);
    t.replication = true;
    sql::sql_client c(r.loop, t);
    std::vector<std::pair<uint64_t, std::string>> xlog;
    bool ended = false;
    sql::result end;
    pg::slot_spec spec;
    spec.slot = "s1";
    spec.publications = {"pub"};
    c.start_replication(spec, 0x100, [&](uint64_t from, uint64_t, std::string_view data) {
        xlog.emplace_back(from, std::string(data));
    }, [&](const sql::result& res) {
        end = res;
        ended = true;
    });
    REQUIRE(r.until([&] { return nstatus.load() >= 1 || ended; }));
    c.confirm(0x180);
    REQUIRE(r.until([&] { return ended; }));
    CHECK(end.ok);
    pg::startup_view v;
    std::string why;
    REQUIRE(pg::read_startup(seen_startup, v, why));
    CHECK(v.get("replication") == "database");
    CHECK(command.starts_with("START_REPLICATION SLOT"));
    REQUIRE(xlog.size() == 1);
    CHECK(xlog[0].first == 0x100);
    CHECK(xlog[0].second == "BEGIN-MSG");
    REQUIRE(statuses.size() == 2);
    // The keepalive's answer: written up to what was received, nothing confirmed yet; then the confirmation.
    CHECK(statuses[0][0] == 'r');
    CHECK(socketley::bytes::load_be64(statuses[0].data() + 1) == 0x200);
    CHECK(socketley::bytes::load_be64(statuses[0].data() + 9) == 0);
    CHECK(socketley::bytes::load_be64(statuses[1].data() + 9) == 0x180);
    CHECK(socketley::bytes::load_be64(statuses[1].data() + 17) == 0x180);
    c.close();
}

TEST_CASE("a client freed with a query in flight calls nothing back and leaves the ring clean")
{
    fake_server s({[&](fake_server& f, int fd) {
        f.startup(fd);
        f.send_all(fd, signed_in());
        f.next(fd);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        f.send_all(fd, complete("SELECT 0") + ready());
    }});
    rig r;
    collected got;
    {
        auto c = std::make_unique<sql::sql_client>(r.loop, to(s.port));
        ask(*c, "SELECT 0", got);
        r.until([&] { return c->connected(); });
    }
    r.until([&] { return s.done.load(); }, 3000);
    for (int i = 0; i < 50; ++i)
        r.loop.poll_completions(5);
    CHECK_FALSE(got.done);
}

TEST_CASE("a server that cannot be reached ends the query with 08006")
{
    rig r;
    sql::sql_client c(r.loop, to(1));
    collected got;
    ask(c, "SELECT 1", got);
    REQUIRE(r.until([&] { return got.done; }));
    CHECK(got.res.sqlstate == "08006");
    CHECK_FALSE(got.res.message.empty());
}

// A real Postgres with wal_level=logical when SQL_TEST_PG names one ("port user password database"); skipped otherwise.
TEST_CASE("against a real Postgres: a query, a cancel, and a logical replication stream that carries an insert")
{
    const char* env = std::getenv("SQL_TEST_PG");
    if (!env)
        return;
    char user[64] = {}, pw[64] = {}, db[64] = {};
    int port = 0;
    REQUIRE(std::sscanf(env, "%d %63s %63s %63s", &port, user, pw, db) == 4);
    rig r;
    sql::target t = to(static_cast<uint16_t>(port), user, pw);
    t.db = db;
    sql::sql_client c(r.loop, t);
    collected ver, made, pub, slept;
    ask(c, "SELECT current_setting('server_version_num')::int >= 140000", ver);
    ask(c, "DROP TABLE IF EXISTS h1_live; CREATE TABLE h1_live (id int PRIMARY KEY, v text)", made);
    ask(c, "DROP PUBLICATION IF EXISTS h1_pub; CREATE PUBLICATION h1_pub FOR TABLE h1_live", pub);
    ask(c, "SELECT pg_sleep(30)", slept, {}, 300);
    REQUIRE(r.until([&] { return slept.done; }, 15000));
    CHECK(ver.res.ok);
    REQUIRE(ver.rows.size() == 1);
    CHECK(ver.rows[0][0] == "t");
    CHECK(made.res.ok);
    CHECK(pub.res.ok);
    CHECK(slept.res.sqlstate == "57014");

    sql::target rt = t;
    rt.replication = true;
    sql::sql_client rep(r.loop, rt);
    collected ident, slot;
    ask(rep, "IDENTIFY_SYSTEM", ident);
    pg::slot_spec spec;
    spec.slot = "h1_slot";
    spec.publications = {"h1_pub"};
    spec.proto_version = 1;
    spec.streaming = "off";
    ask(rep, pg::create_slot_command(spec, false), slot);
    REQUIRE(r.until([&] { return slot.done; }, 15000));
    CHECK(ident.res.ok);
    INFO(slot.res.message);
    REQUIRE(slot.res.ok);
    REQUIRE(ident.rows.size() == 1);
    std::vector<std::string_view> row(ident.rows[0].begin(), ident.rows[0].end());
    pg::system_id sid;
    REQUIRE(pg::read_identify_system(row, sid));
    std::vector<std::string> kinds;
    bool ended = false;
    sql::result end;
    rep.start_replication(spec, 0, [&](uint64_t, uint64_t, std::string_view data) {
        if (!data.empty())
            kinds.emplace_back(1, data[0]);
    }, [&](const sql::result& res) {
        end = res;
        ended = true;
    });
    collected ins;
    ask(c, "INSERT INTO h1_live VALUES (1, 'one')", ins);
    REQUIRE(r.until([&] { return std::find(kinds.begin(), kinds.end(), "C") != kinds.end() || ended; }, 15000));
    INFO(end.message);
    CHECK_FALSE(ended);
    CHECK(std::find(kinds.begin(), kinds.end(), "B") != kinds.end());
    CHECK(std::find(kinds.begin(), kinds.end(), "R") != kinds.end());
    CHECK(std::find(kinds.begin(), kinds.end(), "I") != kinds.end());
    rep.close();
    collected drop;
    ask(c, "SELECT pg_drop_replication_slot('h1_slot') FROM pg_replication_slots WHERE slot_name = 'h1_slot' AND NOT active", drop);
    r.until([&] { return drop.done; }, 3000);
    // The walsender lets go of the slot a moment after the connection ends.
    for (int i = 0; i < 20 && !(drop.res.ok && drop.rows.size() == 1); ++i)
    {
        drop = collected{};
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        ask(c, "SELECT pg_drop_replication_slot('h1_slot') FROM pg_replication_slots WHERE slot_name = 'h1_slot' AND NOT active", drop);
        r.until([&] { return drop.done; }, 3000);
    }
    CHECK(drop.rows.size() == 1);
    c.close();
}
