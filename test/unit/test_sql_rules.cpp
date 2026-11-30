#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string>
#include <string_view>

#include "runtime/sql/sql_rules.h"
#include "shared/sql/sql_lex.h"

namespace sql = socketley::sql;

namespace
{

// What the pooler hands the rules for one statement: the lexer's facts of `text`, as client_link::judge does.
struct facts
{
    std::string normalized, tables;
    sql::rule_input in;
};

facts of(std::string_view text, std::string_view user = "app", std::string_view app = "web", std::string_view db = "app")
{
    facts f;
    sql::statement_info info;
    REQUIRE(sql::analyze(text, sql::dialect::postgres, info));
    f.normalized = sql::normalize(text, sql::dialect::postgres);
    for (size_t i = 0; i < info.table_count; ++i)
    {
        if (!f.tables.empty())
            f.tables += ',';
        if (!info.tables[i].schema.empty())
            f.tables += std::string(info.tables[i].schema) + ".";
        f.tables += info.tables[i].name;
    }
    f.in.fingerprint = info.fingerprint;
    f.in.text = text;
    f.in.normalized = f.normalized;
    f.in.tables = f.tables;
    f.in.user = user;
    f.in.database = db;
    f.in.application = app;
    f.in.kind = static_cast<uint8_t>(info.first);
    f.in.statements = info.statements;
    return f;
}

sql::verdict judge(const sql::rules& r, std::string_view text, std::string_view user = "app",
                   std::string_view app = "web")
{
    auto f = of(text, user, app);
    return r.judge(f.in);
}

sql::rules parsed(std::string_view text)
{
    sql::rules r;
    std::string why;
    REQUIRE_MESSAGE(r.parse(text, why), why);
    return r;
}

}   // namespace

TEST_CASE("rules: every selection matches what it says and nothing else")
{
    const auto r = parsed(
        "# a comment, then every selection once\n"
        "regex     ^\\s*DELETE\\s+FROM\\s+audit   refuse=\"audit is append-only\"\n"
        "table     secret                       refuse\n"
        "kind      ddl                          refuse=\"no DDL here\"\n"
        "user      reporting                    route=replica timeout=5m\n"
        "app       batch                        timeout=500ms\n"
        "db        archive                      log=none\n"
        "client    10.0.0.0/8                   log=all\n"
        "statement \"SELECT * FROM t WHERE id = $1\"  route=primary\n");
    CHECK(r.size() == 8);

    auto v = judge(r, "DELETE FROM audit WHERE a = 1");
    CHECK(v.refuse);
    CHECK(v.text == "audit is append-only");
    CHECK(v.rule == 2);
    CHECK_FALSE(judge(r, "DELETE FROM notes WHERE a = 1").refuse);
    CHECK_FALSE(judge(r, "SELECT * FROM audit").refuse);

    CHECK(judge(r, "SELECT * FROM secret").refuse);
    CHECK(judge(r, "SELECT * FROM public.secret").refuse);
    CHECK(judge(r, "SELECT * FROM Secret s JOIN other o ON true").refuse);
    CHECK_FALSE(judge(r, "SELECT * FROM secrets").refuse);

    v = judge(r, "CREATE TABLE x (a int)");
    CHECK(v.refuse);
    CHECK(v.text == "no DDL here");
    CHECK_FALSE(judge(r, "INSERT INTO x VALUES (1)").refuse);

    v = judge(r, "SELECT 1", "reporting");
    CHECK(v.to == sql::route::replica);
    CHECK(v.timeout_ms == 300000);
    CHECK(judge(r, "SELECT 1", "app").to == sql::route::any);

    CHECK(judge(r, "SELECT 1", "app", "batch").timeout_ms == 500);
    CHECK(judge(r, "SELECT 1", "app", "web").timeout_ms == 0);

    auto f = of("SELECT 1", "app", "web", "archive");
    CHECK(r.judge(f.in).log == sql::log_level::none);

    sockaddr_in in10{}, in11{};
    in10.sin_family = in11.sin_family = AF_INET;
    inet_pton(AF_INET, "10.1.2.3", &in10.sin_addr);
    inet_pton(AF_INET, "11.1.2.3", &in11.sin_addr);
    f = of("SELECT 1");
    f.in.client = reinterpret_cast<const sockaddr*>(&in10);
    CHECK(r.judge(f.in).log == sql::log_level::all);
    f.in.client = reinterpret_cast<const sockaddr*>(&in11);
    CHECK(r.judge(f.in).log == sql::log_level::slow);
    f.in.client = nullptr;
    CHECK(r.judge(f.in).log == sql::log_level::slow);

    CHECK(judge(r, "SELECT * FROM t WHERE id = 42").to == sql::route::primary);
    CHECK(judge(r, "select *  from t where id=7").to == sql::route::primary);
    CHECK(judge(r, "SELECT * FROM t WHERE id = 42 AND 1 = 1").to == sql::route::any);
}

TEST_CASE("rules: the first matching rule wins, and a statement no rule matches gets the defaults")
{
    const auto r = parsed("table notes log=all\nkind delete refuse=\"never for notes\"\n");
    auto v = judge(r, "DELETE FROM notes");
    CHECK_FALSE(v.refuse);
    CHECK(v.log == sql::log_level::all);
    CHECK(v.rule == 1);
    v = judge(r, "DELETE FROM other");
    CHECK(v.refuse);
    CHECK(v.rule == 2);
    v = judge(r, "SELECT 1");
    CHECK_FALSE(v.refuse);
    CHECK(v.rule == -1);
    CHECK(v.log == sql::log_level::slow);
}

TEST_CASE("rules: every action and its value")
{
    const auto r = parsed("kind select route=shard:3 timeout=2s log=full\nkind insert refuse\n");
    auto v = judge(r, "SELECT 1");
    CHECK(v.to == sql::route::shard);
    CHECK(v.shard == 3);
    CHECK(v.timeout_ms == 2000);
    CHECK(v.log == sql::log_level::full);
    v = judge(r, "INSERT INTO t VALUES (1)");
    CHECK(v.refuse);
    CHECK(v.text.empty());
}

TEST_CASE("rules: lines that are not rules are refused with their line number")
{
    for (auto [text, line] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
             {"kind select\n", "line 1"},
             {"# c\nkind sideways refuse\n", "line 2"},
             {"bogus x refuse\n", "line 1"},
             {"kind select route=nowhere\n", "line 1"},
             {"kind select route=shard:x\n", "line 1"},
             {"kind select timeout=0\n", "line 1"},
             {"kind select timeout=forever\n", "line 1"},
             {"kind select timeout=99999999ms\n", "line 1"},
             {"kind select log=loud\n", "line 1"},
             {"kind select frobnicate\n", "line 1"},
             {"regex (unclosed refuse\n", "line 1"},
             {"client 10.0.0.0/99 log=all\n", "line 1"},
             {"fingerprint zz log=all\n", "line 1"},
             {"profile lax\n", "line 1"},
             {"on_hook_error maybe\n", "line 1"},
             {"table\n", "line 1"},
         })
    {
        sql::rules r;
        std::string why;
        CHECK_MESSAGE(!r.parse(text, why), text);
        CHECK_MESSAGE(why.starts_with(line), text, " -> ", why);
    }
}

TEST_CASE("rules: a fingerprint, which anyone can make collide, only logs and times out")
{
    const auto fp = of("SELECT * FROM t WHERE id = 1").in.fingerprint;
    char hex[17];
    std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(fp));
    sql::rules r;
    std::string why;
    CHECK_FALSE(r.parse("fingerprint " + std::string(hex) + " refuse\n", why));
    CHECK_FALSE(r.parse("fingerprint " + std::string(hex) + " route=replica\n", why));
    REQUIRE(r.parse("fingerprint " + std::string(hex) + " timeout=1s log=all\n", why));
    const auto v = judge(r, "SELECT * FROM t WHERE id = 99");
    CHECK(v.timeout_ms == 1000);
    CHECK(v.log == sql::log_level::all);
    CHECK(judge(r, "SELECT * FROM u WHERE id = 99").timeout_ms == 0);
}

TEST_CASE("rules: profile strict refuses what reaches the server's files, also written otherwise")
{
    const auto r = parsed("profile strict\n");
    CHECK(r.strict());
    for (auto bad : {"SELECT 1; SELECT 2", "SELECT pg_read_file('postgresql.conf')",
                     "select PG_READ_BINARY_FILE('x')", "SELECT lo_import('/etc/passwd')", "SELECT lo_export(1, '/x')",
                     "ALTER SYSTEM SET work_mem = '1GB'", "CREATE EXTENSION file_fdw", "COPY t TO '/tmp/x'",
                     "COPY t FROM '/etc/passwd'", "COPY t TO PROGRAM 'id'", "DO $$ BEGIN NULL; END $$", "LOAD 'auto_explain'",
                     "CREATE FUNCTION f() RETURNS int LANGUAGE plpythonu AS 'return 1'",
                     "CREATE FUNCTION f() RETURNS int AS 'lib', 'f' LANGUAGE c",
                     // The same written with other whitespace, a comment in between, or another untrusted language.
                     "ALTER\tSYSTEM SET work_mem = '1GB'", "ALTER  SYSTEM SET work_mem = '1GB'",
                     "ALTER/**/SYSTEM SET work_mem = '1GB'", "COPY t TO\t'/tmp/x'", "COPY t TO PROGRAM\t'id'",
                     "DO\t$$ BEGIN NULL; END $$", "/* hi */ DO $$ BEGIN NULL; END $$", "LOAD\t'auto_explain'",
                     "CREATE\nEXTENSION file_fdw",
                     "CREATE FUNCTION f() RETURNS int LANGUAGE plpython3u AS 'return 1'",
                     "CREATE FUNCTION f() RETURNS int AS 'lib', 'f' LANGUAGE\tc"})
    {
        const auto v = judge(r, bad);
        CHECK_MESSAGE(v.refuse, bad);
        CHECK_MESSAGE(v.text.find("strict") != std::string::npos, bad, " -> ", v.text);
    }
    // Statements that only mention those words in a literal or a comment, or ordinary ones, pass.
    for (auto good : {"SELECT 1", "SELECT 'pg_read_file is documented'", "SELECT * FROM docs WHERE body = 'alter system'",
                      "INSERT INTO t VALUES ('do this')", "SELECT 1 -- lo_import later", "COPY t TO STDOUT",
                      "COPY t FROM STDIN", "SELECT download FROM t", "SELECT * FROM loader"})
        CHECK_MESSAGE(!judge(r, good).refuse, good);
    // Without the profile none of it is refused.
    const auto plain = parsed("# nothing\n");
    CHECK_FALSE(judge(plain, "SELECT 1; SELECT 2").refuse);
    CHECK_FALSE(judge(plain, "DO $$ BEGIN NULL; END $$").refuse);
}

TEST_CASE("rules: on_hook_error, and a file read again replaces the rules before it")
{
    sql::rules r;
    std::string why;
    REQUIRE(r.parse("on_hook_error refuse\nkind ddl refuse\n", why));
    CHECK(r.hook_error_refuses());
    CHECK(judge(r, "DROP TABLE t").refuse);
    REQUIRE(r.parse("kind insert refuse\n", why));
    CHECK_FALSE(r.hook_error_refuses());
    CHECK_FALSE(judge(r, "DROP TABLE t").refuse);
    CHECK(judge(r, "INSERT INTO t VALUES (1)").refuse);
    REQUIRE(r.parse("", why));
    CHECK(r.size() == 0);
}
