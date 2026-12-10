// runtime/sql/db_session over db_engine and a disk_store: statements as a client sends them -- DDL, INSERT, SELECT,
// transactions with their status and their rollback, a failed block, prepared statements with parameters and a
// portal read in parts, CREATE INDEX over rows already there, a constraint added over rows that break it, SET/SHOW,
// EXPLAIN, and the database reopened from its files.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <chrono>
#include <ctime>
#include <filesystem>
#include <memory>
#include <regex>
#include <string>
#include <vector>

#include "runtime/sql/db_collation.h"
#include "runtime/sql/db_engine.h"
#include "runtime/sql/db_keys.h"
#include "runtime/sql/db_session.h"
#include "runtime/sql/db_storage.h"

namespace db = socketley::sql::db;
namespace pg = socketley::sql::pg;
namespace fs = std::filesystem;

namespace
{

// What a statement answered: its columns, rows (NULL as "<null>"), tags, notices, the error, and that it ended.
struct answer final : pg::result_sink
{
    std::vector<std::string> cols;
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> tags, notices;
    std::string state, detail;
    bool done{false}, suspended_{false};
    void columns(std::span<const pg::column> c) override
    {
        cols.clear();
        for (const auto& x : c)
            cols.push_back(x.name);
    }
    void row(std::span<const pg::text_value> v) override
    {
        std::vector<std::string> r;
        for (const auto& x : v)
            r.push_back(x.null ? "<null>" : std::string(x.text));
        rows.push_back(std::move(r));
    }
    void complete(std::string_view t) override { tags.emplace_back(t); }
    void suspended() override { suspended_ = true; }
    void empty() override { tags.emplace_back("EMPTY"); }
    void notice(const pg::sql_error& n) override { notices.push_back(n.message); }
    void error(const pg::sql_error& e) override
    {
        state = e.sqlstate;
        detail = e.message;
    }
    void copy_in(uint16_t, bool) override { copying = true; }
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view d) override { data += d; }
    void finished() override { done = true; }
    bool copying{false};
    std::string data;
};

struct fixture
{
    std::string dir;
    std::unique_ptr<db::db_engine> e;

    fixture()
    {
        char t[] = "/tmp/sqldb-session-XXXXXX";
        dir = ::mkdtemp(t);
        open();
    }
    ~fixture()
    {
        e.reset();
        fs::remove_all(dir);
    }
    void open()
    {
        e = std::make_unique<db::db_engine>();
        db::engine_options o;
        o.dir = dir + "/db";
        o.temp_dir = dir + "/tmp";
        fs::create_directories(o.temp_dir);
        std::string why;
        REQUIRE_MESSAGE(e->open(o, nullptr, why), why);
        pump([&] { return e->ready(); });
        REQUIRE(e->ready());
    }
    // The loop's turns until `until` holds.
    template <class F>
    void pump(F until)
    {
        for (int i = 0; i < 100000 && !until(); ++i)
            e->run_later();
    }
    answer run(db::db_session& s, const std::string& sql)
    {
        answer a;
        s.run(sql, a);
        pump([&] { return a.done; });
        REQUIRE_MESSAGE(a.done, sql);
        if (!a.state.empty())
            MESSAGE(sql << " -> " << a.state << " " << a.detail);
        return a;
    }
};

}   // namespace

TEST_CASE("CREATE TABLE, INSERT and SELECT through a session, with the tags and rows Postgres gives")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "CREATE TABLE t (id serial PRIMARY KEY, name text NOT NULL, n int DEFAULT 7)").tags ==
          std::vector<std::string>{"CREATE TABLE"});
    // serial's sequence gives the ids; currval is this session's last one.
    auto ins = f.run(s, "INSERT INTO t (name) VALUES ('a'), ('b')");
    CHECK(ins.state.empty());
    CHECK(ins.tags == std::vector<std::string>{"INSERT 0 2"});
    auto sel = f.run(s, "SELECT id, name, n FROM t ORDER BY id");
    CHECK(sel.cols == std::vector<std::string>{"id", "name", "n"});
    CHECK(sel.rows == std::vector<std::vector<std::string>>{{"1", "a", "7"}, {"2", "b", "7"}});
    CHECK(sel.tags == std::vector<std::string>{"SELECT 2"});
    auto dup = f.run(s, "INSERT INTO t (id, name) VALUES (1, 'c')");
    CHECK(dup.state == "23505");
    auto nn = f.run(s, "INSERT INTO t (id, name) VALUES (3, NULL)");
    CHECK(nn.state == "23502");
    // Several statements in one query are one transaction: the error rolls back the first too.
    auto two = f.run(s, "INSERT INTO t (id, name) VALUES (10, 'x'); INSERT INTO t (id, name) VALUES (1, 'y')");
    CHECK(two.state == "23505");
    CHECK(f.run(s, "SELECT count(*) FROM t").rows == std::vector<std::vector<std::string>>{{"2"}});
    CHECK(f.run(s, "UPDATE t SET n = n + 1 WHERE id = 2").tags == std::vector<std::string>{"UPDATE 1"});
    CHECK(f.run(s, "DELETE FROM t WHERE id = 1").tags == std::vector<std::string>{"DELETE 1"});
    CHECK(f.run(s, "SELECT id, n FROM t").rows == std::vector<std::vector<std::string>>{{"2", "8"}});
    CHECK(f.run(s, "").tags == std::vector<std::string>{"EMPTY"});
    CHECK(f.run(s, "SELECT currval('t_id_seq')").rows == std::vector<std::vector<std::string>>{{"2"}});
    CHECK(f.run(s, "SELECT 't'::regclass").rows == std::vector<std::vector<std::string>>{{"t"}});
    CHECK(f.run(s, "SELECT 'nope'::regclass").state == "42P01");
    // A table without a primary key keeps its rows by row ids.
    REQUIRE(f.run(s, "CREATE TABLE log (line text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO log VALUES ('x'), ('y'), ('x')").state.empty());
    CHECK(f.run(s, "DELETE FROM log WHERE line = 'x'").tags == std::vector<std::string>{"DELETE 2"});
    CHECK(f.run(s, "SELECT line FROM log").rows == std::vector<std::vector<std::string>>{{"y"}});
}

TEST_CASE("BEGIN, COMMIT, ROLLBACK, savepoints and a failed block, with the session's status")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    db::db_session other(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, v text)").state.empty());
    CHECK(s.tx_status() == 'I');
    REQUIRE(f.run(s, "BEGIN").tags == std::vector<std::string>{"BEGIN"});
    CHECK(s.tx_status() == 'T');
    REQUIRE(f.run(s, "INSERT INTO a VALUES (1, 'one')").state.empty());
    // Not committed: the other session does not see it.
    CHECK(f.run(other, "SELECT count(*) FROM a").rows == std::vector<std::vector<std::string>>{{"0"}});
    REQUIRE(f.run(s, "SAVEPOINT p").state.empty());
    REQUIRE(f.run(s, "INSERT INTO a VALUES (2, 'two')").state.empty());
    REQUIRE(f.run(s, "ROLLBACK TO SAVEPOINT p").state.empty());
    REQUIRE(f.run(s, "COMMIT").tags == std::vector<std::string>{"COMMIT"});
    CHECK(s.tx_status() == 'I');
    CHECK(f.run(other, "SELECT id FROM a").rows == std::vector<std::vector<std::string>>{{"1"}});
    // A failed block answers 25P02 until ROLLBACK, and COMMIT of it is a ROLLBACK.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    CHECK(f.run(s, "INSERT INTO a VALUES (1, 'again')").state == "23505");
    CHECK(s.tx_status() == 'E');
    CHECK(f.run(s, "SELECT 1").state == "25P02");
    CHECK(f.run(s, "COMMIT").tags == std::vector<std::string>{"ROLLBACK"});
    CHECK(s.tx_status() == 'I');
    // DDL rolls back with its transaction.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE gone (x int PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO gone VALUES (1)").state.empty());
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    CHECK(f.run(s, "SELECT * FROM gone").state == "42P01");
    REQUIRE(f.run(s, "BEGIN ISOLATION LEVEL SERIALIZABLE").state.empty());
    CHECK(f.run(s, "SHOW transaction_isolation").rows == std::vector<std::vector<std::string>>{{"serializable"}});
    CHECK(f.run(s, "COMMIT").tags == std::vector<std::string>{"COMMIT"});
    // SET TRANSACTION right after BEGIN changes that transaction (pg_dump's opening), and only until its first query.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").state.empty());
    CHECK(f.run(s, "SHOW transaction_isolation").rows == std::vector<std::vector<std::string>>{{"repeatable read"}});
    CHECK(f.run(s, "INSERT INTO a VALUES (9, 'nine')").state == "25006");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    // READ UNCOMMITTED runs as READ COMMITTED and SHOW names it as asked, in the block and as the default.
    REQUIRE(f.run(s, "BEGIN ISOLATION LEVEL READ UNCOMMITTED").state.empty());
    CHECK(f.run(s, "SHOW transaction_isolation").rows == std::vector<std::vector<std::string>>{{"read uncommitted"}});
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    CHECK(f.run(s, "SHOW transaction_isolation").rows == std::vector<std::vector<std::string>>{{"read committed"}});
    REQUIRE(f.run(s, "SET default_transaction_isolation = 'read uncommitted'").state.empty());
    CHECK(f.run(s, "SHOW transaction_isolation").rows == std::vector<std::vector<std::string>>{{"read uncommitted"}});
    REQUIRE(f.run(s, "SET default_transaction_isolation = 'read committed'").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "SELECT 1").state.empty());
    CHECK(f.run(s, "SET TRANSACTION ISOLATION LEVEL READ COMMITTED").state.empty());   // the level it has
    CHECK(f.run(s, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ").state == "25001");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "BEGIN READ ONLY").state.empty());
    REQUIRE(f.run(s, "SELECT 1").state.empty());
    CHECK(f.run(s, "SET TRANSACTION READ WRITE").state == "25001");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    // The next transaction is as the session's default again.
    CHECK(f.run(s, "INSERT INTO a VALUES (9, 'nine')").state.empty());
}

TEST_CASE("a shard's participant prepares in its own namespace: no max_prepared_transactions, not in pg_prepared_xacts")
{
    fixture f;
    using rows = std::vector<std::vector<std::string>>;
    // Its sessions end before the engine they were made on is opened again below.
    {
    db::db_session user(*f.e, "app", "app", true);
    REQUIRE(f.run(user, "CREATE TABLE a (id int PRIMARY KEY, v text)").state.empty());
    // max_prepared_transactions is 0, as Postgres' default: a user's PREPARE is refused.
    REQUIRE(f.run(user, "BEGIN").state.empty());
    REQUIRE(f.run(user, "INSERT INTO a VALUES (1, 'user')").state.empty());
    CHECK(f.run(user, "PREPARE TRANSACTION 'g'").state == "55000");
    {
        db::db_session p(*f.e, "app", "app", true);
        p.participant(true);
        REQUIRE(f.run(p, "BEGIN").state.empty());
        REQUIRE(f.run(p, "INSERT INTO a VALUES (2, 'part')").state.empty());
        CHECK(f.run(p, "PREPARE TRANSACTION 'g'").tags == std::vector<std::string>{"PREPARE TRANSACTION"});
        // The same gid of a user's names another transaction, and the participant's is listed nowhere a user reads.
        CHECK(f.run(user, "SELECT count(*) FROM pg_prepared_xacts").rows == rows{{"0"}});
        CHECK(f.run(user, "COMMIT PREPARED 'g'").state == "42704");
        CHECK(f.run(user, "SELECT count(*) FROM a").rows == rows{{"0"}});
    }
    }
    // Across a restart it is there, still hidden, and a participant's session finishes it.
    f.e.reset();
    f.open();
    CHECK(f.e->txns().prepared().size() == 1);
    db::db_session again(*f.e, "app", "app", true);
    db::db_session p(*f.e, "app", "app", true);
    p.participant(true);
    CHECK(f.run(again, "SELECT count(*) FROM pg_prepared_xacts").rows == rows{{"0"}});
    CHECK(f.run(p, "COMMIT PREPARED 'g'").tags == std::vector<std::string>{"COMMIT PREPARED"});
    CHECK(f.run(again, "SELECT id, v FROM a").rows == rows{{"2", "part"}});
    CHECK(f.e->txns().prepared().empty());
    CHECK(f.run(p, "ROLLBACK PREPARED 'g'").state == "42704");
}

TEST_CASE("what pg_dump 18 and psql's \\d ask: LOCK TABLE, a sequence's row, ruleutils' text, acldefault, name[k]")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    db::db_session other(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TYPE mood AS ENUM ('sad', 'ok')").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE b (id int PRIMARY KEY, price numeric(8,2) CHECK (price >= 0), m mood DEFAULT 'ok', "
                     "at timestamptz DEFAULT '2026-01-01 00:00:00+00', n int DEFAULT 0 CHECK (n > 0 AND n < 10 OR n IS NULL))")
                .state.empty());
    // LOCK TABLE: in a block only; a conflicting NOWAIT refuses at once; a read-only block takes the weak modes alone.
    CHECK(f.run(s, "LOCK TABLE b").state == "25P01");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    CHECK(f.run(s, "LOCK TABLE b IN ACCESS EXCLUSIVE MODE").tags == std::vector<std::string>{"LOCK TABLE"});
    REQUIRE(f.run(other, "BEGIN").state.empty());
    CHECK(f.run(other, "LOCK b IN ACCESS SHARE MODE NOWAIT").state == "55P03");
    REQUIRE(f.run(other, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "COMMIT").state.empty());
    REQUIRE(f.run(s, "BEGIN READ ONLY").state.empty());
    CHECK(f.run(s, "LOCK TABLE b IN ACCESS SHARE MODE").state.empty());
    CHECK(f.run(s, "LOCK TABLE b IN SHARE MODE").state == "25006");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    CHECK(f.run(s, "BEGIN; LOCK TABLE nope; COMMIT").state == "42P01");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());   // the block BEGIN opened stays failed, as in Postgres
    // A sequence reads as its one row, and pg_get_sequence_data as pg_dump 18 reads it.
    REQUIRE(f.run(s, "CREATE SEQUENCE t START 100 INCREMENT 5").state.empty());
    CHECK(f.run(s, "SELECT last_value, log_cnt, is_called FROM t").rows == rows{{"100", "0", "f"}});
    REQUIRE(f.run(s, "SELECT nextval('t'), nextval('t')").state.empty());
    CHECK(f.run(s, "SELECT last_value, is_called FROM t").rows == rows{{"105", "t"}});
    CHECK(f.run(s, "SELECT d.last_value, d.is_called FROM pg_sequence s, pg_get_sequence_data(s.seqrelid) d").rows ==
          rows{{"105", "t"}});
    // Defaults and checks as ruleutils prints them: labelled constants, implicit casts under operators shown.
    const std::string defs = "SELECT a.attname, pg_get_expr(d.adbin, d.adrelid), pg_get_expr(d.adbin, d.adrelid, true) "
                             "FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum "
                             "WHERE d.adrelid = 'b'::regclass ORDER BY a.attnum";
    CHECK(f.run(s, defs).rows == rows{{"m", "'ok'::mood", "'ok'::mood"},
                                      {"at", "'2026-01-01 00:00:00+00'::timestamp with time zone",
                                       "'2026-01-01 00:00:00+00'::timestamp with time zone"},
                                      {"n", "0", "0"}});
    CHECK(f.run(s, "SELECT pg_get_constraintdef(oid), pg_get_constraintdef(oid, true) FROM pg_constraint "
                   "WHERE conrelid = 'b'::regclass AND contype = 'c' ORDER BY conname")
              .rows == rows{{"CHECK ((((n > 0) AND (n < 10)) OR (n IS NULL)))", "CHECK (n > 0 AND n < 10 OR n IS NULL)"},
                            {"CHECK ((price >= (0)::numeric))", "CHECK (price >= 0::numeric)"}});
    // The rest of what pg_dump's catalog queries call.
    CHECK(f.run(s, "SELECT 'pg_catalog'::regnamespace::oid, 'public'::regnamespace").rows == rows{{"11", "public"}});
    CHECK(f.run(s, "SELECT 'nowhere'::regnamespace").state == "3F000");
    CHECK(f.run(s, "SELECT (acldefault('r', 10))[1]::text LIKE '%=arwdDxtm/%', (acldefault('n', 10))[1]::text LIKE '%=UC/%', "
                   "(acldefault('f', 10))[1]::text LIKE '=X/%', cardinality(acldefault('r', 10))")
              .rows == rows{{"t", "t", "t", "1"}});
    CHECK(f.run(s, "SELECT * FROM pg_options_to_table(ARRAY['fillfactor=70', 'x'])").rows ==
          rows{{"fillfactor", "70"}, {"x", "<null>"}});
    CHECK(f.run(s, "SELECT typname[0] = '_', typname[1] FROM pg_type WHERE typname = '_int4'").rows == rows{{"t", "i"}});
    // initdb's ACLs of the schemas, the same text as their nspacl until a GRANT, so pg_dump writes no GRANT.
    CHECK(f.run(s, "SELECT pg_is_in_recovery(), count(*), bool_and(p.initprivs = n.nspacl) FROM pg_init_privs p "
                   "JOIN pg_namespace n ON n.oid = p.objoid")
              .rows == rows{{"f", "3", "t"}});
    // public is pg_database_owner's and gives PUBLIC USAGE alone, as since Postgres 15 and as pg_dump's baseline has it.
    CHECK(f.run(s, "SELECT nspacl FROM pg_namespace WHERE nspname = 'public'").rows ==
          rows{{"{pg_database_owner=UC/pg_database_owner,=U/pg_database_owner}"}});
    CHECK(f.run(s, "SELECT pg_table_size('b') > 0, pg_relation_size('t')").rows == rows{{"t", "8192"}});
    CHECK(f.run(s, "SELECT obj_description(2200, 'pg_namespace'), description FROM pg_description WHERE objoid = 2200")
              .rows == rows{{"standard public schema", "standard public schema"}});
    // pg_dump reads with an empty search path: a user's type, table and sequence are named with their schema.
    REQUIRE(f.run(s, "CREATE TABLE a (id serial PRIMARY KEY, m mood)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE r (a int REFERENCES a (id))").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW v AS SELECT id FROM b WHERE price < 10").state.empty());
    const std::string named =
        "SELECT format_type('public.mood'::regtype, -1), format_type('public.mood[]'::regtype, -1), "
        "pg_get_expr(d.adbin, d.adrelid), "
        "(SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.r'::regclass), "
        "pg_get_viewdef('public.v'::regclass) FROM pg_attrdef d WHERE d.adrelid = 'public.a'::regclass";
    CHECK(f.run(s, named).rows == rows{{"mood", "mood[]", "nextval('a_id_seq'::regclass)",
                                        "FOREIGN KEY (a) REFERENCES a(id)", "SELECT id FROM b WHERE (price < 10);"}});
    REQUIRE(f.run(s, "SET search_path = ''").state.empty());
    CHECK(f.run(s, named).rows ==
          rows{{"public.mood", "public.mood[]", "nextval('public.a_id_seq'::regclass)",
                "FOREIGN KEY (a) REFERENCES public.a(id)", "SELECT id FROM public.b WHERE (price < 10);"}});
    // A serial's default hangs on its sequence, so pg_dump sets it after the sequence it makes after the table.
    CHECK(f.run(s, "SELECT d.refobjid::regclass, d.deptype FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_attrdef a "
                   "ON d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND d.objid = a.oid "
                   "WHERE a.adrelid = 'public.a'::pg_catalog.regclass ORDER BY 2")
              .rows == rows{{"public.a", "a"}, {"public.a_id_seq", "n"}});
    // An identity has no pg_attrdef row; a generated column's expression is there, as pg_dump reads both.
    REQUIRE(f.run(s, "CREATE TABLE public.g (id int GENERATED BY DEFAULT AS IDENTITY, "
                     "x int GENERATED ALWAYS AS (id * 2) STORED)")
                .state.empty());
    CHECK(f.run(s, "SELECT a.attname, a.atthasdef, pg_catalog.pg_get_expr(d.adbin, d.adrelid) "
                   "FROM pg_catalog.pg_attribute a LEFT JOIN pg_catalog.pg_attrdef d "
                   "ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
                   "WHERE a.attrelid = 'public.g'::pg_catalog.regclass AND a.attnum > 0 ORDER BY a.attnum")
              .rows == rows{{"id", "f", "<null>"}, {"x", "t", "(id * 2)"}});
    // An identity's sequence named as pg_dump names it; CREATE SEQUENCE takes no such option.
    REQUIRE(f.run(s, "CREATE TABLE public.h (id int)").state.empty());
    CHECK(f.run(s, "ALTER TABLE public.h ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY ("
                   "SEQUENCE NAME public.h_ids START WITH 5 INCREMENT BY 1 NO MINVALUE NO MAXVALUE CACHE 1)")
              .state.empty());
    CHECK(f.run(s, "SELECT pg_catalog.pg_get_serial_sequence('public.h', 'id'), pg_catalog.nextval('public.h_ids')")
              .rows == rows{{"public.h_ids", "5"}});
    CHECK(f.run(s, "CREATE SEQUENCE public.z SEQUENCE NAME public.y").state == "42601");
    // pg_dump -Fc's database entry reads the shared catalogs' labels, comments and settings.
    CHECK(f.run(s, "SELECT (SELECT count(*) FROM pg_catalog.pg_shseclabel), "
                   "(SELECT count(*) FROM pg_catalog.pg_shdescription), "
                   "(SELECT count(*) FROM pg_catalog.pg_db_role_setting)")
              .rows == rows{{"0", "0", "0"}});
    REQUIRE(f.run(s, "RESET search_path").state.empty());
}

TEST_CASE("prepared statements with parameters, a portal read in parts, and a plan made again after ALTER")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE p (id int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO p SELECT g, 'v' || g FROM generate_series(1, 10) g").state.empty());
    pg::statement_shape shape;
    pg::sql_error err;
    const uint32_t none[1] = {0};
    REQUIRE(s.prepare("q", "SELECT id, v FROM p WHERE id >= $1 ORDER BY id", none, shape, err));
    REQUIRE(shape.param_types.size() == 1);
    CHECK(shape.param_types[0] == db::types::int4);
    CHECK(shape.columns.size() == 2);
    const pg::text_value params[1] = {{false, "4"}};
    REQUIRE(s.bind("", "q", params, err));
    answer a;
    s.execute("", 3, a);
    f.pump([&] { return a.done; });
    CHECK(a.suspended_);
    CHECK(a.rows == std::vector<std::vector<std::string>>{{"4", "v4"}, {"5", "v5"}, {"6", "v6"}});
    answer b;
    s.execute("", 0, b);
    f.pump([&] { return b.done; });
    CHECK_FALSE(b.suspended_);
    CHECK(b.rows.size() == 4);
    CHECK(b.tags == std::vector<std::string>{"SELECT 4"});
    s.sync();
    // A parameter of the wrong form is refused at Bind.
    const pg::text_value bad[1] = {{false, "four"}};
    CHECK_FALSE(s.bind("", "q", bad, err));
    CHECK(err.sqlstate == "22P02");
    // The table changes: the statement's plan is made again against it.
    REQUIRE(f.run(s, "ALTER TABLE p ADD COLUMN w int DEFAULT 5").state.empty());
    REQUIRE(s.bind("", "q", params, err));
    answer c;
    s.execute("", 0, c);
    f.pump([&] { return c.done; });
    CHECK(c.state.empty());
    CHECK(c.rows.size() == 7);
}

TEST_CASE("CREATE INDEX fills from the rows, a unique one refuses duplicates, a check over bad rows is refused")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE r (id int PRIMARY KEY, k int, v int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO r SELECT g, g % 3, g FROM generate_series(1, 30) g").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX r_k ON r (k)").state.empty());
    auto e = f.run(s, "EXPLAIN SELECT v FROM r WHERE k = 1");
    REQUIRE_FALSE(e.rows.empty());
    MESSAGE(e.rows[0][0]);
    CHECK(f.run(s, "SELECT count(*) FROM r WHERE k = 1").rows == std::vector<std::vector<std::string>>{{"10"}});
    CHECK(f.run(s, "CREATE UNIQUE INDEX r_k_u ON r (k)").state == "23505");
    REQUIRE(f.run(s, "CREATE UNIQUE INDEX r_v_u ON r (v)").state.empty());
    CHECK(f.run(s, "INSERT INTO r VALUES (31, 0, 5)").state == "23505");
    CHECK(f.run(s, "ALTER TABLE r ADD CONSTRAINT small CHECK (v < 20)").state == "23514");
    REQUIRE(f.run(s, "ALTER TABLE r ADD CONSTRAINT pos CHECK (v > 0)").state.empty());
    CHECK(f.run(s, "INSERT INTO r VALUES (40, 1, -1)").state == "23514");
    CHECK(f.run(s, "ALTER TABLE r ALTER COLUMN k SET NOT NULL").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE child (id int PRIMARY KEY, r int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO child VALUES (1, 99)").state.empty());
    CHECK(f.run(s, "ALTER TABLE child ADD FOREIGN KEY (r) REFERENCES r").state == "23503");
}

TEST_CASE("SET and SHOW, and the database read back from its files")
{
    fixture f;
    {
        db::db_session s(*f.e, "app", "app", true);
        CHECK(f.run(s, "SHOW server_version").rows == std::vector<std::vector<std::string>>{{"19.0"}});
        REQUIRE(f.run(s, "SET statement_timeout = '5s'").state.empty());
        CHECK(f.run(s, "SHOW statement_timeout").rows == std::vector<std::vector<std::string>>{{"5s"}});
        // An integer setting is kept in its unit, rounded, and shown in the largest unit dividing it, as Postgres.
        const auto shown = [&](const char* set, const char* name) {
            const auto r = f.run(s, set);
            return r.state.empty() ? f.run(s, std::string("SHOW ") + name).rows.at(0).at(0) : "ERROR " + r.state;
        };
        CHECK(shown("SET statement_timeout = '120s'", "statement_timeout") == "2min");
        CHECK(shown("SET statement_timeout = 1500", "statement_timeout") == "1500ms");
        CHECK(shown("SET statement_timeout = '1.9ms'", "statement_timeout") == "2ms");
        CHECK(shown("SET statement_timeout = '1.5min'", "statement_timeout") == "90s");
        CHECK(shown("SET statement_timeout = '100us'", "statement_timeout") == "0");
        CHECK(shown("SET lock_timeout = '86400s'", "lock_timeout") == "1d");
        CHECK(shown("SET statement_timeout = 9999999999", "statement_timeout") == "ERROR 22023");
        CHECK(f.run(s, "SET statement_timeout = -1").detail ==
              "-1 ms is outside the valid range for parameter \"statement_timeout\" (0 ms .. 2147483647 ms)");
        CHECK(shown("SET work_mem = '65536'", "work_mem") == "64MB");
        CHECK(shown("SET work_mem = '1536kB'", "work_mem") == "1536kB");
        CHECK(shown("SET work_mem = '1kB'", "work_mem") == "ERROR 22023");
        CHECK(shown("SET work_mem = '1e30'", "work_mem") == "ERROR 22023");
        CHECK(shown("SET statement_timeout = '5s'", "statement_timeout") == "5s");
        CHECK(f.run(s, "SET server_version = '1'").state == "55P02");
        CHECK(f.run(s, "SET TimeZone = 'Nowhere/Land'").state == "22023");
        CHECK(f.run(s, "SHOW no_such_thing").state == "42704");
        REQUIRE(f.run(s, "CREATE TABLE keep (id int PRIMARY KEY, v text)").state.empty());
        REQUIRE(f.run(s, "INSERT INTO keep VALUES (1, 'kept')").state.empty());
    }
    f.e.reset();
    f.open();
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT v FROM keep").rows == std::vector<std::vector<std::string>>{{"kept"}});
}

TEST_CASE("ADD PRIMARY KEY moves the rows of a table without one; ANALYZE counts them; VACUUM has nothing to do")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // As pgbench -i makes its tables: rows first, the keys after.
    REQUIRE(f.run(s, "CREATE TABLE acc (aid int NOT NULL, bid int, abalance int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO acc SELECT g, 1 + g / 100, 0 FROM generate_series(1, 1000) g").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX acc_bid ON acc (bid)").state.empty());
    CHECK(f.run(s, "VACUUM ANALYZE acc").tags == std::vector<std::string>{"VACUUM"});
    REQUIRE(f.run(s, "ALTER TABLE acc ADD PRIMARY KEY (aid)").state.empty());
    CHECK(f.run(s, "SELECT bid FROM acc WHERE aid = 777").rows == std::vector<std::vector<std::string>>{{"8"}});
    CHECK(f.run(s, "SELECT count(*) FROM acc WHERE bid = 3").rows == std::vector<std::vector<std::string>>{{"100"}});
    CHECK(f.run(s, "INSERT INTO acc VALUES (5, 1, 0)").state == "23505");
    CHECK(f.run(s, "UPDATE acc SET abalance = abalance + 1 WHERE aid = 5").tags == std::vector<std::string>{"UPDATE 1"});
    CHECK(f.run(s, "SELECT count(*) FROM acc").rows == std::vector<std::vector<std::string>>{{"1000"}});
    // A duplicate or a NULL in the new key refuses it, and the table stays as it was.
    REQUIRE(f.run(s, "CREATE TABLE d (k int, v int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO d VALUES (1, 1), (2, 2), (1, 3)").state.empty());
    CHECK(f.run(s, "ALTER TABLE d ADD PRIMARY KEY (k)").state == "23505");
    REQUIRE(f.run(s, "CREATE TABLE n (k int, v int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO n VALUES (1, 1), (NULL, 2)").state.empty());
    CHECK(f.run(s, "ALTER TABLE n ADD PRIMARY KEY (k)").state == "23502");
    CHECK(f.run(s, "SELECT count(*) FROM d").rows == std::vector<std::vector<std::string>>{{"3"}});
    // ANALYZE leaves the figures the planner reads: the table's rows are counted.
    CHECK(f.run(s, "ANALYZE").tags == std::vector<std::string>{"ANALYZE"});
    const auto plan = f.run(s, "EXPLAIN SELECT * FROM acc");
    REQUIRE_FALSE(plan.rows.empty());
    CHECK(plan.rows[0][0].find("rows=1000") != std::string::npos);
    REQUIRE(f.run(s, "BEGIN").state.empty());
    CHECK(f.run(s, "VACUUM").state == "25001");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
}

TEST_CASE("CHECKPOINT writes the database's pages now, and is a superuser's alone")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (k int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, repeat('v', 100) FROM generate_series(1, 2000) g").state.empty());
    REQUIRE(f.e->store().pool().dirty_count() > 0);
    const uint64_t before = f.e->store().checkpoints();
    CHECK(f.run(s, "CHECKPOINT").tags == std::vector<std::string>{"CHECKPOINT"});
    CHECK(f.e->store().checkpoints() == before + 1);
    CHECK(f.e->store().pool().dirty_count() == 0);
    REQUIRE(f.run(s, "CREATE ROLE plain LOGIN").state.empty());
    db::db_session p(*f.e, "plain", "app", false);
    CHECK(f.run(p, "CHECKPOINT").state == "42501");
    CHECK(f.e->store().checkpoints() == before + 1);
}

TEST_CASE("COPY FROM STDIN in parts with defaults and a bad line, COPY TO STDOUT of a table and of a query")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, name text, n int DEFAULT 9)").state.empty());
    answer a;
    s.run("COPY c (id, name) FROM STDIN", a);
    f.pump([&] { return a.copying; });
    REQUIRE(a.copying);
    // A row split across two CopyData messages.
    s.copy_data("1\tone\n2\ttw");
    s.copy_data("o\n3\t\\N\n");
    s.copy_done(false, "");
    f.pump([&] { return a.done; });
    CHECK(a.state.empty());
    CHECK(a.tags == std::vector<std::string>{"COPY 3"});
    CHECK(f.run(s, "SELECT id, name, n FROM c ORDER BY id").rows ==
          std::vector<std::vector<std::string>>{{"1", "one", "9"}, {"2", "two", "9"}, {"3", "<null>", "9"}});
    answer bad;
    s.run("COPY c FROM STDIN", bad);
    f.pump([&] { return bad.copying; });
    s.copy_data("4\tfour\tnotanumber\n");
    s.copy_done(false, "");
    f.pump([&] { return bad.done; });
    CHECK(bad.state == "22P02");
    CHECK(f.run(s, "SELECT count(*) FROM c").rows == std::vector<std::vector<std::string>>{{"3"}});
    answer out;
    s.run("COPY c TO STDOUT", out);
    f.pump([&] { return out.done; });
    CHECK(out.data == "1\tone\t9\n2\ttwo\t9\n3\t\\N\t9\n");
    CHECK(out.tags == std::vector<std::string>{"COPY 3"});
    answer csv;
    s.run("COPY (SELECT id, name FROM c WHERE id < 3 ORDER BY id) TO STDOUT WITH (FORMAT csv, HEADER)", csv);
    f.pump([&] { return csv.done; });
    CHECK(csv.data == "id,name\n1,one\n2,two\n");
    CHECK(f.run(s, "COPY c FROM '/etc/passwd'").state == "0A000");
    // Many rows whose ids a sequence gives, block after block.
    REQUIRE(f.run(s, "CREATE TABLE many (id serial PRIMARY KEY, v int)").state.empty());
    answer m;
    s.run("COPY many (v) FROM STDIN", m);
    f.pump([&] { return m.copying; });
    std::string data;
    for (int i = 0; i < 2000; ++i)
        data += std::to_string(i) + "\n";
    s.copy_data(data);
    s.copy_done(false, "");
    f.pump([&] { return m.done; });
    CHECK(m.state == "");
    MESSAGE(m.detail);
    CHECK(f.run(s, "SELECT count(*), max(id) FROM many").rows == std::vector<std::vector<std::string>>{{"2000", "2000"}});
}

TEST_CASE("LISTEN and NOTIFY between two sessions: at commit, once per channel and payload, none after a rollback")
{
    fixture f;
    db::db_session a(*f.e, "app", "app", true), b(*f.e, "app", "app", true);
    std::vector<std::string> heard;
    a.listen_through(101, [&](const db::notification& n) {
        heard.push_back(std::to_string(n.sender_pid) + ":" + n.channel + ":" + n.payload);
    });
    b.listen_through(202, [](const db::notification&) {});
    CHECK(f.run(a, "LISTEN jobs").tags == std::vector<std::string>{"LISTEN"});
    CHECK(f.run(b, "NOTIFY jobs, 'one'").tags == std::vector<std::string>{"NOTIFY"});
    CHECK(heard == std::vector<std::string>{"202:jobs:one"});
    // Held to the commit, and folded: the same payload twice is sent once.
    REQUIRE(f.run(b, "BEGIN").state.empty());
    REQUIRE(f.run(b, "NOTIFY jobs, 'two'").state.empty());
    REQUIRE(f.run(b, "NOTIFY jobs, 'two'").state.empty());
    CHECK(heard.size() == 1);
    REQUIRE(f.run(b, "COMMIT").state.empty());
    CHECK(heard == std::vector<std::string>{"202:jobs:one", "202:jobs:two"});
    REQUIRE(f.run(b, "BEGIN").state.empty());
    REQUIRE(f.run(b, "SELECT pg_notify('jobs', 'three')").state.empty());
    REQUIRE(f.run(b, "ROLLBACK").state.empty());
    CHECK(heard.size() == 2);
    CHECK(f.run(a, "SELECT * FROM pg_listening_channels()").rows == std::vector<std::vector<std::string>>{{"jobs"}});
    REQUIRE(f.run(a, "UNLISTEN *").state.empty());
    REQUIRE(f.run(b, "NOTIFY jobs, 'four'").state.empty());
    CHECK(heard.size() == 2);
    CHECK(f.run(b, "NOTIFY \"\"").state == "42601");
    CHECK(f.run(b, "SELECT pg_notify('', 'x')").state == "22023");
}

TEST_CASE("the system catalogs: pg_class, pg_attribute, pg_index, information_schema, and pgbench's partition query")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE acc (aid int PRIMARY KEY, bid int NOT NULL, name varchar(20) DEFAULT 'x')").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX acc_bid ON acc (bid DESC)").state.empty());
    CHECK(f.run(s, "SELECT relname, relkind FROM pg_class WHERE relnamespace = 2200 ORDER BY relname").rows ==
          std::vector<std::vector<std::string>>{{"acc", "r"}, {"acc_bid", "i"}, {"acc_pkey", "i"}});
    CHECK(f.run(s, "SELECT a.attname, a.attnotnull, a.atthasdef FROM pg_catalog.pg_attribute a "
                   "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid WHERE c.relname = 'acc' AND a.attnum > 0 "
                   "ORDER BY a.attnum").rows ==
          std::vector<std::vector<std::string>>{{"aid", "t", "f"}, {"bid", "t", "f"}, {"name", "f", "t"}});
    CHECK(f.run(s, "SELECT i.indisprimary, i.indisunique FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                   "WHERE c.relname = 'acc_pkey'").rows == std::vector<std::vector<std::string>>{{"t", "t"}});
    CHECK(f.run(s, "SELECT column_name, data_type, character_maximum_length, is_nullable FROM information_schema.columns "
                   "WHERE table_name = 'acc' ORDER BY ordinal_position").rows ==
          std::vector<std::vector<std::string>>{{"aid", "integer", "<null>", "NO"},
                                                {"bid", "integer", "<null>", "NO"},
                                                {"name", "character varying", "20", "YES"}});
    CHECK(f.run(s, "SELECT indexdef FROM pg_indexes WHERE indexname = 'acc_bid'").rows ==
          std::vector<std::vector<std::string>>{{"CREATE INDEX acc_bid ON public.acc USING btree (bid DESC)"}});
    // pgbench asks whether pgbench_accounts is partitioned before every run.
    const auto part = f.run(s,
        "SELECT o.n, p.partstrat, pg_catalog.count(i.inhparent) FROM pg_catalog.pg_class AS c "
        "JOIN pg_catalog.pg_namespace AS n ON (n.oid = c.relnamespace) "
        "CROSS JOIN LATERAL (SELECT pg_catalog.array_position(pg_catalog.current_schemas(true), n.nspname)) AS o(n) "
        "LEFT JOIN pg_catalog.pg_partitioned_table AS p ON (p.partrelid = c.oid) "
        "LEFT JOIN pg_catalog.pg_inherits AS i ON (c.oid = i.inhparent) "
        "WHERE c.relname = 'acc' AND c.relkind IN ('r', 'p') GROUP BY 1, 2 ORDER BY 1 ASC LIMIT 1");
    CHECK(part.state.empty());
    MESSAGE(part.detail);
    CHECK(part.rows.size() == 1);
    CHECK(f.run(s, "SELECT count(*) > 50 FROM pg_type").rows == std::vector<std::vector<std::string>>{{"t"}});
    CHECK(f.run(s, "SELECT nspname FROM pg_namespace ORDER BY nspname").rows ==
          std::vector<std::vector<std::string>>{{"information_schema"}, {"pg_catalog"}, {"public"}});
    CHECK(f.run(s, "INSERT INTO pg_class (oid) VALUES (1)").state == "42809");
    // pgbench's question before its COPY: a regclass parameter given as a name.
    pg::statement_shape shape;
    pg::sql_error err;
    const uint32_t none[1] = {0};
    REQUIRE(s.prepare("rk", "SELECT relkind FROM pg_catalog.pg_class WHERE oid=$1::pg_catalog.regclass", none, shape, err));
    const pg::text_value name[1] = {{false, "acc"}};
    REQUIRE_MESSAGE(s.bind("", "rk", name, err), err.message);
    answer a;
    s.execute("", 0, a);
    f.pump([&] { return a.done; });
    CHECK(a.rows == std::vector<std::vector<std::string>>{{"r"}});
    const pg::text_value missing[1] = {{false, "nope"}};
    CHECK_FALSE(s.bind("", "rk", missing, err));
    CHECK(err.sqlstate == "42P01");
    CHECK(f.run(s, "SELECT 'pg_class'::regclass::oid").rows == std::vector<std::vector<std::string>>{{"1259"}});
}

TEST_CASE("a COPY of ten times the rows takes about ten times as long, with and without a primary key")
{
    for (const bool pk : {false, true})
    {
        fixture f;
        db::db_session s(*f.e, "app", "app", true);
        REQUIRE(f.run(s, pk ? "CREATE TABLE acc (aid int PRIMARY KEY, bid int, abalance int, filler char(84))"
                            : "CREATE TABLE acc (aid int NOT NULL, bid int, abalance int, filler char(84))").state.empty());
        int base = 0;
        std::vector<double> took;
        for (const int n : {10000, 100000})
        {
            answer a;
            // This thread's CPU time, which a loaded machine's preemption of a run of milliseconds does not stretch.
            const auto cpu = [] { timespec ts{}; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts); return ts.tv_sec + ts.tv_nsec / 1e9; };
            const double t0 = cpu();
            s.run("COPY acc FROM STDIN", a);
            f.pump([&] { return a.copying; });
            std::string chunk;
            for (int i = 1; i <= n; ++i)
            {
                chunk += std::to_string(base + i) + "\t1\t0\t\n";
                if (chunk.size() > 65536)
                {
                    s.copy_data(chunk);
                    chunk.clear();
                    f.e->run_later();
                }
            }
            s.copy_data(chunk);
            s.copy_done(false, "");
            f.pump([&] { return a.done; });
            REQUIRE(a.state.empty());
            base += n;
            took.push_back(cpu() - t0);
        }
        MESSAGE(std::string(pk ? "with" : "without") << " a key: 10000 rows " << took[0] << " s, 100000 rows " << took[1] << " s");
        // Each row's lock was searched for among all the transaction's before: a hundred times as long, where ten
        // times the rows take 15 to 24 times the CPU once the larger table is past the caches.
        CHECK(took[1] < took[0] * 60);
    }
}

TEST_CASE("temporary tables: the session's own pg_temp searched first, ON COMMIT, DISCARD, gone with the session and after a crash")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    auto a = std::make_unique<db::db_session>(*f.e, "app", "app", true);
    auto bp = std::make_unique<db::db_session>(*f.e, "app", "app", true);
    db::db_session& b = *bp;
    REQUIRE(f.run(*a, "CREATE TABLE t (v text)").state.empty());
    REQUIRE(f.run(*a, "INSERT INTO t VALUES ('public')").state.empty());
    CHECK(f.run(*a, "CREATE TEMP TABLE t (v text)").tags == std::vector<std::string>{"CREATE TABLE"});
    REQUIRE(f.run(*a, "INSERT INTO t VALUES ('temp')").state.empty());
    // The temporary schema leads the search path of its own session only.
    CHECK(f.run(*a, "SELECT v FROM t").rows == rows{{"temp"}});
    CHECK(f.run(*a, "SELECT v FROM public.t").rows == rows{{"public"}});
    CHECK(f.run(*a, "SELECT v FROM pg_temp.t").rows == rows{{"temp"}});
    CHECK(f.run(b, "SELECT v FROM t").rows == rows{{"public"}});
    auto ns = f.run(*a, "SELECT n.nspname, c.relpersistence FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE c.relname = 't' ORDER BY 2");
    REQUIRE(ns.rows.size() == 2);
    CHECK(ns.rows[0] == std::vector<std::string>{"public", "p"});
    const std::string tmp = ns.rows[1][0];
    CHECK(tmp.starts_with("pg_temp_"));
    CHECK(ns.rows[1][1] == "t");
    CHECK(f.run(b, "SELECT v FROM " + tmp + ".t").state == "0A000");
    CHECK(f.run(b, "INSERT INTO " + tmp + ".t VALUES ('x')").state == "0A000");
    CHECK(f.run(*a, "SELECT current_schemas(true)").rows == rows{{"{" + tmp + ",pg_catalog,public}"}});
    CHECK(f.run(*a, "SELECT current_schemas(false), current_schema()").rows == rows{{"{public}", "public"}});
    CHECK(f.run(*a, "SELECT pg_my_temp_schema() = (SELECT oid FROM pg_namespace WHERE nspname = '" + tmp + "')")
              .rows == rows{{"t"}});
    CHECK(f.run(b, "SELECT pg_is_other_temp_schema((SELECT oid FROM pg_namespace WHERE nspname = '" + tmp + "'))")
              .rows == rows{{"t"}});
    CHECK(f.run(b, "SELECT pg_my_temp_schema()").rows == rows{{"0"}});
    // Where a temporary relation may go, and what pg_temp makes temporary without the word.
    CHECK(f.run(*a, "CREATE TEMP TABLE public.x (n int)").state == "42P16");
    REQUIRE(f.run(*a, "CREATE TABLE pg_temp.y (n int)").state.empty());
    CHECK(f.run(*a, "SELECT relpersistence FROM pg_class WHERE relname = 'y'").rows == rows{{"t"}});
    CHECK(f.run(*a, "CREATE TABLE p (n int) ON COMMIT DELETE ROWS").state == "42P16");
    // A plain CREATE TABLE never lands in the temporary schema, though it leads the path.
    REQUIRE(f.run(*a, "CREATE TABLE plain (n int)").state.empty());
    CHECK(f.run(*a, "SELECT relpersistence FROM pg_class WHERE relname = 'plain'").rows == rows{{"p"}});
    // A view over a temporary table is temporary itself.
    auto v = f.run(*a, "CREATE VIEW tv AS SELECT v FROM t");
    CHECK(v.notices == std::vector<std::string>{"view \"tv\" will be a temporary view"});
    CHECK(f.run(*a, "SELECT relpersistence FROM pg_class WHERE relname = 'tv'").rows == rows{{"t"}});
    // ON COMMIT DELETE ROWS empties at every commit; ON COMMIT DROP drops at the commit of its transaction.
    REQUIRE(f.run(*a, "CREATE TEMP TABLE d (n int) ON COMMIT DELETE ROWS").state.empty());
    REQUIRE(f.run(*a, "BEGIN").state.empty());
    REQUIRE(f.run(*a, "INSERT INTO d VALUES (1), (2)").state.empty());
    CHECK(f.run(*a, "SELECT count(*) FROM d").rows == rows{{"2"}});
    REQUIRE(f.run(*a, "COMMIT").state.empty());
    CHECK(f.run(*a, "SELECT count(*) FROM d").rows == rows{{"0"}});
    REQUIRE(f.run(*a, "INSERT INTO d VALUES (3)").state.empty());
    CHECK(f.run(*a, "SELECT count(*) FROM d").rows == rows{{"0"}});
    REQUIRE(f.run(*a, "BEGIN").state.empty());
    REQUIRE(f.run(*a, "CREATE TEMP TABLE gone (n int) ON COMMIT DROP").state.empty());
    REQUIRE(f.run(*a, "INSERT INTO gone VALUES (1)").state.empty());
    CHECK(f.run(*a, "SELECT count(*) FROM gone").rows == rows{{"1"}});
    REQUIRE(f.run(*a, "COMMIT").state.empty());
    CHECK(f.run(*a, "SELECT count(*) FROM gone").state == "42P01");
    // DISCARD TEMP drops them all; the public table is found again.
    CHECK(f.run(*a, "DISCARD TEMP").tags == std::vector<std::string>{"DISCARD TEMP"});
    CHECK(f.run(*a, "SELECT v FROM t").rows == rows{{"public"}});
    CHECK(f.run(b, "SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").rows == rows{{"0"}});
    CHECK(f.run(*a, "BEGIN; DISCARD ALL").state == "25001");
    REQUIRE(f.run(*a, "ROLLBACK").state.empty());
    // A session's temporary schema goes with it.
    REQUIRE(f.run(*a, "CREATE TEMP TABLE again (n int)").state.empty());
    CHECK(f.run(b, "SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").rows == rows{{"1"}});
    a.reset();
    f.pump([&] { return f.run(b, "SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").rows == rows{{"0"}}; });
    CHECK(f.run(b, "SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").rows == rows{{"0"}});
    CHECK(f.run(b, "SELECT count(*) FROM pg_class WHERE relname = 'again'").rows == rows{{"0"}});
    // One a killed run left is dropped once the next run has read its catalog.
    auto c = std::make_unique<db::db_session>(*f.e, "app", "app", true);
    REQUIRE(f.run(*c, "CREATE TEMP TABLE left_over (n int)").state.empty());
    bp.reset();
    f.e->close();
    c.reset();
    f.open();
    db::db_session d(*f.e, "app", "app", true);
    CHECK(f.run(d, "SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'pg_temp%'").rows == rows{{"1"}});
    db::drop_leftover_temp_schemas(*f.e);
    f.pump([&] { return f.run(d, "SELECT count(*) FROM pg_class WHERE relname = 'left_over'").rows == rows{{"0"}}; });
    CHECK(f.run(d, "SELECT count(*) FROM pg_class WHERE relname = 'left_over'").rows == rows{{"0"}});
    CHECK(f.run(d, "SELECT v FROM t").rows == rows{{"public"}});
}

TEST_CASE("set-returning functions in the select list run in step per row as Postgres' ProjectSet; ROWS FROM of several")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT generate_series(1, 3)").rows == rows{{"1"}, {"2"}, {"3"}});
    CHECK(f.run(s, "SELECT generate_series(1, 3) + 10 AS g").rows == rows{{"11"}, {"12"}, {"13"}});
    CHECK(f.run(s, "SELECT generate_series(1, 3), generate_series(1, 2)").rows ==
          rows{{"1", "1"}, {"2", "2"}, {"3", "<null>"}});
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, n int, tags text[])").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1, 2, '{a,b}'), (2, 0, '{}'), (3, 1, '{c}')").state.empty());
    CHECK(f.run(s, "SELECT id, unnest(tags) FROM t ORDER BY 1, 2").rows == rows{{"1", "a"}, {"1", "b"}, {"3", "c"}});
    CHECK(f.run(s, "SELECT id, generate_series(1, n) AS g FROM t ORDER BY g DESC, id LIMIT 2").rows ==
          rows{{"1", "2"}, {"1", "1"}});
    CHECK(f.run(s, "SELECT count(*), generate_series(1, count(*)::int) FROM t").rows ==
          rows{{"3", "1"}, {"3", "2"}, {"3", "3"}});
    CHECK(f.run(s, "SELECT DISTINCT unnest(tags) FROM t ORDER BY 1").rows == rows{{"a"}, {"b"}, {"c"}});
    CHECK(f.run(s, "SELECT jsonb_array_elements('[1, \"x\"]')").rows == rows{{"1"}, {"\"x\""}});
    CHECK(f.run(s, "SELECT * FROM ROWS FROM (generate_series(1, 3), generate_series(10, 11)) WITH ORDINALITY AS x(a, b, n)")
              .rows == rows{{"1", "10", "1"}, {"2", "11", "2"}, {"3", "<null>", "3"}});
    // unnest of several arrays in FROM is ROWS FROM of one unnest each, as Django's bulk INSERT ... SELECT reads it.
    auto multi = f.run(s, "SELECT * FROM UNNEST('{x,y,z}'::varchar[], '{1,2}'::int4[]) WITH ORDINALITY");
    CHECK(multi.rows == rows{{"x", "1", "1"}, {"y", "2", "2"}, {"z", "<null>", "3"}});
    CHECK(multi.cols == std::vector<std::string>{"unnest", "unnest", "ordinality"});
    CHECK(f.run(s, "SELECT u.b FROM pg_catalog.unnest(ARRAY[1, 2], ARRAY['p', 'q']) AS u(a, b) WHERE a = 2").rows ==
          rows{{"q"}});
    REQUIRE(f.run(s, "CREATE TABLE z (a varchar, b int4)").state.empty());
    CHECK(f.run(s, "INSERT INTO z (a, b) SELECT * FROM UNNEST(('{p,q}')::varchar[], ('{7,8}')::int4[])").tags ==
          std::vector<std::string>{"INSERT 0 2"});
    auto rf = f.run(s, "SELECT * FROM ROWS FROM (unnest(ARRAY[1], ARRAY[2]))");
    CHECK(rf.state == "42601");
    CHECK(rf.detail == "multi-argument UNNEST() is not allowed in ROWS FROM()");
    REQUIRE(f.run(s, "CREATE TABLE u (v int)").state.empty());
    CHECK(f.run(s, "INSERT INTO u SELECT generate_series(1, 5)").tags == std::vector<std::string>{"INSERT 0 5"});
    auto ex = f.run(s, "EXPLAIN SELECT id, generate_series(1, n) FROM t");
    std::string plan;
    for (const auto& r : ex.rows)
        plan += r[0] + "\n";
    CHECK(plan.find("ProjectSet") != std::string::npos);
    // Where Postgres refuses them.
    CHECK(f.run(s, "SELECT 1 FROM t WHERE generate_series(1, 2) > 1").state == "0A000");
    auto agg = f.run(s, "SELECT sum(generate_series(1, 3))");
    CHECK(agg.state == "0A000");
    CHECK(agg.detail == "aggregate function calls cannot contain set-returning function calls");
    CHECK(f.run(s, "SELECT lag(generate_series(1, 2)) OVER ()").state == "0A000");
    CHECK(f.run(s, "SELECT 1 FROM t GROUP BY 1 HAVING generate_series(1, 2) > 0").state == "0A000");
}

TEST_CASE("named arguments in the places pg_proc's names give them, skipped ones taking their defaults")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT make_interval(days => 3)").rows == rows{{"3 days"}});
    CHECK(f.run(s, "SELECT make_interval(hours := 2, mins => 30)").rows == rows{{"02:30:00"}});
    CHECK(f.run(s, "SELECT make_interval(1, days => 2)").rows == rows{{"1 year 2 days"}});
    CHECK(f.run(s, "SELECT make_date(day => 29, month => 2, year => 2024)").rows == rows{{"2024-02-29"}});
    CHECK(f.run(s, "SELECT jsonb_set('{\"a\": 1}', '{b}', '2', create_if_missing => false)").rows == rows{{"{\"a\": 1}"}});
    CHECK(f.run(s, "SELECT regexp_replace('aaa', 'a', 'b', flags => 'g')").rows == rows{{"bbb"}});
    CHECK(f.run(s, "SELECT regexp_replace(string => 'abc', pattern => 'b', replacement => 'X')").rows == rows{{"aXc"}});
    auto bad = f.run(s, "SELECT make_interval(dayz => 3)");
    CHECK(bad.state == "42883");
    CHECK(bad.detail == "function make_interval(dayz => integer) does not exist");
    CHECK(f.run(s, "SELECT make_interval(days => 1, days => 2)").state == "42601");
    CHECK(f.run(s, "SELECT make_date(month => 2, day => 1)").state == "42883");
}

TEST_CASE("regclass prints as regclassout: system relations by name, quoted, qualified when the search path misses it")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT 'pg_class'::regclass, 'pg_catalog.pg_type'::regclass").rows == rows{{"pg_class", "pg_type"}});
    REQUIRE(f.run(s, "CREATE SCHEMA s2").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE s2.hidden (a int)").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX hidden_a ON s2.hidden (a)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE \"Mixed\" (a int)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE \"user\" (a int)").state.empty());
    CHECK(f.run(s, "SELECT 's2.hidden'::regclass").rows == rows{{"s2.hidden"}});
    CHECK(f.run(s, "SELECT oid::regclass FROM pg_class WHERE relname = 'hidden_a'").rows == rows{{"s2.hidden_a"}});
    CHECK(f.run(s, "SELECT '\"Mixed\"'::regclass, '\"user\"'::regclass").rows == rows{{"\"Mixed\"", "\"user\""}});
    REQUIRE(f.run(s, "SET search_path = s2, public").state.empty());
    CHECK(f.run(s, "SELECT 's2.hidden'::regclass, 'hidden_a'::regclass").rows == rows{{"hidden", "hidden_a"}});
    CHECK(f.run(s, "SELECT 12345678::oid::regclass").rows == rows{{"12345678"}});
}

TEST_CASE("CREATE TABLE AS: the table from the query's columns and types, filled, its count as SELECT n")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE src (id int PRIMARY KEY, name varchar(20), n numeric(6, 2))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO src VALUES (1, 'a', 1.5), (2, 'b', 2.25), (3, 'c', 3)").state.empty());
    CHECK(f.run(s, "CREATE TABLE copy1 AS SELECT id, name, n * 2 AS doubled, 'x' AS lit FROM src WHERE id < 3")
              .tags == std::vector<std::string>{"SELECT 2"});
    CHECK(f.run(s, "SELECT id, name, doubled, lit FROM copy1 ORDER BY id").rows ==
          rows{{"1", "a", "3.00", "x"}, {"2", "b", "4.50", "x"}});
    CHECK(f.run(s, "SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'copy1'::regclass "
                   "AND attnum > 0 ORDER BY attnum")
              .rows == rows{{"integer"}, {"character varying(20)"}, {"numeric"}, {"text"}});
    CHECK(f.run(s, "CREATE TABLE copy2 (a, b) AS SELECT id, name FROM src WITH NO DATA").tags ==
          std::vector<std::string>{"CREATE TABLE AS"});
    CHECK(f.run(s, "SELECT count(*) FROM copy2").rows == rows{{"0"}});
    CHECK(f.run(s, "SELECT a, b FROM copy2").cols == std::vector<std::string>{"a", "b"});
    auto again = f.run(s, "CREATE TABLE IF NOT EXISTS copy1 AS SELECT 1");
    CHECK(again.tags == std::vector<std::string>{"CREATE TABLE AS"});
    CHECK(again.notices == std::vector<std::string>{"relation \"copy1\" already exists, skipping"});
    CHECK(f.run(s, "CREATE TABLE copy1 AS SELECT 1").state == "42P07");
    CHECK(f.run(s, "CREATE TEMP TABLE tmp AS SELECT generate_series(1, 4) AS g").tags ==
          std::vector<std::string>{"SELECT 4"});
    CHECK(f.run(s, "SELECT relpersistence, (SELECT count(*) FROM tmp) FROM pg_class WHERE relname = 'tmp'").rows ==
          rows{{"t", "4"}});
    CHECK(f.run(s, "CREATE TABLE bad (a, b, c) AS SELECT 1, 2").state == "42601");
    CHECK(f.run(s, "CREATE TABLE bad2 AS SELECT * FROM nothing").state == "42P01");
}

TEST_CASE("auto-analyze: a table changed past 50 + 10 % of its rows is analyzed again; a rolled back change counts nothing")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const auto reltuples = [&] { return f.run(s, "SELECT reltuples FROM pg_class WHERE relname = 'a'").rows; };
    // An hour on, past the time a table waits after its last analysis.
    const auto analyze_due = [&] {
        db::run_due_analyses(*f.e, std::chrono::steady_clock::now() + std::chrono::hours(1));
        f.pump([] { return false; });
    };
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, v int)").state.empty());
    CHECK(reltuples() == rows{{"-1"}});
    REQUIRE(f.run(s, "INSERT INTO a SELECT g, g FROM generate_series(1, 1000) g").state.empty());
    analyze_due();
    CHECK(reltuples() == rows{{"1000"}});
    CHECK(f.e->auto_analyses() == 1);
    // 150 changes are the rule for 1000 rows: 120 are not enough, 40 more are.
    REQUIRE(f.run(s, "UPDATE a SET v = v + 1 WHERE id <= 120").state.empty());
    analyze_due();
    CHECK(f.e->auto_analyses() == 1);
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "DELETE FROM a WHERE id > 500").state.empty());
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    analyze_due();
    CHECK(f.e->auto_analyses() == 1);
    REQUIRE(f.run(s, "DELETE FROM a WHERE id > 960").state.empty());
    analyze_due();
    CHECK(f.e->auto_analyses() == 2);
    CHECK(reltuples() == rows{{"960"}});
    // A temporary table is its session's: never analyzed by the database.
    REQUIRE(f.run(s, "CREATE TEMP TABLE t AS SELECT generate_series(1, 500) AS g").state.empty());
    analyze_due();
    CHECK(f.e->auto_analyses() == 2);
}

TEST_CASE("auto-analyze: a table waits nine times its last analysis before the next, so a load is not scanned on")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO a SELECT g, repeat('x', 100) FROM generate_series(1, 20000) g").state.empty());
    const auto t0 = std::chrono::steady_clock::now();
    db::run_due_analyses(*f.e, t0);
    f.pump([] { return false; });
    const auto done = std::chrono::steady_clock::now();
    const auto took = done - t0;
    CHECK(f.e->auto_analyses() == 1);
    REQUIRE(f.run(s, "INSERT INTO a SELECT g, 'y' FROM generate_series(20001, 40000) g").state.empty());
    db::run_due_analyses(*f.e, done);
    f.pump([] { return false; });
    CHECK(f.e->auto_analyses() == 1);
    db::run_due_analyses(*f.e, std::chrono::steady_clock::now() + 10 * took);
    f.pump([] { return false; });
    CHECK(f.e->auto_analyses() == 2);
    CHECK(f.run(s, "SELECT reltuples FROM pg_class WHERE relname = 'a'").rows == rows{{"40000"}});
}

TEST_CASE("auto-analyze: at most three tables at once, the others when those are done")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    for (int i = 0; i < 5; ++i)
    {
        const std::string t = "t" + std::to_string(i);
        REQUIRE(f.run(s, "CREATE TABLE " + t + " (id int PRIMARY KEY)").state.empty());
        REQUIRE(f.run(s, "INSERT INTO " + t + " SELECT generate_series(1, 1000)").state.empty());
    }
    db::run_due_analyses(*f.e);
    CHECK(f.e->auto_analyses() == db::db_engine::max_auto_analyses);
    f.pump([] { return false; });
    db::run_due_analyses(*f.e);
    f.pump([] { return false; });
    CHECK(f.e->auto_analyses() == 5);
    db::run_due_analyses(*f.e);
    CHECK(f.e->auto_analyses() == 5);
}

TEST_CASE("joins of three and four tables give the same rows in every order FROM writes them")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, name text)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE o (id int PRIMARY KEY, cust int, item int)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE i (id int PRIMARY KEY, price int)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE r (cust int PRIMARY KEY, region text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 'c' || g FROM generate_series(1, 50) g").state.empty());
    REQUIRE(f.run(s, "INSERT INTO o SELECT g, g % 50 + 1, g % 7 + 1 FROM generate_series(1, 400) g").state.empty());
    REQUIRE(f.run(s, "INSERT INTO i SELECT g, g * 10 FROM generate_series(1, 7) g").state.empty());
    REQUIRE(f.run(s, "INSERT INTO r SELECT g, CASE WHEN g % 2 = 0 THEN 'even' ELSE 'odd' END FROM generate_series(1, 50) g")
                .state.empty());
    REQUIRE(f.run(s, "ANALYZE").state.empty());
    const std::string tail = " WHERE o.cust = c.id AND o.item = i.id AND r.cust = c.id AND i.price > 20 "
                             "GROUP BY r.region ORDER BY 1";
    const rows want = f.run(s, "SELECT r.region, count(*), sum(i.price) FROM c, o, i, r" + tail).rows;
    REQUIRE(want.size() == 2);
    for (const char* from : {"o, i, r, c", "r, c, i, o", "i, r, o, c", "c, r, o, i"})
        CHECK(f.run(s, std::string("SELECT r.region, count(*), sum(i.price) FROM ") + from + tail).rows == want);
    CHECK(f.run(s, "SELECT count(*) FROM o JOIN c ON o.cust = c.id JOIN i ON o.item = i.id").rows == rows{{"400"}});
    CHECK(f.run(s, "SELECT count(*) FROM c JOIN r ON c.id = r.cust").rows == rows{{"50"}});
}

TEST_CASE("the plan cache: the same text again runs the plan made before, never across a catalog change, a zone, a user or a temporary table")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session a(*f.e, "app", "app", true), b(*f.e, "other", "app", true);
    REQUIRE(f.run(a, "CREATE TABLE t (id int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(a, "INSERT INTO t VALUES (1, 'one'), (2, 'two')").state.empty());
    const uint64_t h0 = f.e->plan_cache_hits();
    CHECK(f.run(a, "SELECT * FROM t ORDER BY id").rows == rows{{"1", "one"}, {"2", "two"}});
    CHECK(f.run(a, "SELECT * FROM t ORDER BY id").rows == rows{{"1", "one"}, {"2", "two"}});
    CHECK(f.e->plan_cache_hits() == h0 + 1);
    // Another user binds it again (the rights are checked at binding).
    CHECK(f.run(b, "SELECT * FROM t ORDER BY id").rows.size() == 2);
    CHECK(f.e->plan_cache_hits() == h0 + 1);
    // DDL makes a new catalog: the plan made before is not taken, and SELECT * has the new column.
    REQUIRE(f.run(a, "ALTER TABLE t ADD COLUMN w int DEFAULT 7").state.empty());
    CHECK(f.run(a, "SELECT * FROM t ORDER BY id").rows == rows{{"1", "one", "7"}, {"2", "two", "7"}});
    CHECK(f.e->plan_cache_hits() == h0 + 1);
    // So does ANALYZE's new figures.
    CHECK(f.run(a, "SELECT * FROM t ORDER BY id").rows.size() == 2);
    CHECK(f.e->plan_cache_hits() == h0 + 2);
    REQUIRE(f.run(a, "ANALYZE t").state.empty());
    CHECK(f.run(a, "SELECT * FROM t ORDER BY id").rows.size() == 2);
    CHECK(f.e->plan_cache_hits() == h0 + 2);
    // A constant is read in the session's zone when the plan is made.
    const std::string ts = "SELECT '2024-01-01 00:00'::timestamptz";
    CHECK(f.run(a, ts).rows == rows{{"2024-01-01 00:00:00+00"}});
    REQUIRE(f.run(a, "SET TimeZone = 'Europe/Berlin'").state.empty());
    CHECK(f.run(a, ts).rows == rows{{"2024-01-01 00:00:00+01"}});
    // A temporary table of the same name is the session's own: the other session's plan is not taken.
    REQUIRE(f.run(b, "CREATE TEMP TABLE t (note text)").state.empty());
    REQUIRE(f.run(b, "INSERT INTO t VALUES ('b')").state.empty());
    CHECK(f.run(b, "SELECT * FROM t").rows == rows{{"b"}});
    CHECK(f.run(a, "SELECT * FROM t").rows.size() == 2);
    CHECK(f.run(b, "SELECT * FROM t").rows == rows{{"b"}});
    // Two statements in one string, or a transaction's own DDL, are planned as they come.
    REQUIRE(f.run(a, "BEGIN").state.empty());
    REQUIRE(f.run(a, "CREATE TABLE u (x int)").state.empty());
    CHECK(f.run(a, "SELECT count(*) FROM u").rows == rows{{"0"}});
    REQUIRE(f.run(a, "ROLLBACK").state.empty());
    CHECK(f.run(a, "SELECT count(*) FROM u").state == "42P01");
}

TEST_CASE("ADD COLUMN with a default: the rows already there read it, a constant without a rewrite, now() and serial by one")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    auto sp = std::make_unique<db::db_session>(*f.e, "app", "app", true);
    db::db_session& s = *sp;
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, name text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')").state.empty());
    REQUIRE(f.run(s, "ALTER TABLE t ADD COLUMN a int DEFAULT 7").state.empty());
    CHECK(f.run(s, "SELECT id, a FROM t ORDER BY id").rows == rows{{"1", "7"}, {"2", "7"}, {"3", "7"}});
    REQUIRE(f.run(s, "INSERT INTO t (id, name) VALUES (4, 'd')").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t (id, name, a) VALUES (5, 'e', NULL)").state.empty());
    CHECK(f.run(s, "SELECT id, a FROM t WHERE id > 3 ORDER BY id").rows == rows{{"4", "7"}, {"5", "<null>"}});
    CHECK(f.run(s, "SELECT atthasmissing, attmissingval FROM pg_attribute WHERE attrelid = 't'::regclass AND attname = 'a'")
              .rows == rows{{"t", "{7}"}});
    // NOT NULL with a default holds for the old rows; without one it is refused.
    CHECK(f.run(s, "ALTER TABLE t ADD COLUMN b int NOT NULL DEFAULT 0").state.empty());
    CHECK(f.run(s, "ALTER TABLE t ADD COLUMN e text NOT NULL").state == "23502");
    // An index, ANALYZE and an UPDATE of an old row read the missing value too.
    REQUIRE(f.run(s, "CREATE INDEX t_a ON t (a)").state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM t WHERE a = 7").rows == rows{{"4"}});
    REQUIRE(f.run(s, "UPDATE t SET name = 'A' WHERE id = 1").state.empty());
    CHECK(f.run(s, "SELECT name, a, b FROM t WHERE id = 1").rows == rows{{"A", "7", "0"}});
    // Defaults that are not one constant are taken row by row.
    REQUIRE(f.run(s, "ALTER TABLE t ADD COLUMN at timestamptz DEFAULT now()").state.empty());
    CHECK(f.run(s, "SELECT count(*), count(at), count(DISTINCT at) FROM t").rows == rows{{"5", "5", "1"}});
    REQUIRE(f.run(s, "ALTER TABLE t ADD COLUMN n serial").state.empty());
    CHECK(f.run(s, "SELECT count(DISTINCT n), min(n), max(n) FROM t").rows == rows{{"5", "1", "5"}});
    REQUIRE(f.run(s, "ALTER TABLE t ADD COLUMN g int GENERATED BY DEFAULT AS IDENTITY").state.empty());
    CHECK(f.run(s, "SELECT count(DISTINCT g), count(g) FROM t").rows == rows{{"5", "5"}});
    // Read back after a restart: the catalog keeps the missing value.  A session never outlives its engine.
    sp.reset();
    f.e->close();
    f.open();
    db::db_session s2(*f.e, "app", "app", true);
    CHECK(f.run(s2, "SELECT id, a, b FROM t WHERE id <= 2 ORDER BY id").rows == rows{{"1", "7", "0"}, {"2", "7", "0"}});
}

TEST_CASE("semi and anti joins answer as the subqueries do, NULLs and NOT IN's rule included")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, v int)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE u (k int PRIMARY KEY, v int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1, 1), (2, 2), (3, NULL), (4, 4)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO u VALUES (10, 2), (11, 3), (12, 4), (13, 4)").state.empty());
    CHECK(f.run(s, "EXPLAIN SELECT id FROM t WHERE v IN (SELECT v FROM u)").rows[0][0].find("Semi") != std::string::npos);
    CHECK(f.run(s, "SELECT id FROM t WHERE v IN (SELECT v FROM u) ORDER BY id").rows == rows{{"2"}, {"4"}});
    CHECK(f.run(s, "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.v = t.v) ORDER BY id").rows == rows{{"2"}, {"4"}});
    CHECK(f.run(s, "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM u WHERE u.v = t.v) ORDER BY id").rows ==
          rows{{"1"}, {"3"}});
    // NOT IN: a NULL on the left is unknown, so its row goes; a NULL on the right leaves no row at all.
    CHECK(f.run(s, "SELECT id FROM t WHERE v NOT IN (SELECT v FROM u) ORDER BY id").rows == rows{{"1"}});
    REQUIRE(f.run(s, "INSERT INTO u VALUES (14, NULL)").state.empty());
    CHECK(f.run(s, "SELECT id FROM t WHERE v NOT IN (SELECT v FROM u) ORDER BY id").rows.empty());
    CHECK(f.run(s, "SELECT id FROM t WHERE v IN (SELECT v FROM u WHERE k > 11) ORDER BY id").rows == rows{{"4"}});
    CHECK(f.run(s, "SELECT count(*) FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.v = t.v AND u.k = 13)").rows ==
          rows{{"1"}});
}

TEST_CASE("ANALYZE of long values writes figures past a page, read back after the database is opened again")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    {
        db::db_session s(*f.e, "app", "app", true);
        REQUIRE(f.run(s, "CREATE TABLE w (id int PRIMARY KEY, pad text)").state.empty());
        REQUIRE(f.run(s, "INSERT INTO w SELECT g, repeat(chr(65 + g % 26), 300) || g FROM generate_series(1, 2000) g")
                    .state.empty());
        REQUIRE(f.run(s, "ANALYZE w").state.empty());
        CHECK(f.run(s, "SELECT reltuples FROM pg_class WHERE relname = 'w'").rows == rows{{"2000"}});
        REQUIRE(f.run(s, "INSERT INTO w VALUES (5000, 'after')").state.empty());
    }
    f.e->close();
    f.open();
    db::db_session s2(*f.e, "app", "app", true);
    CHECK(f.run(s2, "SELECT count(*) FROM w").rows == rows{{"2001"}});
    CHECK(f.run(s2, "SELECT reltuples FROM pg_class WHERE relname = 'w'").rows == rows{{"2000"}});
}

TEST_CASE("ANALYZE of the recovery test's table: its figures read back in the next catalog")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE acked (id bigint PRIMARY KEY, writer int, pad text)").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX acked_writer ON acked (writer)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO acked SELECT 10000000 + w * 1000000 + i, w, repeat('x', i % 200) "
                     "FROM generate_series(0, 3) w, generate_series(1, 3000) i")
                .state.empty());
    auto a = f.run(s, "ANALYZE acked");
    CHECK(a.state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM acked").rows == rows{{"12000"}});
    CHECK(f.run(s, "SELECT reltuples FROM pg_class WHERE relname = 'acked'").rows == rows{{"12000"}});
}

TEST_CASE("a catalog that no longer reads lets the statements waiting for it go, and refuses the next with 58030")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // A schema row whose bytes do not decode, written beside the engine as a damaged file would hold it.
    std::string k;
    db::keys::put_int(k, 1);
    db::keys::put_int(k, 999999);
    db::commit c;
    c.changes.push_back({db::catalog_tree, k, std::string("\x7f", 1)});
    std::vector<db::commit> v;
    v.push_back(std::move(c));
    bool called = false;
    f.e->store().commit(std::move(v), [&](bool, std::vector<uint64_t>) { called = true; });
    f.pump([&] { return called; });
    REQUIRE(called);
    // The DDL commits, then waits for the catalog to be read again; that read fails.
    CHECK(f.run(s, "CREATE TABLE t (id int)").state.empty());
    const auto a = f.run(s, "SELECT 1");
    CHECK(a.state == "58030");
}

TEST_CASE("what reads only constants fails while planned, as Postgres folds it, and what a constant skips is not read")
{
    // Every answer here is Postgres 18.7's: its eval_const_expressions errs before any row, even of an empty table.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE e (x int)").state.empty());
    CHECK(f.run(s, "SELECT x + 1/0 FROM e").state == "22012");
    CHECK(f.run(s, "SELECT CASE WHEN x > 0 THEN 1/0 ELSE 1 END FROM e").state == "22012");
    CHECK(f.run(s, "SELECT coalesce(x, 1/0) FROM e").state == "22012");
    CHECK(f.run(s, "SELECT coalesce(NULL, 1/0)").state == "22012");
    CHECK(f.run(s, "SELECT x FROM e WHERE null AND 1/0 = 1").state == "22012");
    CHECK(f.run(s, "SELECT 2147483647 + 1 FROM e").state == "22003");
    CHECK(f.run(s, "SELECT CASE WHEN false THEN 1/0 ELSE 1 END").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT CASE WHEN true THEN 2 ELSE 1/0 END FROM e").state.empty());
    CHECK(f.run(s, "SELECT coalesce(1, 1/0)").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT false AND 1/0 = 1").rows == rows{{"f"}});
    CHECK(f.run(s, "SELECT x FROM e WHERE x > 0 AND false AND 1/0 = 1").state.empty());
    CHECK(f.run(s, "SELECT true OR 1/0 = 1").rows == rows{{"t"}});
}

TEST_CASE("a view of one table is changed through: its WHERE, its names and order, its owner's rights on the table")
{
    // Every answer here is Postgres 18.7's to the same statements.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE vb (id int PRIMARY KEY, x int, note text DEFAULT 'none')").state.empty());
    REQUIRE(f.run(s, "INSERT INTO vb VALUES (1, -1, 'a'), (2, 1, 'b'), (3, 5, 'c'), (4, 7, 'd')").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW vpos AS SELECT x AS val, id FROM vb WHERE x > 0").state.empty());
    auto up = f.run(s, "UPDATE vpos SET val = val * 10 WHERE id >= 3 RETURNING *");
    CHECK(up.cols == std::vector<std::string>{"val", "id"});
    CHECK(up.rows == rows{{"50", "3"}, {"70", "4"}});
    CHECK(up.tags == std::vector<std::string>{"UPDATE 2"});
    // The view's WHERE bounds the change: row 1 is not in it.
    CHECK(f.run(s, "UPDATE vpos SET val = 2").tags == std::vector<std::string>{"UPDATE 3"});
    CHECK(f.run(s, "DELETE FROM vpos WHERE id = 1").tags == std::vector<std::string>{"DELETE 0"});
    auto del = f.run(s, "DELETE FROM vpos WHERE id = 4 RETURNING val, id");
    CHECK(del.rows == rows{{"2", "4"}});
    CHECK(del.tags == std::vector<std::string>{"DELETE 1"});
    // INSERT fills the view's columns in its order, the table's others take their defaults; without CHECK OPTION a
    // row outside the WHERE goes in.
    CHECK(f.run(s, "INSERT INTO vpos VALUES (9, 10) RETURNING *").rows == rows{{"9", "10"}});
    CHECK(f.run(s, "INSERT INTO vpos (id, val) VALUES (11, -3)").tags == std::vector<std::string>{"INSERT 0 1"});
    CHECK(f.run(s, "UPDATE vpos v SET val = v.val + 1 WHERE v.id = 2").tags == std::vector<std::string>{"UPDATE 1"});
    CHECK(f.run(s, "SELECT * FROM vb ORDER BY id").rows ==
          rows{{"1", "-1", "a"}, {"2", "3", "b"}, {"3", "2", "c"}, {"10", "9", "none"}, {"11", "-3", "none"}});
    CHECK(f.run(s, "SELECT count(*) FROM vpos").rows == rows{{"3"}});
    // The table's columns the view does not show are not its.
    CHECK(f.run(s, "UPDATE vpos SET note = 'z'").state == "42703");
    CHECK(f.run(s, "INSERT INTO vpos (note) VALUES ('z')").state == "42703");
    // Grouping, a join, LIMIT: Postgres' refusals.
    REQUIRE(f.run(s, "CREATE VIEW vagg AS SELECT x, count(*) FROM vb GROUP BY x").state.empty());
    CHECK(f.run(s, "DELETE FROM vagg").state == "55000");
    REQUIRE(f.run(s, "CREATE VIEW vjoin AS SELECT a.id, b.x FROM vb a JOIN vb b ON a.id = b.id").state.empty());
    CHECK(f.run(s, "UPDATE vjoin SET x = 1").state == "55000");
    REQUIRE(f.run(s, "CREATE VIEW vlim AS SELECT id FROM vb LIMIT 2").state.empty());
    CHECK(f.run(s, "INSERT INTO vlim VALUES (50)").state == "55000");
    CHECK(f.run(s, "SELECT table_name, is_updatable, is_insertable_into FROM information_schema.views "
                   "WHERE table_name IN ('vpos', 'vagg', 'vjoin', 'vlim') ORDER BY 1").rows ==
          rows{{"vagg", "NO", "NO"}, {"vjoin", "NO", "NO"}, {"vlim", "NO", "NO"}, {"vpos", "YES", "YES"}});
    CHECK(f.run(s, "SELECT table_name, is_insertable_into FROM information_schema.tables "
                   "WHERE table_name IN ('vpos', 'vagg') ORDER BY 1").rows == rows{{"vagg", "NO"}, {"vpos", "YES"}});

    // The user needs the rights on the view, its owner those on the table; the owner reads the view's WHERE.
    REQUIRE(f.run(s, "CREATE ROLE alice LOGIN").state.empty());
    REQUIRE(f.run(s, "CREATE ROLE carol LOGIN").state.empty());
    REQUIRE(f.run(s, "GRANT CREATE ON SCHEMA public TO alice").state.empty());
    db::db_session a(*f.e, "alice", "app", false), c(*f.e, "carol", "app", false);
    REQUIRE(f.run(a, "CREATE TABLE ow (id int PRIMARY KEY, x int)").state.empty());
    REQUIRE(f.run(a, "INSERT INTO ow VALUES (1, 1), (2, -2), (3, 3)").state.empty());
    REQUIRE(f.run(a, "CREATE VIEW owv AS SELECT id, x FROM ow WHERE x > 0").state.empty());
    CHECK(f.run(c, "DELETE FROM owv").state == "42501");
    REQUIRE(f.run(a, "GRANT DELETE ON owv TO carol").state.empty());
    CHECK(f.run(c, "DELETE FROM owv WHERE id = 1").state == "42501");
    CHECK(f.run(c, "DELETE FROM owv").tags == std::vector<std::string>{"DELETE 2"});
    CHECK(f.run(c, "DELETE FROM ow").state == "42501");
    REQUIRE(f.run(a, "GRANT SELECT, UPDATE, INSERT ON owv TO carol").state.empty());
    REQUIRE(f.run(a, "INSERT INTO ow VALUES (1, 1)").state.empty());
    CHECK(f.run(c, "UPDATE owv SET x = 4 WHERE id = 1 RETURNING *").rows == rows{{"1", "4"}});
    CHECK(f.run(c, "INSERT INTO owv VALUES (5, 5)").tags == std::vector<std::string>{"INSERT 0 1"});
    CHECK(f.run(s, "SELECT * FROM ow ORDER BY id").rows == rows{{"1", "4"}, {"2", "-2"}, {"5", "5"}});
}

TEST_CASE("roles and privileges: GRANT, REVOKE, membership, views with their owner's rights, OWNER TO, DROP OWNED")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    {
    db::db_session admin(*f.e, "admin", "app", true);
    REQUIRE(f.run(admin, "CREATE ROLE alice LOGIN PASSWORD 'pw-a'").state.empty());
    REQUIRE(f.run(admin, "CREATE USER bob").state.empty());
    REQUIRE(f.run(admin, "CREATE ROLE readers").state.empty());
    CHECK(f.run(admin, "CREATE ROLE alice").state == "42710");
    CHECK(f.run(admin, "CREATE ROLE pg_x").state == "42939");
    // The verifier is kept in Postgres' form, never the password.
    const auto pw = f.run(admin, "SELECT rolpassword LIKE 'SCRAM-SHA-256$4096:%', rolcanlogin FROM pg_authid "
                                 "WHERE rolname = 'alice'");
    CHECK(pw.rows == rows{{"t", "t"}});
    CHECK(f.run(admin, "SELECT rolcanlogin FROM pg_roles WHERE rolname IN ('bob', 'readers') ORDER BY rolname").rows ==
          rows{{"t"}, {"f"}});

    db::db_session a(*f.e, "alice", "app", false), b(*f.e, "bob", "app", false);
    CHECK(f.run(b, "SELECT * FROM pg_authid").state == "42501");
    // public takes a table only from whom it was given CREATE, as since Postgres 15.
    CHECK(f.run(a, "CREATE TABLE t (id serial PRIMARY KEY, v text)").state == "42501");
    REQUIRE(f.run(admin, "GRANT CREATE ON SCHEMA public TO alice").state.empty());
    REQUIRE(f.run(a, "CREATE TABLE t (id serial PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(a, "INSERT INTO t (v) VALUES ('x')").state.empty());
    CHECK(f.run(b, "SELECT * FROM t").state == "42501");
    // A sublink and COPY need the rights as much as a FROM item.
    CHECK(f.run(b, "SELECT EXISTS (SELECT 1 FROM t)").state == "42501");
    CHECK(f.run(b, "SELECT (SELECT v FROM t LIMIT 1)").state == "42501");
    CHECK(f.run(b, "COPY t TO STDOUT").state == "42501");
    CHECK(f.run(b, "TRUNCATE t").state == "42501");
    CHECK(f.run(b, "DROP TABLE t").state == "42501");

    // Through a role bob is a member of.
    REQUIRE(f.run(a, "GRANT SELECT ON t TO readers").state.empty());
    CHECK(f.run(b, "SELECT v FROM t").state == "42501");
    REQUIRE(f.run(admin, "GRANT readers TO bob").state.empty());
    CHECK(f.run(b, "SELECT v FROM t").rows == rows{{"x"}});
    CHECK(f.run(b, "INSERT INTO t (v) VALUES ('y')").state == "42501");
    CHECK(f.run(b, "SELECT has_table_privilege('t', 'SELECT'), has_table_privilege('t', 'INSERT'), "
                   "has_table_privilege('bob', 't', 'select'), pg_has_role('readers', 'MEMBER')").rows ==
          rows{{"t", "f", "t", "t"}});
    CHECK(f.run(admin, "SELECT relacl FROM pg_class WHERE relname = 't'").rows == rows{{"{alice=arwdDxtm/alice,readers=r/alice}"}});

    // INSERT through serial needs the sequence too, as in Postgres.
    REQUIRE(f.run(a, "GRANT INSERT ON t TO bob").state.empty());
    CHECK(f.run(b, "INSERT INTO t (v) VALUES ('y')").state == "42501");
    REQUIRE(f.run(a, "GRANT USAGE ON SEQUENCE t_id_seq TO bob").state.empty());
    CHECK(f.run(b, "INSERT INTO t (v) VALUES ('y')").state.empty());

    // A grant option passes on; revoking it without CASCADE is refused while it was used.
    REQUIRE(f.run(admin, "CREATE ROLE carol LOGIN").state.empty());
    db::db_session c(*f.e, "carol", "app", false);
    CHECK(f.run(b, "GRANT SELECT ON t TO carol").notices.size() == 1);
    CHECK(f.run(c, "SELECT count(*) FROM t").state == "42501");
    REQUIRE(f.run(a, "GRANT UPDATE ON t TO bob WITH GRANT OPTION").state.empty());
    REQUIRE(f.run(b, "GRANT UPDATE ON t TO carol").state.empty());
    CHECK(f.run(a, "REVOKE GRANT OPTION FOR UPDATE ON t FROM bob").state == "2BP01");
    REQUIRE(f.run(a, "REVOKE GRANT OPTION FOR UPDATE ON t FROM bob CASCADE").state.empty());
    CHECK(f.run(admin, "SELECT has_table_privilege('carol', 't', 'UPDATE'), has_table_privilege('bob', 't', 'UPDATE'), "
                       "has_table_privilege('bob', 't', 'UPDATE WITH GRANT OPTION')").rows == rows{{"f", "t", "f"}});

    // A view reads with its owner's rights: carol sees through alice's view what she may not read herself.
    REQUIRE(f.run(a, "CREATE VIEW vt AS SELECT v FROM t").state.empty());
    CHECK(f.run(c, "SELECT * FROM vt").state == "42501");
    REQUIRE(f.run(a, "GRANT SELECT ON vt TO carol").state.empty());
    CHECK(f.run(c, "SELECT count(*) FROM vt").rows == rows{{"2"}});
    CHECK(f.run(c, "SELECT count(*) FROM t").state == "42501");

    // REVOKE from PUBLIC of a schema: no USAGE, no reading in it.
    REQUIRE(f.run(admin, "CREATE SCHEMA s").state.empty());
    REQUIRE(f.run(admin, "CREATE TABLE s.u (x int)").state.empty());
    REQUIRE(f.run(admin, "GRANT SELECT ON s.u TO PUBLIC").state.empty());
    CHECK(f.run(b, "SELECT * FROM s.u").state == "42501");
    REQUIRE(f.run(admin, "GRANT USAGE ON SCHEMA s TO bob").state.empty());
    CHECK(f.run(b, "SELECT * FROM s.u").state.empty());
    CHECK(f.run(b, "CREATE TABLE s.mine (x int)").state == "42501");

    // SET ROLE to a role one is a member of, not to another.
    CHECK(f.run(b, "SET ROLE alice").state == "42501");
    REQUIRE(f.run(b, "SET ROLE readers").state.empty());
    CHECK(f.run(b, "SELECT current_user, session_user").rows == rows{{"readers", "bob"}});
    CHECK(f.run(b, "INSERT INTO t (v) VALUES ('z')").state == "42501");
    REQUIRE(f.run(b, "RESET ROLE").state.empty());
    CHECK(f.run(b, "SELECT current_user").rows == rows{{"bob"}});

    // OWNER TO needs membership in the new owner; then the ACL names the new owner.
    CHECK(f.run(a, "ALTER TABLE t OWNER TO bob").state == "42501");
    REQUIRE(f.run(admin, "ALTER TABLE t OWNER TO bob").state.empty());
    CHECK(f.run(admin, "SELECT relacl FROM pg_class WHERE relname = 't'").rows ==
          rows{{"{bob=arwdDxtm/bob,readers=r/bob}"}});
    CHECK(f.run(admin, "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 't_id_seq'").rows == rows{{"bob"}});

    // A role that owns or holds anything cannot be dropped; DROP OWNED and REASSIGN OWNED clear it.
    const auto refused = f.run(admin, "DROP ROLE bob");
    CHECK(refused.state == "2BP01");
    REQUIRE(f.run(admin, "REASSIGN OWNED BY bob TO alice").state.empty());
    REQUIRE(f.run(admin, "DROP OWNED BY bob").state.empty());
    CHECK(f.run(admin, "SELECT count(*) FROM t").rows == rows{{"2"}});
    REQUIRE(f.run(admin, "DROP OWNED BY carol").state.empty());
    REQUIRE(f.run(admin, "DROP ROLE carol").state.empty());
    CHECK(f.run(admin, "DROP ROLE carol").state == "42704");
    CHECK(f.run(admin, "DROP ROLE IF EXISTS carol").notices.size() == 1);
    CHECK(f.run(admin, "SELECT count(*) FROM pg_auth_members").rows == rows{{"1"}});

    // A role without CREATEROLE makes none; one with it administers what it made.
    CHECK(f.run(a, "CREATE ROLE dave").state == "42501");
    REQUIRE(f.run(admin, "ALTER ROLE alice CREATEROLE").state.empty());
    REQUIRE(f.run(a, "CREATE ROLE dave").state.empty());
    CHECK(f.run(a, "CREATE ROLE eve SUPERUSER").state == "42501");
    REQUIRE(f.run(a, "ALTER ROLE dave LOGIN").state.empty());
    CHECK(f.run(a, "ALTER ROLE dave SUPERUSER").state == "42501");
    REQUIRE(f.run(a, "ALTER ROLE dave RENAME TO dan").state.empty());
    CHECK(f.run(admin, "SELECT rolname FROM pg_roles WHERE rolname LIKE 'da%'").rows == rows{{"dan"}});

    // Everything holds after the database is opened again.
    REQUIRE(f.run(admin, "GRANT SELECT ON t TO dan").state.empty());
    }
    f.e.reset();
    f.open();
    db::db_session again(*f.e, "admin", "app", true);
    CHECK(f.run(again, "SELECT relacl FROM pg_class WHERE relname = 't'").rows ==
          rows{{"{alice=arwdDxtm/alice,readers=r/alice,dan=r/alice}"}});
}

namespace
{

// A portal of `stmt` run whole (a point read where it is one) and with a row limit past any answer (the executor's
// way, which a limit takes); both answers.
std::pair<answer, answer> both_ways(fixture& f, db::db_session& s, const std::string& stmt,
                                    const std::vector<pg::text_value>& params)
{
    std::pair<answer, answer> out;
    for (int way = 0; way < 2; ++way)
    {
        answer& a = way ? out.second : out.first;
        pg::sql_error err;
        if (!s.bind("", stmt, params, err))
        {
            a.state = err.sqlstate;
            a.detail = err.message;
            a.done = true;
            continue;
        }
        s.execute("", way ? 1000 : 0, a);
        f.pump([&] { return a.done; });
        REQUIRE(a.done);
        s.sync();
    }
    return out;
}

void same(const std::pair<answer, answer>& ab, const char* what)
{
    INFO(what);
    CHECK(ab.first.rows == ab.second.rows);
    CHECK(ab.first.tags == ab.second.tags);
    CHECK(ab.first.state == ab.second.state);
    CHECK(ab.first.suspended_ == ab.second.suspended_);
}

}   // namespace

TEST_CASE("a prepared point read by the primary key answers as the executor does, with no executor under it")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    db::db_session other(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE pt (id int PRIMARY KEY, a text, b numeric(10,2), c int[], d timestamptz, e bool)")
                .state.empty());
    REQUIRE(f.run(s, "INSERT INTO pt VALUES (1, 'one', 1.5, '{1,2}', '2026-01-02 03:04:05+00', true), "
                     "(2, NULL, NULL, NULL, NULL, NULL), (3, 'drei', -7, '{}', '1999-12-31 23:59:59+00', false)")
                .state.empty());
    REQUIRE(f.run(s, "CREATE TABLE ck (k1 text, k2 int, v text, PRIMARY KEY (k1, k2))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO ck VALUES ('a', 1, 'a1'), ('a', 2, 'a2'), ('b', 1, 'b1')").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE nk (id int, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO nk VALUES (1, 'x')").state.empty());
    pg::statement_shape shape;
    pg::sql_error err;
    const uint32_t none[2] = {0, 0};
    const auto prep = [&](db::db_session& on, const char* name, const char* sql, size_t n) {
        REQUIRE_MESSAGE(on.prepare(name, sql, std::span<const uint32_t>(none, n), shape, err), err.message);
    };
    prep(s, "all", "SELECT * FROM pt WHERE id = $1", 1);
    prep(s, "some", "SELECT b, a, id, a FROM pt WHERE id = $1", 1);
    prep(s, "ck", "SELECT v, k2 FROM ck WHERE k1 = $1 AND k2 = $2", 2);
    prep(s, "nopk", "SELECT v FROM nk WHERE id = $1", 1);
    prep(s, "filtered", "SELECT a FROM pt WHERE id = $1 AND e", 1);
    prep(s, "cast", "SELECT a FROM pt WHERE id = $1::int8", 1);
    const std::vector<pg::text_value> one{{false, "1"}}, two{{false, "2"}}, three{{false, "3"}}, gone{{false, "99"}},
        null{{true, {}}};
    const std::vector<pg::text_value> a2{{false, "a"}, {false, "2"}}, b2{{false, "b"}, {false, "2"}};

    const uint64_t before = s.point_reads();
    auto r = both_ways(f, s, "all", one);
    same(r, "all columns");
    CHECK(r.first.rows == std::vector<std::vector<std::string>>{{"1", "one", "1.50", "{1,2}", "2026-01-02 03:04:05+00", "t"}});
    CHECK(r.first.tags == std::vector<std::string>{"SELECT 1"});
    CHECK(s.point_reads() == before + 1);
    same(both_ways(f, s, "all", two), "NULLs");
    same(both_ways(f, s, "some", three), "columns picked, one twice");
    r = both_ways(f, s, "all", gone);
    same(r, "no row");
    CHECK(r.first.tags == std::vector<std::string>{"SELECT 0"});
    same(both_ways(f, s, "all", null), "a NULL key");
    same(both_ways(f, s, "ck", a2), "a key of two columns");
    same(both_ways(f, s, "ck", b2), "a key of two columns, no row");
    CHECK(s.point_reads() == before + 7);
    // Not point reads: no primary key, a filter beside the key.
    const uint64_t mid = s.point_reads();
    same(both_ways(f, s, "nopk", one), "no primary key");
    CHECK(s.point_reads() == mid);
    same(both_ways(f, s, "filtered", three), "a filter");
    CHECK(s.point_reads() == mid);
    // A parameter of another integer type: the planner's key, read either way.
    r = both_ways(f, s, "cast", one);
    same(r, "a cast key");
    CHECK(r.first.rows == std::vector<std::vector<std::string>>{{"one"}});

    // The session's time zone, as the executor writes a timestamptz.
    REQUIRE(f.run(s, "SET TimeZone = 'Europe/Berlin'").state.empty());
    r = both_ways(f, s, "all", one);
    same(r, "TimeZone");
    CHECK(r.first.rows[0][4] == "2026-01-02 04:04:05+01");

    // The transaction's own changes, and another's it does not see yet.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "UPDATE pt SET a = 'eins' WHERE id = 1").state.empty());
    REQUIRE(f.run(s, "DELETE FROM pt WHERE id = 3").state.empty());
    REQUIRE(f.run(s, "INSERT INTO pt (id, a) VALUES (4, 'vier')").state.empty());
    r = both_ways(f, s, "all", one);
    same(r, "own update");
    CHECK(r.first.rows[0][1] == "eins");
    same(both_ways(f, s, "all", three), "own delete");
    same(both_ways(f, s, "all", {{false, "4"}}), "own insert");
    prep(other, "all", "SELECT * FROM pt WHERE id = $1", 1);
    r = both_ways(f, other, "all", one);
    same(r, "another's uncommitted update");
    CHECK(r.first.rows[0][1] == "one");
    same(both_ways(f, other, "all", {{false, "4"}}), "another's uncommitted insert");
    REQUIRE(f.run(s, "COMMIT").state.empty());

    // REPEATABLE READ keeps its snapshot over a commit of another session.
    REQUIRE(f.run(s, "BEGIN ISOLATION LEVEL REPEATABLE READ").state.empty());
    same(both_ways(f, s, "all", two), "repeatable read, first");
    REQUIRE(f.run(other, "UPDATE pt SET a = 'zwei' WHERE id = 2").state.empty());
    r = both_ways(f, s, "all", two);
    same(r, "repeatable read, after another's commit");
    CHECK(r.first.rows[0][1] == "<null>");
    REQUIRE(f.run(s, "COMMIT").state.empty());
    r = both_ways(f, s, "all", two);
    CHECK(r.first.rows[0][1] == "zwei");

    // A column added since: the statement described without it is refused, as Postgres' "cached plan must not change
    // result type"; one prepared after reads the default for the rows stored before it.
    REQUIRE(f.run(s, "ALTER TABLE pt ADD COLUMN z int DEFAULT 5").state.empty());
    r = both_ways(f, s, "all", one);
    CHECK(r.first.state == "0A000");
    CHECK(r.second.state == "0A000");
    prep(s, "all_z", "SELECT * FROM pt WHERE id = $1", 1);
    r = both_ways(f, s, "all_z", one);
    same(r, "a column added");
    REQUIRE(r.first.rows.size() == 1);
    CHECK(r.first.rows[0].back() == "5");
    const uint64_t after_alter = s.point_reads();
    same(both_ways(f, s, "all_z", one), "a column added, read again");
    CHECK(s.point_reads() == after_alter + 1);

    // A table dropped in the transaction: the executor's error, not a row.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "DROP TABLE ck").state.empty());
    r = both_ways(f, s, "ck", a2);
    CHECK(r.first.state == "42P01");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    same(both_ways(f, s, "ck", a2), "after the rollback of the drop");
}

TEST_CASE("CREATE EXTENSION records the built-in ones in pg_extension, transactionally, and refuses the rest as Postgres does")
{
    fixture f;
    using rows = std::vector<std::vector<std::string>>;
    {
        // The session ends before the engine is opened again: its destructor reads the engine.
        db::db_session s(*f.e, "app", "app", true);
        const std::string list = "SELECT extname, extowner, (SELECT nspname FROM pg_namespace WHERE oid = extnamespace), extrelocatable, extversion, "
                                 "extconfig, extcondition FROM pg_extension ORDER BY 1";
        CHECK(f.run(s, list).rows == rows{{"plpgsql", "10", "pg_catalog", "f", "1.0", "<null>", "<null>"}});
        auto a = f.run(s, "CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\"");
        CHECK(a.tags == std::vector<std::string>{"CREATE EXTENSION"});
        const auto r = f.run(s, list).rows;
        REQUIRE(r.size() == 2);
        CHECK(r[1][0] == "uuid-ossp");
        CHECK(r[1][2] == "public");
        CHECK(r[1][3] == "t");
        CHECK(r[1][4] == "1.1");
        CHECK(f.run(s, "SELECT uuid_generate_v5(uuid_ns_dns(), 'www.example.com'), uuid_generate_v3(uuid_ns_url(), "
                       "'http://x'), uuid_nil(), uuid_ns_x500()")
                  .rows == rows{{"2ed6657d-e927-568b-95e1-2665a8aea6a2", "53b14841-9895-312b-bb91-82c1f08c9edd",
                                 "00000000-0000-0000-0000-000000000000", "6ba7b814-9dad-11d1-80b4-00c04fd430c8"}});
        CHECK(f.run(s, "SELECT uuid_generate_v1()::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab]', "
                       "uuid_generate_v1mc()::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab]', "
                       "uuid_generate_v4()::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4'")
                  .rows == rows{{"t", "t", "t"}});
        auto dup = f.run(s, "CREATE EXTENSION \"uuid-ossp\"");
        CHECK(dup.state == "42710");
        CHECK(dup.detail == "extension \"uuid-ossp\" already exists");
        CHECK(f.run(s, "CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\"").notices ==
              std::vector<std::string>{"extension \"uuid-ossp\" already exists, skipping"});
        CHECK(f.run(s, "CREATE EXTENSION plpgsql").state == "42710");
        auto na = f.run(s, "CREATE EXTENSION hstore");
        CHECK(na.state == "0A000");
        CHECK(na.detail == "extension \"hstore\" is not available");
        CHECK(f.run(s, "CREATE EXTENSION pgcrypto VERSION '9.9'").state == "22023");
        CHECK(f.run(s, "DROP EXTENSION nope_ext").state == "42704");
        CHECK(f.run(s, "DROP EXTENSION IF EXISTS nope_ext").notices ==
              std::vector<std::string>{"extension \"nope_ext\" does not exist, skipping"});
        // Transactional, as DDL is: a rollback takes it back.
        REQUIRE(f.run(s, "BEGIN").state.empty());
        REQUIRE(f.run(s, "CREATE EXTENSION pgcrypto").state.empty());
        CHECK(f.run(s, "SELECT count(*) FROM pg_extension WHERE extname = 'pgcrypto'").rows == rows{{"1"}});
        REQUIRE(f.run(s, "ROLLBACK").state.empty());
        CHECK(f.run(s, "SELECT count(*) FROM pg_extension WHERE extname = 'pgcrypto'").rows == rows{{"0"}});
        REQUIRE(f.run(s, "CREATE SCHEMA ext").state.empty());
        REQUIRE(f.run(s, "CREATE EXTENSION pgcrypto SCHEMA ext").state.empty());
        CHECK(f.run(s, "SELECT extname, (SELECT nspname FROM pg_namespace WHERE oid = extnamespace) FROM pg_extension WHERE extname = 'pgcrypto'").rows ==
              rows{{"pgcrypto", "ext"}});
        CHECK(f.run(s, "CREATE EXTENSION \"uuid-ossp\" SCHEMA nowhere").state == "42710");
    }
    // It survives the database being opened again.
    f.e.reset();
    f.open();
    db::db_session s2(*f.e, "app", "app", true);
    CHECK(f.run(s2, "SELECT extname FROM pg_extension ORDER BY 1").rows == rows{{"pgcrypto"}, {"plpgsql"}, {"uuid-ossp"}});
    CHECK(f.run(s2, "DROP EXTENSION pgcrypto, \"uuid-ossp\"").tags == std::vector<std::string>{"DROP EXTENSION"});
    CHECK(f.run(s2, "SELECT extname FROM pg_extension").rows == rows{{"plpgsql"}});
}

TEST_CASE("text reaches regclass implicitly, so setval takes pg_get_serial_sequence's answer as Django resets a sequence")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE site (id serial PRIMARY KEY, n text)").state.empty());
    CHECK(f.run(s, "SELECT setval(pg_get_serial_sequence('\"site\"','id'), coalesce(max(\"id\"), 1), max(\"id\") IS NOT null) "
                   "FROM \"site\"")
              .rows == rows{{"1"}});
    CHECK(f.run(s, "INSERT INTO site (n) VALUES ('a') RETURNING id").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT setval(pg_get_serial_sequence('site', 'id'), 9)").rows == rows{{"9"}});
    CHECK(f.run(s, "SELECT nextval(pg_get_serial_sequence('site', 'id')::varchar)").rows == rows{{"10"}});
    CHECK(f.run(s, "SELECT 'site'::text::regclass = 'site'::regclass, 'site'::text::regclass").rows == rows{{"t", "site"}});
    REQUIRE(f.run(s, "CREATE TABLE \"Big\" (\"Id\" serial)").state.empty());
    CHECK(f.run(s, "SELECT pg_get_serial_sequence('\"Big\"', 'Id'), nextval(pg_get_serial_sequence('public.\"Big\"', 'Id'))")
              .rows == rows{{"public.\"Big_Id_seq\"", "1"}});
    // The default names the sequence quoted, as Postgres writes it, so a mixed-case table's insert finds it.
    CHECK(f.run(s, "INSERT INTO \"Big\" DEFAULT VALUES RETURNING \"Id\"").rows == rows{{"2"}});
    CHECK(f.run(s, "SELECT column_default FROM information_schema.columns WHERE table_name = 'Big'").rows ==
          rows{{"nextval('\"Big_Id_seq\"'::regclass)"}});
    REQUIRE(f.run(s, "CREATE TABLE \"ExPeRiMeNt\" (id int GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, n int)").state.empty());
    CHECK(f.run(s, "INSERT INTO \"ExPeRiMeNt\" (n) VALUES (5) RETURNING id").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT pg_get_serial_sequence('\"nope\"', 'id')").detail == "relation \"nope\" does not exist");
    auto missing = f.run(s, "SELECT setval('nope'::text, 1)");
    CHECK(missing.state == "42P01");
    CHECK(missing.detail == "relation \"nope\" does not exist");
}

TEST_CASE("what Django's suite asks beyond the basics: trigonometry, pgcrypto's digest, pg_opclass, pg_depend, "
          "grouping by a primary key, an index over a table with a generated column")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // Values as Postgres 18 answers them; acosh and atanh within one ulp, which glibc 2.39 and 2.43 round apart.
    CHECK(f.run(s, "SELECT pi(), sin(1), cos(0.5::numeric), tan(1::int2), cot(1), asin(0.5), acos(0.5), atan(1), "
                   "atan2(1::int2, 2), degrees(1), radians(180), sinh(1), "
                   "abs(acosh(2) - 1.3169578969248166::float8) <= 2.3e-16, "
                   "abs(atanh(0.5) - 0.5493061443340548::float8) <= 1.2e-16, cot(0)")
              .rows == rows{{"3.141592653589793", "0.8414709848078965", "0.8775825618903728", "1.5574077246549023",
                             "0.6420926159343306", "0.5235987755982989", "1.0471975511965979", "0.7853981633974483",
                             "0.4636476090008061", "57.29577951308232", "3.141592653589793", "1.1752011936438014",
                             "t", "t", "Infinity"}});
    CHECK(f.run(s, "SELECT asin(2)").detail == "input is out of range");
    CHECK(f.run(s, "SELECT encode(digest('abc', 'sha256'), 'hex'), encode(digest('abc'::bytea, 'MD5'), 'hex'), "
                   "encode(hmac('msg'::text, 'key', 'sha1'), 'hex'), encode(digest('a'::varchar, 'sha1'), 'hex')")
              .rows == rows{{"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                             "900150983cd24fb0d6963f7d28e17f72", "102900b72b7bf1031eec76b4804b66052376896b",
                             "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8"}});
    CHECK(f.run(s, "SELECT digest('a'::text, 'nope')").detail == "Cannot use \"nope\": No such hash algorithm");

    REQUIRE(f.run(s, "CREATE TABLE o (id serial PRIMARY KEY, v varchar(10), w text, n int GENERATED BY DEFAULT AS IDENTITY)")
                .state.empty());
    REQUIRE(f.run(s, "CREATE INDEX o_v_like ON o (v varchar_pattern_ops)").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX o_w ON o (w, id)").state.empty());
    const std::string opc = "SELECT c.relname, opcname FROM pg_opclass AS oc JOIN pg_index AS i ON oc.oid = ANY(i.indclass) "
                            "JOIN pg_class AS c ON c.oid = i.indexrelid WHERE c.relname LIKE 'o\\_%' ORDER BY 1, 2";
    CHECK(f.run(s, opc).rows ==
          rows{{"o_pkey", "int4_ops"}, {"o_v_like", "varchar_pattern_ops"}, {"o_w", "int4_ops"}, {"o_w", "text_ops"}});
    // Django's get_sequences.
    CHECK(f.run(s, "SELECT s.relname, a.attname, d.deptype FROM pg_class s JOIN pg_depend d ON d.objid = s.oid "
                   "AND d.classid = 'pg_class'::regclass AND d.refclassid = 'pg_class'::regclass "
                   "JOIN pg_attribute a ON d.refobjid = a.attrelid AND d.refobjsubid = a.attnum "
                   "JOIN pg_class tbl ON tbl.oid = d.refobjid AND tbl.relname = 'o' "
                   "AND pg_catalog.pg_table_is_visible(tbl.oid) WHERE s.relkind = 'S' ORDER BY 1")
              .rows == rows{{"o_id_seq", "id", "a"}, {"o_n_seq", "n", "i"}});

    // Postgres' functional dependency: the table's other columns follow its grouped primary key.
    REQUIRE(f.run(s, "CREATE TABLE st (id serial PRIMARY KEY, oid int, qa numeric(6,2))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO o (v, w) VALUES ('a', 'x'), ('b', 'y')").state.empty());
    REQUIRE(f.run(s, "INSERT INTO st (oid, qa) VALUES (1, 5), (1, 6), (2, 4)").state.empty());
    CHECK(f.run(s, "SELECT o.id, o.w, SUM(st.qa) AS su, (o.id * 6 - SUM(st.qa)) AS need FROM o LEFT OUTER JOIN st "
                   "ON (o.id = st.oid) GROUP BY o.id HAVING (o.id * 6 - SUM(st.qa)) > 0 ORDER BY o.w")
              .rows == rows{{"2", "y", "4.00", "8.00"}});
    CHECK(f.run(s, "SELECT o.v, count(*) FROM o GROUP BY o.id ORDER BY o.w DESC").rows == rows{{"b", "1"}, {"a", "1"}});

    // A stored generated column is computed from its row as it is written; its table takes an index and a DELETE.
    REQUIRE(f.run(s, "CREATE TABLE g (a int, b int GENERATED ALWAYS AS (a * 2) STORED)").state.empty());
    CHECK(f.run(s, "CREATE INDEX g_a ON g (a)").state.empty());
    CHECK(f.run(s, "DELETE FROM g").tags == std::vector<std::string>{"DELETE 0"});
    CHECK(f.run(s, "INSERT INTO g (a) VALUES (1)").state.empty());
    CHECK(f.run(s, "SELECT a, b FROM g").rows == rows{{"1", "2"}});
}

TEST_CASE("a prepared INSERT run across DROP and CREATE of its table is planned against each new table, never the dropped one")
{
    // SQLAlchemy's tests drop and create the same table around a statement psycopg has prepared; a plan kept by the
    // address of a freed catalog view wrote to a dropped tree, and the store took no commit after it.
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    pg::statement_shape shape;
    pg::sql_error err;
    const uint32_t none[2] = {0, 0};
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, x int)").state.empty());
    REQUIRE(s.prepare("ins", "INSERT INTO a (id, x) VALUES ($1, $2)", none, shape, err));
    for (int i = 0; i < 40; ++i)
    {
        if (i)
            REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, x int)").state.empty());
        const std::string id = std::to_string(i);
        const pg::text_value params[2] = {{false, id}, {false, "7"}};
        REQUIRE(s.bind("", "ins", params, err));
        answer a;
        s.execute("", 0, a);
        f.pump([&] { return a.done; });
        s.sync();
        REQUIRE_MESSAGE(a.state.empty(), a.detail);
        CHECK(f.run(s, "SELECT id FROM a").rows == std::vector<std::vector<std::string>>{{id}});
        REQUIRE(f.run(s, "DROP TABLE a").state.empty());
    }
    CHECK(f.run(s, "CREATE TABLE z (v int)").state.empty());
    CHECK(f.run(s, "INSERT INTO z VALUES (1)").state.empty());
}

TEST_CASE("DECLARE, FETCH, MOVE and CLOSE answer as Postgres 18 does, WITH HOLD past the commit, pg_cursors listing them")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 'v' || g FROM generate_series(1, 5) g").state.empty());
    CHECK(f.run(s, "DECLARE x CURSOR FOR SELECT * FROM c").detail == "DECLARE CURSOR can only be used in transaction blocks");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    auto d = f.run(s, "DECLARE x SCROLL CURSOR FOR SELECT id, v FROM c ORDER BY id");
    CHECK(d.tags == std::vector<std::string>{"DECLARE CURSOR"});
    auto two = f.run(s, "FETCH 2 FROM x");
    CHECK(two.cols == std::vector<std::string>{"id", "v"});
    CHECK(two.rows == rows{{"1", "v1"}, {"2", "v2"}});
    CHECK(two.tags == std::vector<std::string>{"FETCH 2"});
    CHECK(f.run(s, "FETCH NEXT x").rows == rows{{"3", "v3"}});
    CHECK(f.run(s, "FETCH PRIOR FROM x").rows == rows{{"2", "v2"}});
    CHECK(f.run(s, "FETCH ABSOLUTE -1 IN x").rows == rows{{"5", "v5"}});
    CHECK(f.run(s, "FETCH FORWARD ALL FROM x").rows.empty());
    CHECK(f.run(s, "FETCH BACKWARD 2 FROM x").rows == rows{{"5", "v5"}, {"4", "v4"}});
    CHECK(f.run(s, "MOVE FIRST IN x").tags == std::vector<std::string>{"MOVE 1"});
    CHECK(f.run(s, "FETCH RELATIVE 0 FROM x").rows == rows{{"1", "v1"}});
    CHECK(f.run(s, "FETCH ALL x").rows == rows{{"2", "v2"}, {"3", "v3"}, {"4", "v4"}, {"5", "v5"}});
    auto none = f.run(s, "FETCH x");
    CHECK(none.rows.empty());
    CHECK(none.tags == std::vector<std::string>{"FETCH 0"});
    CHECK(f.run(s, "DECLARE x CURSOR FOR SELECT 1").detail == "cursor \"x\" already exists");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "DECLARE y NO SCROLL CURSOR FOR SELECT id FROM c ORDER BY id").state.empty());
    CHECK(f.run(s, "FETCH 2 y").rows == rows{{"1"}, {"2"}});
    auto back = f.run(s, "FETCH PRIOR y");
    CHECK(back.state == "55000");
    CHECK(back.detail == "cursor can only scan forward");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    // WITH HOLD outside a block: the rows as of DECLARE, through the commit, a later INSERT not among them.
    const std::string hold = "DECLARE h NO SCROLL CURSOR WITH HOLD FOR SELECT id, v FROM c WHERE id > 3 ORDER BY id";
    REQUIRE(f.run(s, hold).state.empty());
    CHECK(f.run(s, "SELECT name, statement, is_holdable, is_binary, is_scrollable FROM pg_cursors").rows ==
          rows{{"h", hold, "t", "f", "f"}});
    REQUIRE(f.run(s, "INSERT INTO c VALUES (6, 'v6')").state.empty());
    CHECK(f.run(s, "FETCH FORWARD 5 FROM h").rows == rows{{"4", "v4"}, {"5", "v5"}});
    CHECK(f.run(s, "CLOSE h").tags == std::vector<std::string>{"CLOSE CURSOR"});
    CHECK(f.run(s, "CLOSE h").detail == "cursor \"h\" does not exist");
    CHECK(f.run(s, "FETCH 1 FROM nope").state == "34000");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "DECLARE a CURSOR WITH HOLD FOR SELECT 1 AS one").state.empty());
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    CHECK(f.run(s, "FETCH a").detail == "cursor \"a\" does not exist");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "DECLARE b CURSOR WITH HOLD FOR SELECT 2 AS two").state.empty());
    REQUIRE(f.run(s, "COMMIT").state.empty());
    auto b = f.run(s, "FETCH b");
    CHECK(b.cols == std::vector<std::string>{"two"});
    CHECK(b.rows == rows{{"2"}});
    CHECK(f.run(s, "CLOSE ALL").tags == std::vector<std::string>{"CLOSE CURSOR ALL"});
    CHECK(f.run(s, "SELECT count(*) FROM pg_cursors").rows == rows{{"0"}});

    // Through the extended protocol, as psycopg's server-side cursor sends FETCH: Describe gives the cursor's columns.
    REQUIRE(f.run(s, "DECLARE e NO SCROLL CURSOR WITH HOLD FOR SELECT id, v FROM c ORDER BY id").state.empty());
    pg::statement_shape shape;
    pg::sql_error err;
    REQUIRE(s.prepare("", "FETCH FORWARD 4 FROM e", {}, shape, err));
    REQUIRE(s.bind("", "", {}, err));
    pg::statement_shape cols;
    REQUIRE(s.portal("", cols));
    REQUIRE(cols.columns.size() == 2);
    CHECK(cols.columns[0].type_oid == db::types::int4);
    // psycopg describes the cursor itself by its name right after the DECLARE: a cursor is a portal in Postgres.
    pg::statement_shape by_name;
    REQUIRE(s.portal("e", by_name));
    CHECK(by_name.columns.size() == 2);
    CHECK_FALSE(s.portal("nope", by_name));
    answer a;
    s.execute("", 0, a);
    f.pump([&] { return a.done; });
    s.sync();
    CHECK(a.rows == rows{{"1", "v1"}, {"2", "v2"}, {"3", "v3"}, {"4", "v4"}});
    CHECK(a.tags == std::vector<std::string>{"FETCH 4"});
}

TEST_CASE("a simple CASE whose argument holds an aggregate, a window call or a sublink answers as Postgres 18 does")
{
    // The argument was bound once more and thrown away, leaving the query an address of a freed aggregate: sqllogictest's
    // random/expr/slt_good_0 crashed the runtime on it.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    auto a = f.run(s, "SELECT ALL COALESCE ( - 59, + 86 ) + - - CASE - + ( - 11 ) WHEN - 97 * + + 88 + - CASE - - MAX ( - 89 ) "
                      "WHEN - + 98 * 79 THEN - 67 * 98 ELSE NULL END + + - ( - 92 ) * - COUNT ( * ) THEN - 49 + - 64 * + - 65 / "
                      "+ 99 ELSE + 78 * 97 END + 38 / - MAX ( ALL 28 ) AS col2");
    CHECK_MESSAGE((a.rows == rows{{"7506"}}), a.detail);
    a = f.run(s, "SELECT CASE max(v) WHEN 3 THEN 'three' ELSE 'other' END, CASE count(*) WHEN 2 THEN 'x' WHEN 3 THEN 'y' END "
                 "FROM (VALUES (1),(2),(3)) s(v)");
    CHECK_MESSAGE((a.rows == rows{{"three", "y"}}), a.detail);
    a = f.run(s, "SELECT v, CASE sum(v) OVER (ORDER BY v) WHEN 1 THEN 'a' WHEN 3 THEN 'b' ELSE 'c' END "
                 "FROM (VALUES (1),(2),(3)) s(v) ORDER BY v");
    CHECK_MESSAGE((a.rows == rows{{"1", "a"}, {"2", "b"}, {"3", "c"}}), a.detail);
    a = f.run(s, "SELECT CASE (SELECT max(v) FROM (VALUES (1),(2)) s(v)) WHEN 1 THEN 'one' WHEN 2 THEN 'two' END");
    CHECK_MESSAGE((a.rows == rows{{"two"}}), a.detail);
}

TEST_CASE("a strict call with a NULL constant argument is NULL before its other arguments are computed, as Postgres folds it")
{
    // sqllogictest's `WHERE NULL BETWEEN -col0 * 73 * 37 * col3 AND NULL` answered 22003 here where Postgres answers no row.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE t (a int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1), (2147483647)").state.empty());
    auto a = f.run(s, "SELECT count(*) FROM t WHERE NULL BETWEEN - a * 73 * 37 AND NULL");
    CHECK_MESSAGE((a.rows == rows{{"0"}}), a.detail);
    a = f.run(s, "SELECT count(*) FROM t WHERE (NULL) <> - 39 * a / 0");
    CHECK_MESSAGE((a.rows == rows{{"0"}}), a.detail);
    a = f.run(s, "SELECT a + CAST(NULL AS int) * (a / 0) FROM t");
    CHECK_MESSAGE((a.rows == rows{{"<null>"}, {"<null>"}}), a.detail);
    // An argument that reads nothing is still computed, as Postgres computes it while folding.
    CHECK(f.run(s, "SELECT NULL::int + 1/0").state == "22012");
    CHECK(f.run(s, "SELECT count(*) FROM (SELECT generate_series(NULL::int, 3)) g").rows == rows{{"0"}});
    CHECK(f.run(s, "SELECT a * 73 * 37 FROM t WHERE a > 1").state == "22003");
}

TEST_CASE("an IN list compares an item that reads the row only where the items before left it open, as Postgres builds it")
{
    // Postgres makes x IN (a, b) with column-reading items an OR of comparisons (NOT IN an AND), which stops at the
    // first that decides; NULL IN (...) and a strict chain over a NULL constant fold to NULL from the bottom up.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE t (a int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (0), (1), (2), (NULL)").state.empty());
    auto a = f.run(s, "SELECT count(*) FROM t WHERE a IN (0, 1/a)");
    CHECK_MESSAGE((a.rows == rows{{"2"}}), a.detail);
    a = f.run(s, "SELECT count(*) FROM t WHERE a NOT IN (0, 1/a)");
    CHECK_MESSAGE((a.rows == rows{{"1"}}), a.detail);
    CHECK(f.run(s, "SELECT count(*) FROM t WHERE a IN (5, 6, 1/a)").state == "22012");
    a = f.run(s, "SELECT count(*) FROM t WHERE NULL IN (a * 2147483647, 1/a)");
    CHECK_MESSAGE((a.rows == rows{{"0"}}), a.detail);
    a = f.run(s, "SELECT count(*) FROM t WHERE CAST(NULL AS int) + a + a * 2147483647 * 9 IS NOT NULL");
    CHECK_MESSAGE((a.rows == rows{{"0"}}), a.detail);
    CHECK(f.run(s, "SELECT count(*) FROM t WHERE a IN (1, NULL)").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT count(*) FROM t WHERE a NOT IN (1, NULL)").rows == rows{{"0"}});
    a = f.run(s, "SELECT a, a IN (0, 2, a+1), a NOT IN (a-1, 7) FROM t ORDER BY a");
    CHECK_MESSAGE((a.rows == rows{{"0", "t", "t"}, {"1", "f", "t"}, {"2", "t", "t"}, {"<null>", "<null>", "<null>"}}), a.detail);
}

TEST_CASE("regclass and regtype cast to text are the names regclassout and regtypeout give, not the numbers")
{
    // pg_typeof(x)::text is how Django and SQLAlchemy ask for a type's name; here it was the oid.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE ad (x int)").state.empty());
    CHECK(f.run(s, "SELECT 'ad'::regclass::text, 'pg_class'::regclass::varchar, pg_typeof(now())::text, "
                   "pg_typeof(1)::text || '!'").rows == rows{{"ad", "pg_class", "timestamp with time zone", "integer!"}});
}

TEST_CASE("SELECT DISTINCT ON keeps the first row of each key in the ORDER BY's order, as Postgres 18 answers")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE w (city text, day int, temp int, note text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO w VALUES ('a',1,10,'x'),('a',2,15,'y'),('b',1,7,NULL),('b',3,9,'z'),(NULL,1,1,'n'),"
                     "(NULL,2,2,'m'),('a',2,20,'q')").state.empty());
    auto a = f.run(s, "SELECT DISTINCT ON (city) city, day, temp FROM w ORDER BY city, day DESC, temp");
    CHECK_MESSAGE((a.rows == rows{{"a", "2", "15"}, {"b", "3", "9"}, {"<null>", "2", "2"}}), a.detail);
    a = f.run(s, "SELECT DISTINCT ON (city) city, temp FROM w ORDER BY city DESC NULLS LAST, temp");
    CHECK_MESSAGE((a.rows == rows{{"b", "7"}, {"a", "10"}, {"<null>", "1"}}), a.detail);
    a = f.run(s, "SELECT DISTINCT ON (day, city) day, city, note FROM w ORDER BY day, city, temp DESC");
    CHECK_MESSAGE((a.rows == rows{{"1", "a", "x"}, {"1", "b", "<null>"}, {"1", "<null>", "n"}, {"2", "a", "q"},
                                  {"2", "<null>", "m"}, {"3", "b", "z"}}), a.detail);
    // DISTINCT ON keys the ORDER BY lacks follow it in their own order.
    a = f.run(s, "SELECT DISTINCT ON (city, day) city, day FROM w ORDER BY city");
    CHECK_MESSAGE((a.rows == rows{{"a", "1"}, {"a", "2"}, {"b", "1"}, {"b", "3"}, {"<null>", "1"}, {"<null>", "2"}}), a.detail);
    CHECK(f.run(s, "SELECT count(*) FROM (SELECT DISTINCT ON (city) * FROM w) s").rows == rows{{"3"}});
    a = f.run(s, "SELECT DISTINCT ON (lower(city)) note FROM w ORDER BY lower(city), note");
    CHECK_MESSAGE((a.rows == rows{{"q"}, {"z"}, {"m"}}), a.detail);
    a = f.run(s, "SELECT DISTINCT ON (city) city, temp FROM w ORDER BY city, temp DESC LIMIT 2");
    CHECK_MESSAGE((a.rows == rows{{"a", "20"}, {"b", "9"}}), a.detail);
    for (const char* q : {"SELECT DISTINCT ON (city) city, day FROM w ORDER BY day",
                          "SELECT DISTINCT ON (city, day) city FROM w ORDER BY city, temp, day"})
    {
        a = f.run(s, q);
        CHECK(a.state == "42P10");
        CHECK(a.detail == "SELECT DISTINCT ON expressions must match initial ORDER BY expressions");
    }
}

TEST_CASE("ALTER COLUMN TYPE that changes the stored values rewrites the table, its indexes and defaults with it, as Postgres 18 answers")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, code text UNIQUE, n int DEFAULT 5, v varchar(20))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO a VALUES (1, '10', 1, 'short'), (2, '20', 2, 'a longer value')").state.empty());
    const db::tree_id before = f.e->catalog_now()->resolve("a", {"public"})->tree;
    auto a = f.run(s, "ALTER TABLE a ALTER COLUMN id TYPE bigint");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'a'::regclass AND attname = 'id'")
              .rows == rows{{"bigint"}});
    // The primary key's index is the table's new tree, not an empty tree of its own beside it.
    {
        const db::relation_desc* r = f.e->catalog_now()->resolve("a", {"public"});
        REQUIRE(r);
        REQUIRE(r->primary());
        CHECK(r->tree != before);
        CHECK(r->primary()->tree == r->tree);
    }
    CHECK(f.run(s, "INSERT INTO a (id, code) VALUES (1, '99') ON CONFLICT (id) DO NOTHING").state.empty());
    CHECK(f.run(s, "SELECT v FROM a WHERE id = 2").rows == rows{{"a longer value"}});
    CHECK(f.run(s, "SELECT v FROM a WHERE id > 1 ORDER BY id DESC").rows == rows{{"a longer value"}});
    a = f.run(s, "ALTER TABLE a ALTER COLUMN code TYPE integer");
    CHECK(a.state == "42804");
    CHECK(a.detail == "column \"code\" cannot be cast automatically to type integer");
    a = f.run(s, "ALTER TABLE a ALTER COLUMN code TYPE integer USING code::integer");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT * FROM a ORDER BY id").rows ==
          rows{{"1", "10", "1", "short"}, {"2", "20", "2", "a longer value"}});
    // The unique index holds the converted values.
    CHECK(f.run(s, "INSERT INTO a (id, code) VALUES (3, 10)").state == "23505");
    REQUIRE(f.run(s, "ALTER TABLE a ALTER COLUMN n TYPE text").state.empty());
    REQUIRE(f.run(s, "INSERT INTO a (id, code) VALUES (4, 40)").state.empty());
    CHECK(f.run(s, "SELECT id, n FROM a ORDER BY id").rows == rows{{"1", "1"}, {"2", "2"}, {"4", "5"}});
    CHECK(f.run(s, "ALTER TABLE a ALTER COLUMN v TYPE varchar(5)").state == "22001");
    a = f.run(s, "ALTER TABLE a ALTER COLUMN v TYPE varchar(30), ALTER COLUMN n TYPE bigint USING n::bigint * 10");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT * FROM a ORDER BY id").rows ==
          rows{{"1", "10", "10", "short"}, {"2", "20", "20", "a longer value"}, {"4", "40", "50", "<null>"}});
    // No relation of the rewrite is left behind.
    CHECK(f.run(s, "SELECT count(*) FROM pg_class WHERE relname LIKE 'pg_alter_%'").rows == rows{{"0"}});
    // A table without a primary key; a value the USING cannot convert leaves the table as it was.
    REQUIRE(f.run(s, "CREATE TABLE b (x text, y int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO b VALUES ('1', 1), ('x', 2)").state.empty());
    CHECK(f.run(s, "ALTER TABLE b ALTER COLUMN x TYPE int USING x::int").state == "22P02");
    CHECK(f.run(s, "SELECT * FROM b ORDER BY y").rows == rows{{"1", "1"}, {"x", "2"}});
    REQUIRE(f.run(s, "DELETE FROM b WHERE x = 'x'").state.empty());
    REQUIRE(f.run(s, "ALTER TABLE b ALTER COLUMN x TYPE int USING x::int").state.empty());
    CHECK(f.run(s, "SELECT x + 1, y FROM b").rows == rows{{"2", "1"}});
}

TEST_CASE("JSON_OBJECT and JSON_ARRAY with their ON NULL, UNIQUE and RETURNING clauses answer as Postgres 18 does")
{
    // Django 5.2 on Postgres 16+ builds JSONObject and JSONArray with them.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"SELECT JSON_OBJECT('a': 1, 'b' VALUE NULL)", "{\"a\" : 1, \"b\" : null}"},
        {"SELECT JSON_OBJECT('a': 1, 'b' VALUE NULL ABSENT ON NULL RETURNING jsonb)", "{\"a\": 1}"},
        {"SELECT JSON_OBJECT(('k') VALUE 2 RETURNING JSONB)", "{\"k\": 2}"},
        {"SELECT JSON_ARRAY(1, NULL, 'x')", "[1, \"x\"]"},
        {"SELECT JSON_ARRAY(1, NULL, 'x' NULL ON NULL RETURNING JSONB)", "[1, null, \"x\"]"},
        {"SELECT JSON_ARRAY(RETURNING JSONB)", "[]"},
        {"SELECT JSON_ARRAY('{\"a\":1}' FORMAT JSON, 2)", "[{\"a\":1}, 2]"},
        {"SELECT JSON_OBJECT('a': 1 RETURNING text)", "{\"a\" : 1}"},
        {"SELECT pg_typeof(JSON_OBJECT('a': 1))::text || ' ' || pg_typeof(JSON_ARRAY(1))::text", "json json"},
    };
    for (const auto& [q, want] : cases)
    {
        auto a = f.run(s, q);
        CHECK_MESSAGE((a.rows == rows{{want}}), q << " -> " << a.detail);
    }
    auto a = f.run(s, "SELECT JSON_OBJECT('a': 1, 'a': 2 WITH UNIQUE KEYS)");
    CHECK(a.state == "22030");
    CHECK(a.detail == "duplicate JSON object key value: \"a\"");
}

TEST_CASE("an array type written with more than one pair of brackets is the one array type, as Postgres takes it")
{
    // SQLAlchemy's ArrayReflectionTest declares INTEGER[][]; here it was 42704 "could not find array type".
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    auto a = f.run(s, "CREATE TABLE ad (d int[][], t varchar(5)[][][])");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'ad'::regclass AND attnum > 0 "
                   "ORDER BY attnum").rows == rows{{"integer[]"}, {"character varying(5)[]"}});
    CHECK(f.run(s, "SELECT pg_typeof('{1,2}'::int[][])::text").rows == rows{{"integer[]"}});
}

TEST_CASE("CREATE COLLATION makes a collation COLLATE and pg_collation find, as Django's and SQLAlchemy's suites use it")
{
    // A build without ICU's headers refuses an ICU collation, so there is nothing of it to hold down here.
    if (!db::icu_available())
        return;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE COLLATION german (provider = icu, locale = 'de-DE')").state.empty());
    REQUIRE(f.run(s, "CREATE COLLATION IF NOT EXISTS c2 FROM \"C\"").state.empty());
    CHECK(f.run(s, "SELECT 'ä' < 'b' COLLATE german, 'ä' < 'b' COLLATE c2").rows ==
          std::vector<std::vector<std::string>>{{"t", "f"}});
    CHECK(f.run(s, "SELECT collprovider FROM pg_collation WHERE collname IN ('german', 'c2') ORDER BY collname").rows ==
          std::vector<std::vector<std::string>>{{"c"}, {"i"}});
}

TEST_CASE("a deferred foreign key check passes over a row deleted or rekeyed since, as Postgres' RI_FKey_check does")
{
    // Django's delete tests insert a child, delete it and its parent in one transaction, then SET CONSTRAINTS ALL
    // IMMEDIATE: here the check queued by the insert still looked for the parent and failed with 23503.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE p (id int PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, p_id int REFERENCES p DEFERRABLE INITIALLY DEFERRED)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE h (x int REFERENCES p DEFERRABLE INITIALLY DEFERRED)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO p VALUES (1), (2), (3)").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c VALUES (10, 2), (11, 3), (12, 1)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO h VALUES (2)").state.empty());
    REQUIRE(f.run(s, "DELETE FROM c WHERE id = 10").state.empty());
    REQUIRE(f.run(s, "DELETE FROM h").state.empty());
    REQUIRE(f.run(s, "UPDATE c SET p_id = 1 WHERE id = 11").state.empty());
    REQUIRE(f.run(s, "DELETE FROM p WHERE id IN (2, 3)").state.empty());
    CHECK(f.run(s, "SET CONSTRAINTS ALL IMMEDIATE").state.empty());
    REQUIRE(f.run(s, "COMMIT").state.empty());
    CHECK(f.run(s, "SELECT id, p_id FROM c ORDER BY id").rows == rows{{"11", "1"}, {"12", "1"}});
    // A row still there with its key is checked: the parent it names is gone.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c VALUES (13, 1)").state.empty());
    REQUIRE(f.run(s, "UPDATE c SET id = 14 WHERE id = 13").state.empty());
    REQUIRE(f.run(s, "DELETE FROM p WHERE id = 1 AND false").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c VALUES (15, 9)").state.empty());
    auto a = f.run(s, "COMMIT");
    CHECK(a.state == "23503");
    CHECK(a.detail == "insert or update on table \"c\" violates foreign key constraint \"c_p_id_fkey\"");
}

TEST_CASE("thousands of deferred foreign key checks run one after the other without growing the stack")
{
    // Each check answered at once called the next a frame deeper: ~3300 of them overflowed the worker's stack in
    // Django's parallel run, at SET CONSTRAINTS ALL IMMEDIATE and at COMMIT alike.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE p (id int PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, p_id int REFERENCES p DEFERRABLE INITIALLY DEFERRED)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO p VALUES (1), (2)").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 1 + g % 2 FROM generate_series(1, 30000) g").state.empty());
    CHECK(f.run(s, "SET CONSTRAINTS ALL IMMEDIATE").state.empty());
    REQUIRE(f.run(s, "COMMIT").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 1 + g % 2 FROM generate_series(30001, 60000) g").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c VALUES (60001, 9)").state.empty());
    CHECK(f.run(s, "COMMIT").state == "23503");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 1 + g % 2 FROM generate_series(30001, 60000) g").state.empty());
    REQUIRE(f.run(s, "COMMIT").state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM c").rows == rows{{"60000"}});
}

TEST_CASE("EXPLAIN in FORMAT JSON, XML and YAML gives one document of the plan's tree, as Postgres 18 does")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, name text)").state.empty());
    auto a = f.run(s, "EXPLAIN (FORMAT JSON, COSTS OFF) SELECT * FROM t WHERE id = 1 ORDER BY name");
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0][0] == R"X([
  {
    "Plan": {
      "Node Type": "Sort",
      "Parallel Aware": false,
      "Async Capable": false,
      "Disabled": false,
      "Sort Key": ["name"],
      "Plans": [
        {
          "Node Type": "Index Scan",
          "Parent Relationship": "Outer",
          "Parallel Aware": false,
          "Async Capable": false,
          "Scan Direction": "Forward",
          "Index Name": "t_pkey",
          "Relation Name": "t",
          "Alias": "t",
          "Disabled": false,
          "Index Cond": "(id = 1)"
        }
      ]
    }
  }
])X");
    a = f.run(s, "EXPLAIN (FORMAT YAML, COSTS OFF) SELECT name, count(*) FROM t WHERE name <> 'a' GROUP BY name");
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0][0] == R"X(- Plan: 
    Node Type: "Aggregate"
    Strategy: "Hashed"
    Partial Mode: "Simple"
    Parallel Aware: false
    Async Capable: false
    Disabled: false
    Group Key: 
      - "name"
    Plans: 
      - Node Type: "Seq Scan"
        Parent Relationship: "Outer"
        Parallel Aware: false
        Async Capable: false
        Relation Name: "t"
        Alias: "t"
        Disabled: false
        Filter: "(name <> 'a'::text)")X");
    a = f.run(s, "EXPLAIN (FORMAT XML, COSTS OFF) SELECT * FROM t WHERE name < 'b'");
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0][0] == R"X(<explain xmlns="http://www.postgresql.org/2009/explain">
  <Query>
    <Plan>
      <Node-Type>Seq Scan</Node-Type>
      <Parallel-Aware>false</Parallel-Aware>
      <Async-Capable>false</Async-Capable>
      <Relation-Name>t</Relation-Name>
      <Alias>t</Alias>
      <Disabled>false</Disabled>
      <Filter>(name &lt; 'b'::text)</Filter>
    </Plan>
  </Query>
</explain>)X");
    CHECK(f.run(s, "EXPLAIN (FORMAT TEXT, COSTS OFF) SELECT * FROM t").rows == rows{{"Seq Scan on t"}});
    CHECK(f.run(s, "EXPLAIN (FORMAT CSV) SELECT * FROM t").state == "22023");
}

TEST_CASE("JSON_ARRAY of a query aggregates its one column, NULLs left out and the query's order kept, as Postgres 18 does")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT x FROM (VALUES (1), (NULL), (3)) v(x))").rows == rows{{"[1, 3]"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT x FROM (VALUES ('a'), ('b')) v(x) RETURNING jsonb)").rows == rows{{"[\"a\", \"b\"]"}});
    CHECK(f.run(s, "SELECT pg_typeof(JSON_ARRAY(SELECT 1))::text").rows == rows{{"json"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT x FROM (VALUES (2), (1)) v(x) ORDER BY 1)").rows == rows{{"[1, 2]"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT '{\"a\":1}' FORMAT JSON)").rows == rows{{"[{\"a\":1}]"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT 1 WHERE false), JSON_ARRAY(SELECT 1 WHERE false RETURNING jsonb)").rows == rows{{"[]", "[]"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT x::text FROM (VALUES ('a')) v(x) RETURNING text)").rows == rows{{"[\"a\"]"}});
    CHECK(f.run(s, "SELECT JSON_ARRAY(SELECT 1, 2)").state == "42601");
    // A value in parentheses is still a value, not a query.
    CHECK(f.run(s, "SELECT JSON_ARRAY((SELECT 1), 2)").rows == rows{{"[1, 2]"}});
}

TEST_CASE("SELECT DISTINCT over window functions keys on the selected values, not on the windows' own sort columns")
{
    // Django's test_lead_default and test_nth_returns_null: one row per partition or per salary came back.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE e (d text, s int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO e VALUES ('a', 1), ('a', 2), ('b', 3)").state.empty());
    CHECK(f.run(s, "SELECT DISTINCT lead(s, 5, 60000) OVER (PARTITION BY d ORDER BY d) FROM e").rows == rows{{"60000"}});
    CHECK(f.run(s, "SELECT DISTINCT nth_value(s, 20) OVER (ORDER BY s) FROM e").rows == rows{{"<null>"}});
    CHECK(f.run(s, "SELECT DISTINCT d, count(*) OVER (PARTITION BY d) AS n FROM e ORDER BY n DESC, d").rows ==
          rows{{"a", "2"}, {"b", "1"}});
}

TEST_CASE("a check constraint lists the columns it reads, goes with a dropped one, and ALTER INDEX renames an index")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY, h int, w int, CHECK (w > h AND h >= 0))").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX a_w ON a (w)").state.empty());
    REQUIRE(f.run(s, "ALTER INDEX a_w RENAME TO a_w2").state.empty());
    // The constraint an index holds is renamed with it.
    REQUIRE(f.run(s, "ALTER INDEX a_pkey RENAME TO a_pk2").state.empty());
    CHECK(f.run(s, "SELECT conname, conkey::text FROM pg_constraint WHERE conrelid = 'a'::regclass ORDER BY 1").rows ==
          rows{{"a_check", "{3,2}"}, {"a_id_not_null", "{1}"}, {"a_pk2", "{1}"}});
    CHECK(f.run(s, "SELECT relname FROM pg_class WHERE relname LIKE 'a\\_%' ORDER BY 1").rows == rows{{"a_pk2"}, {"a_w2"}});
    CHECK(f.run(s, "ALTER INDEX nope RENAME TO x").state == "42P01");
    CHECK(f.run(s, "ALTER INDEX a_w2 RENAME TO a").state == "42P07");
    REQUIRE(f.run(s, "ALTER TABLE a DROP COLUMN h").state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM pg_constraint WHERE conrelid = 'a'::regclass AND contype = 'c'").rows == rows{{"0"}});
    CHECK(f.run(s, "INSERT INTO a VALUES (1, -5)").state.empty());
}

TEST_CASE("ORDER BY and GROUP BY find a CASE, a test or an aggregate of the select list as the same expression")
{
    // Django's distinct().order_by(RawSQL("CASE ...")) selects the CASE and orders by it: 42P10 came back.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (name text, n int, k int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c VALUES ('x', 5, 1), ('y', 2000, 2), ('x', 5, 3)").state.empty());
    CHECK(f.run(s, "SELECT DISTINCT name, CASE WHEN n > 1000 THEN n ELSE 0 END FROM c "
                   "ORDER BY CASE WHEN n > 1000 THEN n ELSE 0 END DESC").rows == rows{{"y", "2000"}, {"x", "0"}});
    CHECK(f.run(s, "SELECT DISTINCT name, n IS NULL FROM c ORDER BY n IS NULL, name").rows == rows{{"x", "f"}, {"y", "f"}});
    CHECK(f.run(s, "SELECT name, n IN (5, 6) FROM c GROUP BY name, n IN (5, 6) ORDER BY 1").rows ==
          rows{{"x", "t"}, {"y", "f"}});
    CHECK(f.run(s, "SELECT name, CASE WHEN n > 10 THEN 'big' END FROM c GROUP BY name, CASE WHEN n > 10 THEN 'big' END "
                   "ORDER BY 1").rows == rows{{"x", "<null>"}, {"y", "big"}});
    CHECK(f.run(s, "SELECT DISTINCT count(*) FROM c GROUP BY name ORDER BY count(*)").rows == rows{{"1"}, {"2"}});
    // A grouped expression inside another is the group's value; its columns are not looked at one by one.
    CHECK(f.run(s, "SELECT LEAST(MIN(k), GREATEST(n, 600)) AS l FROM c GROUP BY GREATEST(n, 600) ORDER BY l").rows ==
          rows{{"1"}, {"2"}});
    CHECK(f.run(s, "SELECT 1 + GREATEST(n, 600) FROM c GROUP BY GREATEST(n, 600) ORDER BY 1").rows == rows{{"601"}, {"2001"}});
    CHECK(f.run(s, "SELECT n + k FROM c GROUP BY GREATEST(n, 600)").state == "42803");
}

TEST_CASE("an array's typmod holds each element: a cast cuts it, an assignment refuses one too long, as Postgres 18 does")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT ARRAY['0123456789abcdef', NULL]::varchar(15)[]").rows == rows{{"{0123456789abcde,NULL}"}});
    CHECK(f.run(s, "SELECT ARRAY[1.25, 2.5]::numeric(3,1)[]").rows == rows{{"{1.3,2.5}"}});
    REQUIRE(f.run(s, "CREATE TABLE z (a varchar(16)[])").state.empty());
    REQUIRE(f.run(s, "INSERT INTO z VALUES ('{0123456789abcdef}')").state.empty());
    CHECK(f.run(s, "INSERT INTO z VALUES (ARRAY['0123456789abcdefg'])").state == "22001");
    auto a = f.run(s, "ALTER TABLE z ALTER a TYPE varchar(15)[]");
    CHECK(a.state == "22001");
    CHECK(a.detail == "value too long for type character varying(15)");
    CHECK(f.run(s, "ALTER TABLE z ALTER a TYPE varchar(20)[]").state.empty());
    CHECK(f.run(s, "SELECT a FROM z").rows == rows{{"{0123456789abcdef}"}});
    // A longer value compared with a varchar(n) column is compared whole, neither refused nor cut.
    REQUIRE(f.run(s, "CREATE TABLE n (name varchar(10))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO n VALUES ('nonexisten')").state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM n WHERE name IN ('nonexistent')").rows == rows{{"0"}});
    CHECK(f.run(s, "SELECT count(*) FROM n WHERE name NOT IN ('nonexistent', 'b')").rows == rows{{"1"}});
    CHECK(f.run(s, "SELECT count(*) FROM n WHERE name = 'nonexistent'").rows == rows{{"0"}});
    CHECK(f.run(s, "SELECT CASE WHEN true THEN name ELSE 'a longer text' END FROM n").rows == rows{{"nonexisten"}});
}

TEST_CASE("SET ROLE of a role that does not exist is 22023, as a setting's bad value")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SET ROLE django_nonexistent_role").state == "22023");
    CHECK(f.run(s, "SET SESSION AUTHORIZATION nope").state == "22023");
}

TEST_CASE("DROP CONSTRAINT of a primary key and DROP COLUMN of its column keep the rows under hidden row ids")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE p (id int PRIMARY KEY, v text UNIQUE)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO p VALUES (1, 'a'), (2, 'b')").state.empty());
    auto a = f.run(s, "ALTER TABLE p DROP CONSTRAINT p_pkey");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT conname, contype::text FROM pg_constraint WHERE conrelid = 'p'::regclass ORDER BY 1").rows ==
          rows{{"p_id_not_null", "n"}, {"p_v_key", "u"}});
    CHECK(f.run(s, "INSERT INTO p VALUES (1, 'c')").state.empty());
    CHECK(f.run(s, "SELECT * FROM p ORDER BY v").rows == rows{{"1", "a"}, {"2", "b"}, {"1", "c"}});
    // The unique index was filled again for the new keys: it still finds both what was there and what came after.
    CHECK(f.run(s, "INSERT INTO p VALUES (3, 'a')").state == "23505");
    CHECK(f.run(s, "SELECT id FROM p WHERE v = 'c'").rows == rows{{"1"}});
    CHECK(f.run(s, "UPDATE p SET v = 'z' WHERE v = 'b'").state.empty());
    CHECK(f.run(s, "SELECT id, v FROM p WHERE v = 'z'").rows == rows{{"2", "z"}});
    // A foreign key on the key's index keeps it.
    REQUIRE(f.run(s, "CREATE TABLE q (id int PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE r (q_id int REFERENCES q)").state.empty());
    a = f.run(s, "ALTER TABLE q DROP CONSTRAINT q_pkey");
    CHECK(a.state == "2BP01");
    CHECK(a.detail == "cannot drop constraint q_pkey on table q because other objects depend on it");
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, w int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1, 2)").state.empty());
    a = f.run(s, "ALTER TABLE t DROP COLUMN id");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    REQUIRE(f.run(s, "INSERT INTO t VALUES (2), (2)").state.empty());
    CHECK(f.run(s, "SELECT w, count(*) FROM t GROUP BY w ORDER BY w").rows == rows{{"2", "3"}});
    // And a new primary key over the rows again.
    a = f.run(s, "ALTER TABLE p ADD PRIMARY KEY (v)");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(f.run(s, "SELECT v FROM p WHERE v = 'c'").rows == rows{{"c"}});
}

TEST_CASE("a column's COLLATE \"C\" or \"POSIX\" is kept and shown in pg_attribute; an ALTER TYPE without one resets it")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const std::string q = "SELECT attname, CASE WHEN collname = 'default' THEN NULL ELSE collname END FROM pg_attribute a "
                          "LEFT JOIN pg_collation co ON a.attcollation = co.oid WHERE attrelid = 'cd'::regclass AND attnum > 0 "
                          "ORDER BY attnum";
    CHECK(f.run(s, "CREATE TABLE cc (a int COLLATE \"C\")").state == "42804");
    CHECK(f.run(s, "CREATE TABLE cc (a text COLLATE \"no-such-collation\")").state == "42704");
    REQUIRE(f.run(s, "CREATE TABLE cd (a text[] COLLATE \"C\", b text, n int)").state.empty());
    REQUIRE(f.run(s, "ALTER TABLE cd ALTER b TYPE varchar(5) COLLATE \"POSIX\"").state.empty());
    CHECK(f.run(s, q).rows == rows{{"a", "C"}, {"b", "POSIX"}, {"n", "<null>"}});
    REQUIRE(f.run(s, "ALTER TABLE cd ALTER b TYPE text").state.empty());
    REQUIRE(f.run(s, "ALTER TABLE cd ADD COLUMN c varchar(3) COLLATE \"C\"").state.empty());
    CHECK(f.run(s, q).rows == rows{{"a", "C"}, {"b", "<null>"}, {"n", "<null>"}, {"c", "C"}});
}

TEST_CASE("pg_sequences lists each sequence with its type and bounds, as Django reads a serial's after a type change")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE sq (id serial PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "CREATE SEQUENCE big AS bigint START 5 INCREMENT 2 CYCLE").state.empty());
    CHECK(f.run(s, "SELECT sequencename, data_type::text, start_value, min_value, max_value, increment_by, cycle, "
                   "cache_size FROM pg_sequences ORDER BY 1").rows ==
          rows{{"big", "bigint", "5", "1", "9223372036854775807", "2", "t", "1"},
               {"sq_id_seq", "integer", "1", "1", "2147483647", "1", "f", "1"}});
    // The column's new type leaves its sequence as it was, as in Postgres; Django changes it on its own after.
    REQUIRE(f.run(s, "ALTER TABLE sq ALTER id TYPE bigint").state.empty());
    CHECK(f.run(s, "SELECT data_type::text FROM pg_sequences WHERE sequencename = 'sq_id_seq'").rows == rows{{"integer"}});
    REQUIRE(f.run(s, "ALTER SEQUENCE sq_id_seq AS bigint").state.empty());
    CHECK(f.run(s, "SELECT data_type::text FROM pg_sequences WHERE sequencename = 'sq_id_seq'").rows == rows{{"bigint"}});
}

TEST_CASE("CREATE TYPE ... AS ENUM: values sort as declared, ADD VALUE between two keeps every stored row and index key")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE m (id int PRIMARY KEY, v mood)").state.empty());
    REQUIRE(f.run(s, "CREATE INDEX m_v ON m (v)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO m VALUES (1, 'happy'), (2, 'sad'), (3, 'ok')").state.empty());
    CHECK(f.run(s, "SELECT id, v FROM m ORDER BY v").rows == rows{{"2", "sad"}, {"3", "ok"}, {"1", "happy"}});
    auto a = f.run(s, "INSERT INTO m VALUES (4, 'meh')");
    CHECK(a.state == "22P02");
    CHECK(a.detail == "invalid input value for enum mood: \"meh\"");
    REQUIRE(f.run(s, "ALTER TYPE mood ADD VALUE 'meh' BEFORE 'ok'").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE mood ADD VALUE 'ecstatic' AFTER 'happy'").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE mood ADD VALUE 'awful' BEFORE 'sad'").state.empty());
    CHECK(f.run(s, "ALTER TYPE mood ADD VALUE IF NOT EXISTS 'ok'").state.empty());
    CHECK(f.run(s, "ALTER TYPE mood ADD VALUE 'ok'").state == "42710");
    CHECK(f.run(s, "ALTER TYPE mood ADD VALUE 'x' AFTER 'nope'").state == "22023");
    REQUIRE(f.run(s, "INSERT INTO m VALUES (4, 'meh'), (5, 'ecstatic'), (6, 'awful')").state.empty());
    // The index, written before the new labels, still answers in their order.
    CHECK(f.run(s, "SELECT id FROM m WHERE v > 'meh' ORDER BY v").rows == rows{{"3"}, {"1"}, {"5"}});
    CHECK(f.run(s, "SELECT id, v FROM m ORDER BY v").rows ==
          rows{{"6", "awful"}, {"2", "sad"}, {"4", "meh"}, {"3", "ok"}, {"1", "happy"}, {"5", "ecstatic"}});
    CHECK(f.run(s, "SELECT enum_range(NULL::mood)::text, enum_first(NULL::mood), enum_last(NULL::mood)").rows ==
          rows{{"{awful,sad,meh,ok,happy,ecstatic}", "awful", "ecstatic"}});
    CHECK(f.run(s, "SELECT enumlabel FROM pg_enum WHERE enumtypid = 'mood'::regtype ORDER BY enumsortorder").rows ==
          rows{{"awful"}, {"sad"}, {"meh"}, {"ok"}, {"happy"}, {"ecstatic"}});
    CHECK(f.run(s, "SELECT typname, typtype, typcategory FROM pg_type WHERE oid = 'mood'::regtype").rows ==
          rows{{"mood", "e", "E"}});
    REQUIRE(f.run(s, "ALTER TYPE mood RENAME VALUE 'ok' TO 'fine'").state.empty());
    CHECK(f.run(s, "ALTER TYPE mood RENAME VALUE 'nope' TO 'x'").state == "22023");
    CHECK(f.run(s, "ALTER TYPE mood RENAME VALUE 'sad' TO 'happy'").state == "42710");
    CHECK(f.run(s, "SELECT v FROM m WHERE id = 3").rows == rows{{"fine"}});
    CHECK(f.run(s, "SELECT 'ok'::mood").state == "22P02");
    REQUIRE(f.run(s, "ALTER TYPE mood RENAME TO feeling").state.empty());
    CHECK(f.run(s, "SELECT pg_typeof(v)::text FROM m WHERE id = 3").rows == rows{{"feeling"}});
    REQUIRE(f.run(s, "CREATE TABLE ma (a feeling[])").state.empty());
    REQUIRE(f.run(s, "INSERT INTO ma VALUES ('{sad,fine}')").state.empty());
    CHECK(f.run(s, "SELECT a::text, a[2] FROM ma").rows == rows{{"{sad,fine}", "fine"}});
    CHECK(f.run(s, "CREATE TYPE feeling AS ENUM ()").state == "42710");
    CHECK(f.run(s, "CREATE TYPE m AS ENUM ('a')").state == "42710");
    CHECK(f.run(s, "CREATE TYPE ee AS ENUM ('a', 'a')").state == "23505");
    a = f.run(s, "DROP TYPE feeling");
    CHECK(a.state == "2BP01");
    CHECK(a.detail == "cannot drop type feeling because other objects depend on it");
    CHECK(f.run(s, "DROP TYPE int4").state == "2BP01");
    REQUIRE(f.run(s, "DROP TYPE feeling CASCADE").state.empty());
    CHECK(f.run(s, "SELECT * FROM m ORDER BY id").rows == rows{{"1"}, {"2"}, {"3"}, {"4"}, {"5"}, {"6"}});
    CHECK(f.run(s, "SELECT 'sad'::feeling").state == "42704");
    CHECK(f.run(s, "DROP TYPE IF EXISTS feeling").state.empty());
}

TEST_CASE("an enum's change rolled back, to the transaction's start or to a savepoint, leaves its labels as they were")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TYPE c AS ENUM ('r', 'g')").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE ct (v c)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO ct VALUES ('r')").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c RENAME VALUE 'r' TO 'red'").state.empty());
    CHECK(f.run(s, "SELECT 'red'::c, v FROM ct").rows == rows{{"red", "red"}});
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    CHECK(f.run(s, "SELECT 'r'::c::text, v FROM ct").rows == rows{{"r", "r"}});
    CHECK(f.run(s, "SELECT 'red'::c").state == "22P02");
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "SAVEPOINT a").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'b'").state.empty());
    REQUIRE(f.run(s, "ROLLBACK TO a").state.empty());
    CHECK(f.run(s, "SELECT 'b'::c").state == "22P02");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    // A label added to an enum older than the transaction is refused until the commit; one of a type it made is not.
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'b'").state.empty());
    auto u = f.run(s, "SELECT 'b'::c");
    CHECK(u.state == "55P04");
    CHECK(u.detail == "unsafe use of new value \"b\" of enum type c");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE IF NOT EXISTS 'y'").state.empty());
    CHECK(f.run(s, "INSERT INTO ct VALUES ('y')").state == "55P04");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'v'").state.empty());
    REQUIRE(f.run(s, "SAVEPOINT p").state.empty());
    CHECK(f.run(s, "SELECT enum_range(NULL::c)").state == "55P04");
    REQUIRE(f.run(s, "ROLLBACK TO p").state.empty());
    CHECK(f.run(s, "SELECT 'g'::c").rows == rows{{"g"}});
    REQUIRE(f.run(s, "COMMIT").state.empty());
    CHECK(f.run(s, "SELECT 'v'::c, enum_range(NULL::c)::text").rows == rows{{"v", "{r,g,v}"}});
    REQUIRE(f.run(s, "BEGIN").state.empty());
    REQUIRE(f.run(s, "SAVEPOINT q").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'z'").state.empty());
    REQUIRE(f.run(s, "ROLLBACK TO q").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'z2'").state.empty());
    REQUIRE(f.run(s, "CREATE TYPE fresh AS ENUM ('x')").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE fresh ADD VALUE 'y'").state.empty());
    CHECK(f.run(s, "SELECT 'y'::fresh").rows == rows{{"y"}});
    CHECK(f.run(s, "SELECT 'z2'::c").state == "55P04");
    REQUIRE(f.run(s, "ROLLBACK").state.empty());
    REQUIRE(f.run(s, "ALTER TYPE c ADD VALUE 'w'").state.empty());
    CHECK(f.run(s, "SELECT 'w'::c").rows == rows{{"w"}});
    // A schema's enums go with it, and hold it back without CASCADE.
    REQUIRE(f.run(s, "CREATE SCHEMA s2").state.empty());
    REQUIRE(f.run(s, "CREATE TYPE s2.c AS ENUM ('x')").state.empty());
    CHECK(f.run(s, "SELECT 'x'::s2.c, 'r'::c").rows == rows{{"x", "r"}});
    auto a = f.run(s, "DROP SCHEMA s2");
    CHECK(a.state == "2BP01");
    REQUIRE(f.run(s, "DROP SCHEMA s2 CASCADE").state.empty());
    CHECK(f.run(s, "SELECT 'x'::s2.c").state == "42704");
    CHECK(f.run(s, "ALTER TYPE c SET SCHEMA nope").state == "3F000");
    CHECK(f.run(s, "ALTER TYPE int4 ADD VALUE 'x'").state == "42809");
    CHECK(f.run(s, "ALTER TYPE nope ADD VALUE 'x'").state == "42704");
    CHECK(f.run(s, "CREATE TYPE pt AS (a int)").state.empty());
}

TEST_CASE("INSERT, UPDATE and DELETE through an automatically updatable view, its CHECK OPTION and what reports it")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY, a int, b text DEFAULT 'dflt', hidden int DEFAULT 5)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE o (id int, note text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO t VALUES (1, 1, 'one', 0), (2, 20, 'two', 0), (3, 30, 'three', 0)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO o VALUES (2, 'x'), (3, 'y')").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW lo AS SELECT id, a, b FROM t WHERE a > 10").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW hi_local AS SELECT id, a FROM lo WHERE a < 100 WITH LOCAL CHECK OPTION").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW hi_casc AS SELECT id, a FROM lo WHERE a < 100 WITH CASCADED CHECK OPTION").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW ren (k, val) AS SELECT id, a FROM t").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW sub AS SELECT id, (SELECT count(*) FROM o WHERE o.id = t.id) AS n, a FROM t").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW grp AS SELECT a, count(*) FROM t GROUP BY a").state.empty());
    auto r = f.run(s, "CREATE VIEW bad AS SELECT DISTINCT a FROM t WITH CHECK OPTION");
    CHECK(r.state == "0A000");
    CHECK(r.detail == "WITH CHECK OPTION is supported only on automatically updatable views");
    // The rows a view shows are the ones its UPDATE and DELETE reach; an INSERT fills the rest with the defaults.
    CHECK(f.run(s, "UPDATE lo SET b = lo.b || o.note FROM o WHERE o.id = lo.id RETURNING lo.*, o.note").rows ==
          rows{{"2", "20", "twox", "x"}, {"3", "30", "threey", "y"}});
    CHECK(f.run(s, "UPDATE lo SET b = 'never' WHERE id = 1").state.empty());
    CHECK(f.run(s, "INSERT INTO lo (id) VALUES (30) RETURNING *").rows == rows{{"30", "<null>", "dflt"}});
    CHECK(f.run(s, "DELETE FROM lo WHERE id = 3 RETURNING *").rows == rows{{"3", "30", "threey"}});
    CHECK(f.run(s, "UPDATE ren SET val = val + 1 WHERE k = 1 RETURNING k, val, ren").rows == rows{{"1", "2", "(1,2)"}});
    CHECK(f.run(s, "UPDATE ren SET hidden = 1").state == "42703");
    CHECK(f.run(s, "SELECT hidden FROM ren").state == "42703");
    CHECK(f.run(s, "UPDATE sub SET a = a + n WHERE id = 2 RETURNING *").rows == rows{{"2", "1", "21"}});
    r = f.run(s, "UPDATE sub SET n = 1");
    CHECK(r.state == "0A000");
    CHECK(r.detail == "cannot update column \"n\" of view \"sub\"");
    CHECK(f.run(s, "INSERT INTO sub VALUES (40, 0, 4)").state == "0A000");
    CHECK(f.run(s, "INSERT INTO sub (id, a) VALUES (20, 20) RETURNING id, n, a").rows == rows{{"20", "0", "20"}});
    r = f.run(s, "INSERT INTO grp VALUES (1, 1)");
    CHECK(r.state == "55000");
    CHECK(r.detail == "cannot insert into view \"grp\"");
    // LOCAL checks the view's own condition and those of views below with their own option; CASCADED all below it.
    CHECK(f.run(s, "INSERT INTO hi_local VALUES (10, 5)").state.empty());
    r = f.run(s, "INSERT INTO hi_casc VALUES (11, 5)");
    CHECK(r.state == "44000");
    CHECK(r.detail == "new row violates check option for view \"lo\"");
    r = f.run(s, "INSERT INTO hi_local VALUES (12, 500)");
    CHECK(r.state == "44000");
    CHECK(r.detail == "new row violates check option for view \"hi_local\"");
    CHECK(f.run(s, "UPDATE hi_casc SET a = 200 WHERE id = 2").state == "44000");
    CHECK(f.run(s, "SELECT id, a, b, hidden FROM t ORDER BY id").rows ==
          rows{{"1", "2", "one", "0"}, {"2", "21", "twox", "0"}, {"10", "5", "dflt", "5"}, {"20", "20", "dflt", "5"},
               {"30", "<null>", "dflt", "5"}});
    CHECK(f.run(s, "SELECT table_name, check_option, is_updatable, is_insertable_into FROM information_schema.views "
                   "WHERE table_schema = 'public' ORDER BY 1").rows ==
          rows{{"grp", "NONE", "NO", "NO"}, {"hi_casc", "CASCADED", "YES", "YES"}, {"hi_local", "LOCAL", "YES", "YES"},
               {"lo", "NONE", "YES", "YES"}, {"ren", "NONE", "YES", "YES"}, {"sub", "NONE", "YES", "YES"}});
    CHECK(f.run(s, "SELECT column_name, is_updatable FROM information_schema.columns WHERE table_name = 'sub' "
                   "ORDER BY ordinal_position").rows == rows{{"id", "YES"}, {"n", "NO"}, {"a", "YES"}});
    CHECK(f.run(s, "SELECT pg_relation_is_updatable('lo'::regclass, false), pg_relation_is_updatable('grp'::regclass, "
                   "false), pg_relation_is_updatable('t'::regclass, false), pg_column_is_updatable('sub'::regclass, "
                   "2::smallint, false), pg_column_is_updatable('sub'::regclass, 3::smallint, false)").rows ==
          rows{{"28", "0", "28", "f", "t"}});
}

TEST_CASE("row constructors compare pair by pair, IN a list of rows too, with Postgres' NULL answers")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT (1,2) = (1,2), (1,'a') < (1,'b'), (1,2) <> (1,3), (1,NULL::int) = (1,2), "
                   "(1,NULL::int) = (2,2), (2,1) <= (2,1), (3,1) > (2,9)").rows ==
          rows{{"t", "t", "t", "<null>", "f", "t", "t"}});
    CHECK(f.run(s, "SELECT (1,2) IN ((1,2),(3,4)), (1,2) NOT IN ((1,2)), (5,6) IN ((1,2),(3,4)), "
                   "(1,NULL::int) IN ((1,2))").rows == rows{{"t", "f", "f", "<null>"}});
    REQUIRE(f.run(s, "CREATE TABLE u (id int, n text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO u VALUES (1, 'a'), (2, 'b'), (3, 'c')").state.empty());
    CHECK(f.run(s, "SELECT id FROM u WHERE (id, n) IN ((1, 'a'), (3, 'c')) ORDER BY 1").rows == rows{{"1"}, {"3"}});
    CHECK(f.run(s, "SELECT id FROM u WHERE (id, n) > (1, 'z') ORDER BY 1").rows == rows{{"2"}, {"3"}});
    const auto a = f.run(s, "SELECT (1,2) = (1,2,3)");
    CHECK(a.state == "42601");
    CHECK(a.detail == "unequal number of entries in row expressions");
}

TEST_CASE("RETURNING of UPDATE ... FROM and DELETE ... USING reads the other table's columns of the joined row")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE users (id int PRIMARY KEY, name text, age_int int)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE addresses (id int PRIMARY KEY, user_id int, email_address text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO users VALUES (1, 'jack', 30), (2, 'ed', 40), (3, 'wendy', 20)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO addresses VALUES (1, 1, 'j@x'), (2, 2, 'e@x'), (3, 2, 'e2@x')").state.empty());
    // As SQLAlchemy's ORM sends it; ed has two addresses and is updated once, with the first.
    auto a = f.run(s, "UPDATE users SET age_int = users.age_int - 1 FROM addresses WHERE users.id = addresses.user_id "
                      "AND users.age_int > 25 RETURNING users.id, addresses.email_address, char_length(users.name), "
                      "users.age_int");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.rows == rows{{"1", "j@x", "4", "29"}, {"2", "e@x", "2", "39"}});
    a = f.run(s, "DELETE FROM users USING addresses a WHERE users.id = a.user_id AND a.email_address = 'j@x' "
                 "RETURNING users.name, a.id, a.email_address || '!'");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.rows == rows{{"jack", "1", "j@x!"}});
    CHECK(f.run(s, "UPDATE users SET name = upper(name) WHERE id = 2 RETURNING name, age_int").rows == rows{{"ED", "39"}});
}

TEST_CASE("smallint goes to oid implicitly, as psycopg's small ints meet pg_catalog's oid columns in SQLAlchemy's reflection")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    CHECK(f.run(s, "SELECT 5::oid IN (5::int2, 6::int2), pg_typeof(COALESCE(1::oid, 2::int2))::text, (-1)::int2::oid")
              .rows == rows{{"t", "oid", "4294967295"}});
}

TEST_CASE("a WITH query is read from a later WITH query, a FROM subquery, a UNION's branches and a sublink of any level")
{
    // Each of these was 42P01 or 0A000 "a WITH query of an outer level"; SQLAlchemy's CTE tests send them.
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const auto ask = [&](const char* sql) {
        auto a = f.run(s, sql);
        INFO(sql << ": " << a.detail);
        CHECK(a.state.empty());
        return a.rows;
    };
    CHECK(ask("WITH a AS (SELECT 1 x), b AS (SELECT x + 1 y FROM a) SELECT * FROM b") == rows{{"2"}});
    CHECK(ask("WITH a AS (SELECT 1 x) SELECT (SELECT x FROM a) z, (SELECT count(*) FROM a) n") == rows{{"1", "1"}});
    CHECK(ask("WITH a(x) AS (VALUES (1), (2)) SELECT * FROM (SELECT x * 10 FROM a) s ORDER BY 1") == rows{{"10"}, {"20"}});
    CHECK(ask("WITH a(x) AS (VALUES (1), (2)) SELECT x FROM a UNION ALL SELECT x + 5 FROM a ORDER BY 1") ==
          rows{{"1"}, {"2"}, {"6"}, {"7"}});
    CHECK(ask("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
              "SELECT (SELECT count(*) FROM r), (SELECT sum(n) FROM r)") == rows{{"3", "6"}});
    // A join on an OR reads the worktable through a nested loop; each round reads that round's rows, not the first's.
    CHECK(ask("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT g.x FROM generate_series(1, 6) g(x), n "
              "WHERE g.x = n.i + 1 OR g.x < 0) SELECT string_agg(i::text, ',') FROM n") == rows{{"1,2,3,4,5,6"}});
    CHECK(ask("WITH a(x) AS (VALUES (1), (2), (3)) SELECT v.c FROM (VALUES (1), (4)) v(c) "
              "WHERE EXISTS (SELECT 1 FROM a WHERE x = c)") == rows{{"1"}});
    CHECK(ask("WITH a(x) AS (VALUES (1)) SELECT * FROM (WITH b AS (SELECT x + 1 y FROM a) SELECT y FROM b) s") ==
          rows{{"2"}});
    // Read at its own level and from a sublink: computed once, both readers see the same rows.
    CHECK(ask("WITH a(x) AS (VALUES (1), (2)) SELECT x, (SELECT max(x) FROM a) FROM a ORDER BY x") ==
          rows{{"1", "2"}, {"2", "2"}});
}

TEST_CASE("DECLARE through Parse and Bind takes its query's parameters, as psycopg's server-side cursor sends it")
{
    // run_declare planned the query without the Bind's values: "type with OID 0 does not exist".
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE c (id int PRIMARY KEY, v text)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO c SELECT g, 'v' || g FROM generate_series(1, 6) g").state.empty());
    REQUIRE(f.run(s, "BEGIN").state.empty());
    pg::statement_shape shape;
    pg::sql_error err;
    const uint32_t none[2] = {0, 0};
    REQUIRE_MESSAGE(s.prepare("", "DECLARE k CURSOR FOR SELECT id, v FROM c WHERE id > $1 AND v <> $2 ORDER BY id", none,
                              shape, err),
                    err.message);
    REQUIRE(shape.param_types.size() == 2);
    CHECK(shape.param_types[0] == db::types::int4);
    CHECK(shape.param_types[1] == db::types::text);
    const pg::text_value params[2] = {{false, "2"}, {false, "v4"}};
    REQUIRE_MESSAGE(s.bind("", "", params, err), err.message);
    answer a;
    s.execute("", 0, a);
    f.pump([&] { return a.done; });
    s.sync();
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.tags == std::vector<std::string>{"DECLARE CURSOR"});
    CHECK(f.run(s, "FETCH ALL FROM k").rows == rows{{"3", "v3"}, {"5", "v5"}, {"6", "v6"}});
    REQUIRE(f.run(s, "COMMIT").state.empty());
}

TEST_CASE("advisory locks: try and wait, session and transaction scope, unlock and the session's end, as Rails' and Prisma's migrations take them")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s1(*f.e, "app", "app", true);
    CHECK(f.run(s1, "SELECT pg_try_advisory_lock(7), pg_try_advisory_lock(1, 2)").rows == rows{{"t", "t"}});
    {
        db::db_session s2(*f.e, "app", "app", true);
        // The bigint key 7 and the int pair (7, 2) are apart; a shared request meets the exclusive holder.
        CHECK(f.run(s2, "SELECT pg_try_advisory_lock(7), pg_try_advisory_lock(7, 2), pg_try_advisory_lock_shared(1, 2)")
                  .rows == rows{{"f", "t", "f"}});
        CHECK(f.run(s1, "SELECT pg_advisory_unlock(9), pg_advisory_unlock(7)").rows == rows{{"f", "t"}});
        CHECK(f.run(s2, "SELECT pg_try_advisory_lock(7)").rows == rows{{"t"}});
        // pg_advisory_lock waits for the holder's unlock.
        answer w;
        s1.run("SELECT pg_advisory_lock(7)", w);
        f.pump([&] { return w.done; });
        CHECK_FALSE(w.done);
        CHECK(f.run(s2, "SELECT pg_advisory_unlock(7)").rows == rows{{"t"}});
        f.pump([&] { return w.done; });
        REQUIRE(w.done);
        CHECK_MESSAGE(w.state.empty(), w.detail);
        CHECK(f.run(s2, "SELECT pg_try_advisory_lock(7)").rows == rows{{"f"}});
        // A transaction's lock goes at its end, a session's stays past it.
        REQUIRE(f.run(s2, "BEGIN").state.empty());
        REQUIRE(f.run(s2, "SELECT pg_advisory_xact_lock(42), pg_try_advisory_lock(43)").state.empty());
        CHECK(f.run(s1, "SELECT pg_try_advisory_lock(42), pg_try_advisory_xact_lock(43)").rows == rows{{"f", "f"}});
        REQUIRE(f.run(s2, "COMMIT").state.empty());
        CHECK(f.run(s1, "SELECT pg_try_advisory_lock(42), pg_try_advisory_lock(43)").rows == rows{{"t", "f"}});
        // unlock_all drops the session's locks, not what its transaction holds.
        REQUIRE(f.run(s1, "BEGIN").state.empty());
        REQUIRE(f.run(s1, "SELECT pg_advisory_xact_lock(50)").state.empty());
        REQUIRE(f.run(s1, "SELECT pg_advisory_unlock_all()").state.empty());
        CHECK(f.run(s2, "SELECT pg_try_advisory_lock(42), pg_try_advisory_lock(7), pg_try_advisory_xact_lock(50)").rows ==
              rows{{"t", "t", "f"}});
        REQUIRE(f.run(s1, "COMMIT").state.empty());
    }
    // s2 ended: its locks are free.
    CHECK(f.run(s1, "SELECT pg_try_advisory_lock(42), pg_try_advisory_lock(7), pg_try_advisory_lock(43)").rows ==
          rows{{"t", "t", "t"}});
}

TEST_CASE("pg_type's typinput and kin are regproc with Postgres' function names, and regprocedure reads a signature")
{
    // Rails' type map takes a type as an array when typinput reads "array_in", found by 'array_in(...)'::regprocedure:
    // without it a varchar[] column's default was "can't quote Array".
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    auto a = f.run(s, "SELECT t.typname, t.typinput, t.typoutput, t.typreceive::text FROM pg_type t "
                      "WHERE t.typinput = 'array_in(cstring,oid,integer)'::regprocedure AND t.oid IN (1015, 1007) ORDER BY 1");
    CHECK_MESSAGE((a.rows == rows{{"_int4", "array_in", "array_out", "array_recv"},
                                  {"_varchar", "array_in", "array_out", "array_recv"}}),
                  a.detail);
    a = f.run(s, "SELECT 'array_in'::regproc::oid, 'boolin'::regproc, 1242::regproc, 0::regproc, "
                 "'array_in(cstring, oid, integer)'::regprocedure, typinput::regprocedure FROM pg_type WHERE oid = 16");
    CHECK_MESSAGE((a.rows == rows{{"750", "boolin", "boolin", "-", "array_in(cstring,oid,integer)", "boolin(cstring)"}}),
                  a.detail);
    CHECK(f.run(s, "SELECT 'nosuch'::regproc").detail == "function \"nosuch\" does not exist");
    REQUIRE(f.run(s, "CREATE TYPE mood AS ENUM ('a')").state.empty());
    CHECK(f.run(s, "SELECT typinput, typsend FROM pg_type WHERE typname IN ('mood', '_mood') ORDER BY typname").rows ==
          rows{{"array_in", "array_send"}, {"enum_in", "enum_send"}});
}

TEST_CASE("DO runs a block of SQL statements, PERFORM, NULL and IF / ELSIF / ELSE, as Rails' create_enum sends it")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // Rails 8's create_enum, word for word.
    const std::string create = "DO $$\nBEGIN\n    IF NOT EXISTS (\n      SELECT 1 FROM pg_type t\n      JOIN pg_namespace n ON "
                               "t.typnamespace = n.oid\n      WHERE t.typname = 'dmood' AND n.nspname = 'public'\n    ) THEN\n"
                               "        CREATE TYPE \"dmood\" AS ENUM ('a', 'b');\n    END IF;\nEND\n$$;\n";
    auto a = f.run(s, create);
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.tags == std::vector<std::string>{"DO"});
    REQUIRE(f.run(s, create).state.empty());   // the second time the type is there and nothing runs
    a = f.run(s, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'dmood') THEN CREATE TYPE dmood AS "
                 "ENUM ('x'); ELSIF false THEN NULL; ELSE CREATE TABLE dt (m dmood); INSERT INTO dt VALUES ('b'); "
                 "BEGIN INSERT INTO dt VALUES ('a'); END; END IF; PERFORM 1; NULL; END $$; SELECT m::text FROM dt ORDER BY m");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.rows == rows{{"a"}, {"b"}});
    // An error inside ends the block and its transaction: nothing it did stays.
    a = f.run(s, "DO $$ BEGIN INSERT INTO dt VALUES ('a'); INSERT INTO dt VALUES ('zz'); END $$");
    CHECK(a.state == "22P02");
    CHECK(f.run(s, "SELECT count(*) FROM dt").rows == rows{{"2"}});
    a = f.run(s, "DO $$ DECLARE n int := 2; BEGIN n := n * 3; RAISE NOTICE 'x % %', n, NULL; END $$");
    REQUIRE_MESSAGE(a.state.empty(), a.detail);
    CHECK(a.notices == std::vector<std::string>{"x 6 <NULL>"});
    CHECK(f.run(s, "DO $$ BEGIN RAISE EXCEPTION 'bad %', 1 USING ERRCODE = 'check_violation'; END $$").state == "23514");
    CHECK(f.run(s, "DO $$ BEGIN FOR i IN 1..2 LOOP NULL; END LOOP; END $$").state.empty());
    CHECK(f.run(s, "DO $$ BEGIN NULL; EXCEPTION WHEN others THEN NULL; END $$").state == "0A000");
    CHECK(f.run(s, "DO LANGUAGE sql $$ SELECT 1 $$").state == "0A000");
    CHECK(f.run(s, "DO $$ BEGIN SELECT 1; $$").state == "42601");
}

TEST_CASE("pg_index's indkey is an int2vector from 0, as Rails' index reflection reads it with generate_subscripts")
{
    // Rails split "{2,3}" and asked pg_get_indexdef for columns 2 and 3: remove_index found no index (ArgumentError).
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE posts (id bigserial PRIMARY KEY, author_id bigint, published_at timestamp, v int)")
                .state.empty());
    REQUIRE(f.run(s, "CREATE INDEX ix_ap ON posts (author_id, published_at DESC)").state.empty());
    auto a = f.run(s, "SELECT i.relname, d.indkey, d.indoption, "
                      "ARRAY(SELECT pg_get_indexdef(d.indexrelid, k + 1, true) FROM generate_subscripts(d.indkey, 1) AS k "
                      "ORDER BY k) AS columns, d.indkey[0], pg_typeof(d.indclass)::text "
                      "FROM pg_class t JOIN pg_index d ON t.oid = d.indrelid JOIN pg_class i ON d.indexrelid = i.oid "
                      "WHERE d.indisprimary = 'f' AND t.relname = 'posts'");
    CHECK_MESSAGE((a.rows == rows{{"ix_ap", "2 3", "0 3", "{author_id,published_at}", "2", "oidvector"}}), a.detail);
    CHECK(f.run(s, "SELECT ''::int2vector, '1  2'::int2vector, ('1 2'::int2vector)[1], '5 6'::oidvector").rows ==
          rows{{"", "1 2", "2", "5 6"}});
    CHECK(f.run(s, "SELECT pg_get_partkeydef('posts'::regclass) IS NULL").rows == rows{{"t"}});
}

TEST_CASE("ALTER TABLE ... DISABLE TRIGGER ALL leaves a table's foreign keys unchecked until ENABLE, as Rails' fixtures load")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE a (id int PRIMARY KEY); CREATE TABLE p (id int PRIMARY KEY, a_id int REFERENCES a)")
                .state.empty());
    REQUIRE(f.run(s, "INSERT INTO a VALUES (1); INSERT INTO p VALUES (1, 1)").state.empty());
    CHECK(f.run(s, "DELETE FROM a").state == "23503");
    // As Rails sends it: every table in one string, then the deletes and inserts in table order.
    REQUIRE(f.run(s, "ALTER TABLE \"a\" DISABLE TRIGGER ALL;ALTER TABLE \"p\" DISABLE TRIGGER ALL").state.empty());
    auto r = f.run(s, "DELETE FROM a; DELETE FROM p; INSERT INTO p VALUES (2, 7); INSERT INTO a VALUES (7)");
    CHECK_MESSAGE(r.state.empty(), r.detail);
    REQUIRE(f.run(s, "ALTER TABLE a ENABLE TRIGGER ALL; ALTER TABLE p ENABLE TRIGGER ALL").state.empty());
    CHECK(f.run(s, "INSERT INTO p VALUES (3, 8)").state == "23503");
    CHECK(f.run(s, "ALTER TABLE a DISABLE TRIGGER USER").state.empty());
    CHECK(f.run(s, "ALTER TABLE a DISABLE TRIGGER t1").state == "42704");
    db::db_session plain(*f.e, "app", "app", false);
    CHECK(f.run(plain, "ALTER TABLE a DISABLE TRIGGER ALL").state == "42501");
    CHECK(f.run(s, "SELECT * FROM p").rows == rows{{"2", "7"}});
}

TEST_CASE("a DEFAULT's string literal carries its column's type and a pretty CHECK sheds its outer parentheses, as Rails' schema dump reads them")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TYPE mood AS ENUM ('happy', 'sad')").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE dflt (a bigint DEFAULT 0, d numeric DEFAULT 1, f boolean DEFAULT true, g text DEFAULT 'x', "
                     "h date DEFAULT '2020-01-01', i varchar(5) DEFAULT 'ab', j int[] DEFAULT '{1}', m bpchar(3) DEFAULT 'a', "
                     "o jsonb DEFAULT '{}', e mood DEFAULT 'happy', k timestamp DEFAULT now(), v int CHECK (v >= 0))")
                .state.empty());
    REQUIRE(f.run(s, "ALTER TABLE dflt ALTER COLUMN g SET DEFAULT 'y'").state.empty());
    // Postgres 18's answers.
    CHECK(f.run(s, "SELECT a.attname, pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d JOIN pg_attribute a "
                   "ON a.attrelid = d.adrelid AND a.attnum = d.adnum WHERE d.adrelid = 'dflt'::regclass ORDER BY a.attnum")
              .rows == rows{{"a", "0"}, {"d", "1"}, {"f", "true"}, {"g", "'y'::text"}, {"h", "'2020-01-01'::date"},
                            {"i", "'ab'::character varying"}, {"j", "'{1}'::integer[]"}, {"m", "'a'::bpchar"},
                            {"o", "'{}'::jsonb"}, {"e", "'happy'::mood"}, {"k", "now()"}});
    CHECK(f.run(s, "SELECT pg_get_constraintdef(oid, true), pg_get_constraintdef(oid) FROM pg_constraint "
                   "WHERE conrelid = 'dflt'::regclass AND contype = 'c'")
              .rows == rows{{"CHECK (v >= 0)", "CHECK ((v >= 0))"}});
    REQUIRE(f.run(s, "INSERT INTO dflt (v) VALUES (1)").state.empty());
    CHECK(f.run(s, "SELECT g, i, e::text, j::text FROM dflt").rows == rows{{"y", "ab", "happy", "{1}"}});
}

TEST_CASE("a set operation's leaves keep an unknown literal for the union to type, and REFERENCES t resolves t by search_path")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // Postgres 18's answers.
    CHECK(f.run(s, "SELECT 1 UNION ALL SELECT NULL ORDER BY 1").rows == rows{{"1"}, {"<null>"}});
    CHECK(f.run(s, "SELECT pg_typeof(x)::text FROM (SELECT NULL UNION SELECT 2) s(x) LIMIT 1").rows == rows{{"integer"}});
    auto a = f.run(s, "SELECT x FROM (SELECT NULL UNION ALL SELECT 'b' UNION ALL SELECT 2.5) s(x)");
    CHECK(a.state == "42804");
    CHECK(a.detail == "UNION types text and numeric cannot be matched");
    a = f.run(s, "SELECT 1 UNION SELECT 'a'::text");
    CHECK(a.state == "42804");
    CHECK(a.detail == "UNION types integer and text cannot be matched");
    REQUIRE(f.run(s, "CREATE SCHEMA s2").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE t (id int PRIMARY KEY); INSERT INTO t VALUES (2)").state.empty());
    REQUIRE(f.run(s, "CREATE TABLE s2.t (id int PRIMARY KEY, x int REFERENCES t)").state.empty());
    CHECK(f.run(s, "INSERT INTO s2.t VALUES (1, 2)").state.empty());
    CHECK(f.run(s, "INSERT INTO s2.t VALUES (3, 1)").state == "23503");
    REQUIRE(f.run(s, "CREATE TABLE s2.u (id int PRIMARY KEY, x int REFERENCES s2.u)").state.empty());
    CHECK(f.run(s, "INSERT INTO s2.u VALUES (1, 1)").state.empty());
    CHECK(f.run(s, "INSERT INTO s2.u VALUES (2, 9)").state == "23503");
}

TEST_CASE("another session's temporary view does not hold a DROP TABLE of a table it never named")
{
    fixture f;
    db::db_session a(*f.e, "app", "app", true), b(*f.e, "app", "app", true);
    REQUIRE(f.run(a, "CREATE TEMPORARY TABLE user_tmp (id int PRIMARY KEY, name varchar(50))").state.empty());
    REQUIRE(f.run(a, "CREATE TEMPORARY VIEW user_tmp_v AS SELECT * FROM user_tmp").state.empty());
    REQUIRE(f.run(b, "CREATE TABLE new_table (col int)").state.empty());
    const auto r = f.run(b, "DROP TABLE new_table");
    CHECK_MESSAGE(r.state.empty(), r.detail);
    // A view of either kind over the table still holds it.
    REQUIRE(f.run(b, "CREATE TABLE held (col int)").state.empty());
    REQUIRE(f.run(a, "CREATE TEMPORARY VIEW held_v AS SELECT col FROM held").state.empty());
    CHECK(f.run(b, "DROP TABLE held").state == "2BP01");
}

TEST_CASE("money, macaddr, macaddr8, bit, varbit and timetz: input, output, operators, casts, typmods and order, as Postgres 18 answers")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // Postgres 18.7's answers, TimeZone UTC.
    CHECK(f.run(s, "SELECT '1234.567'::money::text, '-1234.5'::money::text, '$1,234.56'::money::text, '(12.34)'::money::text, '1.005'::money::text, '-1.005'::money::text").rows == rows{{"$1,234.57", "-$1,234.50", "$1,234.56", "-$12.34", "$1.01", "-$1.01"}});
    CHECK(f.run(s, "SELECT ('1'::money + '2.50'::money)::text, ('5'::money - '7'::money)::text, ('2'::money * 1.5)::text, (3 * '2'::money)::text, ('10'::money / 4)::text, '10'::money / '4'::money, ('10'::money / 3.0::float8)::text").rows == rows{{"$3.50", "-$2.00", "$3.00", "$6.00", "$2.50", "2.5", "$3.33"}});
    CHECK(f.run(s, "SELECT 5::money::text, 5.678::numeric::money::text, '5.5'::money::numeric, '-0.07'::money::numeric").rows == rows{{"$5.00", "$5.68", "5.50", "-0.07"}});
    CHECK(f.run(s, "SELECT sum(x)::text, min(x)::text, max(x)::text FROM (VALUES ('1'::money), ('2.5'), ('-3')) v(x)").rows == rows{{"$0.50", "-$3.00", "$2.50"}});
    CHECK(f.run(s, "SELECT ARRAY['1'::money, '2.5']::text, '{1,\"$2.50\"}'::money[] @> ARRAY['2.5'::money], ('{1,2,3}'::money[])[2:3]::text").rows == rows{{"{$1.00,$2.50}", "t", "{$2.00,$3.00}"}});
    CHECK(f.run(s, "SELECT '08:00:2b:01:02:03'::macaddr::text, '08-00-2b-01-02-03'::macaddr::text, '08002b:010203'::macaddr::text, '0800.2b01.0203'::macaddr::text, '08002b010203'::macaddr::text").rows == rows{{"08:00:2b:01:02:03", "08:00:2b:01:02:03", "08:00:2b:01:02:03", "08:00:2b:01:02:03", "08:00:2b:01:02:03"}});
    CHECK(f.run(s, "SELECT '08:00:2B:01:02:03:04:05'::macaddr8::text, '08:00:2b:01:02:03'::macaddr8::text, '0800.2b01.0203.0405'::macaddr8::text, trunc('08:00:2b:01:02:03'::macaddr)::text, '08:00:2b:ff:fe:01:02:03'::macaddr8::macaddr::text").rows == rows{{"08:00:2b:01:02:03:04:05", "08:00:2b:ff:fe:01:02:03", "08:00:2b:01:02:03:04:05", "08:00:2b:00:00:00", "08:00:2b:01:02:03"}});
    CHECK(f.run(s, "SELECT '08:00:2b:01:02:03'::macaddr < '08:00:2b:01:02:04'::macaddr, (~'08:00:2b:01:02:03'::macaddr)::text, ('ff:00:2b:01:02:03'::macaddr & '0f:0f:0f:0f:0f:0f'::macaddr)::text").rows == rows{{"t", "f7:ff:d4:fe:fd:fc", "0f:00:0b:01:02:03"}});
    CHECK(f.run(s, "SELECT 'zz'::macaddr").state == "22P02");
    CHECK(f.run(s, "SELECT '08:00:2b:01:02:03:04:05'::macaddr8::macaddr").state == "22003");
    CHECK(f.run(s, "SELECT '101'::bit::text, '101'::varbit::text, B'101'::bit(4)::text, B'10101'::bit(3)::text, x'1F'::bit(8)::text, 'x1F'::varbit::text").rows == rows{{"1", "101", "1010", "101", "00011111", "00011111"}});
    CHECK(f.run(s, "SELECT (B'101' || B'11')::text, (B'1100' & B'1010')::text, (B'1100' # B'1010')::text, (~B'1100')::text, (B'1100' << 1)::text, (B'1100' >> 2)::text").rows == rows{{"10111", "1000", "0110", "0011", "1000", "0011"}});
    CHECK(f.run(s, "SELECT length(B'10101'), 5::bit(4)::text, (-1)::bit(3)::text, B'0101'::int4, get_bit(B'0101', 1), set_bit(B'0101', 0, 1)::text, substring(B'110101' from 2 for 3)::text, position(B'01' in B'11010'), bit_count(B'1101'), octet_length(B'110101101')").rows == rows{{"5", "0101", "111", "5", "1", "1101", "101", "3", "3", "2"}});
    CHECK(f.run(s, "SELECT B'1' < B'10', B'1' < B'100000000', B'0' < B'00', B'11' > B'1', B'100000000' > B'10000000000000000000000000000000000000000000000000'").rows == rows{{"t", "t", "t", "t", "f"}});
    CHECK(f.run(s, "SELECT B'1100' & B'10'").state == "22026");
    CHECK(f.run(s, "SELECT B'12'").state == "22P02");
    CHECK(f.run(s, "SELECT '12:34:56+02'::timetz::text, '12:34:56.789-05:30'::timetz::text, '12:34:56'::timetz::text, '12:34:56+05:30:15'::timetz::text").rows == rows{{"12:34:56+02", "12:34:56.789-05:30", "12:34:56+00", "12:34:56+05:30:15"}});
    CHECK(f.run(s, "SELECT '12:00+01'::timetz = '11:00+00'::timetz, '12:00+01'::timetz < '11:00+00'::timetz, '12:00+01'::timetz::time::text, '12:00'::time::timetz::text, '2020-01-01 12:00+00'::timestamptz::timetz::text").rows == rows{{"f", "t", "12:00:00", "12:00:00+00", "12:00:00+00"}});
    CHECK(f.run(s, "SELECT ('12:00+01'::timetz + '1 hour'::interval)::text, ('23:30+01'::timetz + '1 hour'::interval)::text, ('12:00+01'::timetz - '13 hours'::interval)::text, (date '2020-01-01' + '12:00+01'::timetz)::text, pg_typeof(current_time)::text").rows == rows{{"13:00:00+01", "00:30:00+01", "23:00:00+01", "2020-01-01 11:00:00+00", "time with time zone"}});
    CHECK(f.run(s, "SELECT 'x'::timetz").state == "22007");
    REQUIRE(f.run(s, "CREATE TABLE ty (id int PRIMARY KEY, m money, a macaddr, a8 macaddr8, b bit, b3 bit(3), v varbit, v2 varbit(2), t timetz, t0 timetz(0))").state.empty());
    REQUIRE(f.run(s, "INSERT INTO ty VALUES (1, '12.5', '08:00:2b:01:02:03', '08:00:2b:01:02:03:04:05', '1', '101', '1111', '11', '12:00:00.6+01', '12:00:00.6+01')").state.empty());
    CHECK(f.run(s, "INSERT INTO ty (id, b3) VALUES (2, '10')").state == "22026");
    CHECK(f.run(s, "INSERT INTO ty (id, v2) VALUES (3, '101')").state == "22001");
    REQUIRE(f.run(s, "INSERT INTO ty (id, m, b3, t) VALUES (4, 3, B'011', '11:00+00'), (5, '-1', B'111', '13:00+02')").state.empty());
    CHECK(f.run(s, "SELECT id, m::text, a::text, a8::text, b::text, b3::text, v::text, v2::text, t::text, t0::text FROM ty ORDER BY id").rows == rows{{"1", "$12.50", "08:00:2b:01:02:03", "08:00:2b:01:02:03:04:05", "1", "101", "1111", "11", "12:00:00.6+01", "12:00:01+01"}, {"4", "$3.00", "<null>", "<null>", "<null>", "011", "<null>", "<null>", "11:00:00+00", "<null>"}, {"5", "-$1.00", "<null>", "<null>", "<null>", "111", "<null>", "<null>", "13:00:00+02", "<null>"}});
    CHECK(f.run(s, "SELECT id FROM ty WHERE b3 IS NOT NULL ORDER BY b3, id").rows == rows{{"4"}, {"1"}, {"5"}});
    CHECK(f.run(s, "SELECT id FROM ty WHERE t IS NOT NULL ORDER BY t DESC, id").rows == rows{{"1"}, {"4"}, {"5"}});
    CHECK(f.run(s, "SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = 'ty'::regclass AND attnum > 1 ORDER BY attnum").rows == rows{{"money"}, {"macaddr"}, {"macaddr8"}, {"bit(1)"}, {"bit(3)"}, {"bit varying"}, {"bit varying(2)"}, {"time with time zone"}, {"time(0) with time zone"}});
    CHECK(f.run(s, "SELECT data_type FROM information_schema.columns WHERE table_name = 'ty' AND column_name <> 'id' ORDER BY ordinal_position").rows == rows{{"money"}, {"macaddr"}, {"macaddr8"}, {"bit"}, {"bit"}, {"bit varying"}, {"bit varying"}, {"time with time zone"}, {"time with time zone"}});
}

TEST_CASE("functions in FROM: a scalar one is one row, json_to_record(set) take a column definition list, a single OUT argument names its column")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    // Postgres 18.7's answers.
    CHECK(f.run(s, "SELECT pg_typeof(d)::text FROM current_date AS d").rows == rows{{"date"}});
    CHECK(f.run(s, "SELECT * FROM lower('A')").rows == rows{{"a"}});
    CHECK(f.run(s, "SELECT x FROM lower('A') x").rows == rows{{"a"}});
    CHECK(f.run(s, "SELECT count(*), count(l) FROM lower(NULL) l").rows == rows{{"1", "0"}});
    CHECK(f.run(s, "SELECT elem.value FROM jsonb_array_elements('[1,\"a\"]') AS elem").rows == rows{{"1"}, {"\"a\""}});
    CHECK(f.run(s, "SELECT * FROM json_array_elements_text('[1,\"a\",null]') e").rows == rows{{"1"}, {"a"}, {"<null>"}});
    CHECK(f.run(s, "SELECT * FROM json_to_recordset('[{\"a\":1,\"b\":\"x\"},{\"a\":2,\"c\":true}]') AS t(a int, b text, c bool)").rows == rows{{"1", "x", "<null>"}, {"2", "<null>", "t"}});
    CHECK(f.run(s, "SELECT a, j::text, m FROM jsonb_to_record('{\"a\":\"7\",\"j\":{\"k\":[1]},\"m\":null}') AS t(a int, j jsonb, m text)").rows == rows{{"7", "{\"k\": [1]}", "<null>"}});
    CHECK(f.run(s, "SELECT * FROM json_to_recordset('[{\"a\":1}]')").state == "42601");
    CHECK(f.run(s, "SELECT * FROM lower('a') AS t(a int)").state == "42601");
    CHECK(f.run(s, "SELECT * FROM json_to_recordset('{\"a\":1}') AS t(a int)").state == "22023");
    CHECK(f.run(s, "SELECT * FROM json_to_recordset('[{\"a\":\"x\"}]') AS t(a int)").state == "22P02");
    CHECK(f.run(s, "SELECT 1259::int2::regclass::text, 1259::int8::regclass::text").rows == rows{{"pg_class", "pg_class"}});
}

TEST_CASE("an identifier past 63 bytes is cut with a NOTICE, once per name, as Postgres' scanner does")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const std::string a(70, 'a'), cut(63, 'a');
    const answer r = f.run(s, "SELECT 1 AS " + a + ", 2 AS " + a + "b");
    CHECK(r.notices == std::vector<std::string>{"identifier \"" + a + "\" will be truncated to \"" + cut + "\"",
                                                "identifier \"" + a + "b\" will be truncated to \"" + cut + "\""});
    CHECK(r.cols == std::vector<std::string>{cut, cut});
    CHECK(f.run(s, "SELECT 1 AS short").notices.empty());
}

TEST_CASE("x = ANY ($1) takes $1 as an array of x's type, of text where x is unknown, as Prisma's schema engine asks")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    const uint32_t none[1] = {0};
    // Postgres 18.7's ParameterDescription: name[] 1003, text[] 1009.
    const std::pair<const char*, uint32_t> cases[] = {
        {"SELECT 1 FROM pg_namespace WHERE nspname = ANY ($1)", 1003},
        {"SELECT 1 WHERE 'x' = ANY ($1)", 1009},
        {"SELECT 1 FROM pg_namespace WHERE oid <> ALL ($1)", 1028},
    };
    for (const auto& [sql, oid] : cases)
    {
        pg::statement_shape shape;
        pg::sql_error err;
        REQUIRE_MESSAGE(s.prepare("", sql, none, shape, err), err.message);
        REQUIRE(shape.param_types.size() == 1);
        CHECK_MESSAGE(shape.param_types[0] == oid, sql);
    }
    pg::statement_shape shape;
    pg::sql_error err;
    REQUIRE(s.prepare("ns", "SELECT nspname FROM pg_namespace WHERE nspname = ANY ($1) ORDER BY 1", none, shape, err));
    const pg::text_value params[1] = {{false, "{public,pg_catalog}"}};
    REQUIRE(s.bind("", "ns", params, err));
    answer a;
    s.execute("", 0, a);
    CHECK(a.rows == std::vector<std::vector<std::string>>{{"pg_catalog"}, {"public"}});
    // What the schema engine asks of pg_proc's rows next: NULL for an OID that is no function, as Postgres 18.7.
    CHECK(f.run(s, "SELECT pg_get_functiondef(0) IS NULL, pg_get_function_arguments(0) IS NULL, "
                   "pg_get_function_identity_arguments(0) IS NULL, pg_get_function_result(0) IS NULL")
              .rows == std::vector<std::vector<std::string>>{{"t", "t", "t", "t"}});
}

TEST_CASE("a table and a view have a row type in pg_type, typtype c, with its array; a sequence has none")
{
    using rows = std::vector<std::vector<std::string>>;
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE rt (id int PRIMARY KEY)").state.empty());
    REQUIRE(f.run(s, "CREATE VIEW rv AS SELECT 1 AS a").state.empty());
    REQUIRE(f.run(s, "CREATE SEQUENCE rs").state.empty());
    // Postgres 18.7's answers; Prisma's introspection joins pg_class WHERE reltype > 0.
    CHECK(f.run(s, "SELECT c.relname, c.reltype > 0, t.typname, t.typtype, t.typcategory, t.typrelid = c.oid, "
                   "a.typname, a.typelem = t.oid, t.typinput::text, a.typoutput::text FROM pg_class c "
                   "JOIN pg_type t ON t.oid = c.reltype JOIN pg_type a ON a.oid = t.typarray "
                   "WHERE c.relname IN ('rt', 'rv') ORDER BY 1")
              .rows == rows{{"rt", "t", "rt", "c", "C", "t", "_rt", "t", "record_in", "array_out"},
                            {"rv", "t", "rv", "c", "C", "t", "_rv", "t", "record_in", "array_out"}});
    CHECK(f.run(s, "SELECT relname, reltype FROM pg_class WHERE relname IN ('rs', 'rt_pkey') ORDER BY 1").rows ==
          rows{{"rs", "0"}, {"rt_pkey", "0"}});
}

TEST_CASE("EXPLAIN ANALYZE shows what the run did: each node's rows, loops and times, and the statement's times")
{
    // The shape is Postgres 18's: rows with two decimals, startup..total per loop, "never executed", the summary lines.
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    REQUIRE(f.run(s, "CREATE TABLE ea (id int PRIMARY KEY, x int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO ea SELECT g, g % 10 FROM generate_series(1, 100) g").state.empty());
    const auto text = [](const auto& r) {
        std::string out;
        for (const auto& row : r.rows)
            out += row.at(0) + "\n";
        return out;
    };
    const auto has = [](const std::string& t, const std::string& re) { return std::regex_search(t, std::regex(re)); };
    const std::string a = text(f.run(s, "EXPLAIN (ANALYZE, COSTS OFF) SELECT count(*) FROM ea WHERE x < 3"));
    MESSAGE(a);
    CHECK(has(a, R"(^Aggregate \(actual time=\d+\.\d{3}\.\.\d+\.\d{3} rows=1\.00 loops=1\)\n)"));
    CHECK(has(a, R"(Seq Scan on ea \(actual time=\d+\.\d{3}\.\.\d+\.\d{3} rows=30\.00 loops=1\)\n)"));
    CHECK(has(a, R"(\n        Filter: \(x < 3\)\n        Rows Removed by Filter: 70\n)"));
    CHECK(has(a, R"(\nPlanning Time: \d+\.\d{3} ms\nExecution Time: \d+\.\d{3} ms\n$)"));
    const std::string b = text(f.run(s, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) SELECT * FROM ea WHERE x = 1"));
    MESSAGE(b);
    CHECK(has(b, R"(^Seq Scan on ea \(actual rows=10\.00 loops=1\)\n)"));
    CHECK(!has(b, "Planning Time"));
    // A node never pulled says so.
    const std::string c = text(f.run(s, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) SELECT * FROM ea LIMIT 0"));
    MESSAGE(c);
    CHECK(has(c, R"(\(never executed\))"));
    // A rescanned inner counts each scan as a loop, its rows averaged over them.
    const std::string d = text(f.run(s, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) SELECT (SELECT max(b.x) FROM ea b WHERE b.id = a.id + 1) "
                                         "FROM ea a WHERE a.id <= 4"));
    MESSAGE(d);
    CHECK(has(d, R"(loops=4\))"));
    const std::string j = text(f.run(s, "EXPLAIN (ANALYZE, FORMAT JSON) SELECT * FROM ea WHERE x = 1"));
    MESSAGE(j);
    CHECK(has(j, R"("Actual Startup Time": \d+\.\d{3},)"));
    CHECK(has(j, R"("Actual Rows": 10\.00,)"));
    CHECK(has(j, R"re("Filter": "\(x = 1\)",\n      "Rows Removed by Filter": 90\n)re"));
    CHECK(has(j, R"("Planning Time": \d+\.\d{3},\n    "Triggers": \[\n    \],\n    "Execution Time": \d+\.\d{3}\n  \}\n\]\n$)"));
    CHECK(f.run(s, "EXPLAIN (TIMING) SELECT 1").state == "22023");
    CHECK(f.run(s, "EXPLAIN (ANALYZE, TIMING maybe) SELECT 1").state == "22023");
    CHECK(f.run(s, "EXPLAIN (ANALYZE, NOPE) SELECT 1").state == "42601");
    CHECK(f.run(s, "EXPLAIN (ANALYZE, BUFFERS) SELECT 1").state.empty());
    // An analyzed change is made, as Postgres makes it.
    CHECK(f.run(s, "EXPLAIN ANALYZE DELETE FROM ea WHERE id > 90").state.empty());
    CHECK(f.run(s, "SELECT count(*) FROM ea").rows == std::vector<std::vector<std::string>>{{"90"}});
}

TEST_CASE("constants decide COALESCE, CASE and a WHERE before any row is read, as Postgres' eval_const_expressions")
{
    fixture f;
    db::db_session s(*f.e, "app", "app", true);
    using rows = std::vector<std::vector<std::string>>;
    const auto answers = [&](const char* sql) {
        auto r = f.run(s, sql);
        CHECK_MESSAGE(r.state.empty(), sql);
        return r.rows;
    };
    REQUIRE(f.run(s, "CREATE TABLE cf (a int, b int)").state.empty());
    REQUIRE(f.run(s, "INSERT INTO cf VALUES (1, 2), (3, 4)").state.empty());
    // COALESCE ends at its first constant that is not NULL; what follows is not computed.
    CHECK(answers("SELECT COALESCE(3, 48 / 0 + a) FROM cf") == rows{{"3"}, {"3"}});
    CHECK(answers("SELECT COALESCE(3, NULLIF(67, -48 / 0) + max(a)) FROM cf") == rows{{"3"}});
    CHECK(answers("SELECT COALESCE(NULL, 5, a / 0) FROM cf") == rows{{"5"}, {"5"}});
    // A CASE arm whose condition is a constant false is dropped unread.
    CHECK(answers("SELECT CASE -COALESCE(24, sum(a)) WHEN 62 THEN 20 / 0 END FROM cf") == rows{{"<null>"}});
    // From the bottom up: a part that became constant is computed, its error the statement's.
    CHECK(f.run(s, "SELECT 62 / - COALESCE(- 0, 85 + count(*)) * CAST(NULL AS real) FROM cf").state == "22012");
    // A condition that can never be true reads no row.
    CHECK(answers("SELECT * FROM cf WHERE a / 0 BETWEEN a AND NULL").empty());
    CHECK(answers("SELECT * FROM cf WHERE NOT a NOT BETWEEN NULL AND a / 0").empty());
    CHECK(answers("SELECT * FROM cf WHERE a * 2000000000 BETWEEN NULL AND b").empty());
    CHECK(answers("SELECT * FROM cf WHERE a / 0 = 1 AND NULL").empty());
    // NOT IN in a WHERE is Postgres' conjuncts: the list of what reads nothing first, the rest only where it held.
    CHECK(answers("SELECT * FROM cf WHERE (b / b * a) NOT IN (b + - a / 0, - 1, - CAST(NULL AS integer))").empty());
    CHECK(answers("SELECT a FROM cf WHERE a NOT IN (b, 7) ORDER BY a") == rows{{"1"}, {"3"}});
    CHECK(answers("SELECT a FROM cf WHERE a NOT IN (b - 1, 7)").empty());
    // Inside an expression NOT IN keeps SQL's three values: NULL by the list, false by b - 1.
    CHECK(answers("SELECT a FROM cf WHERE (a NOT IN (b - 1, 7, NULL)) IS NULL").empty());
    CHECK(answers("SELECT a FROM cf WHERE (a NOT IN (b, 7, NULL)) IS NULL ORDER BY a") == rows{{"1"}, {"3"}});
    // A HAVING that is never true reads no row, as Postgres' One-Time Filter over the query.
    CHECK(answers("SELECT a FROM cf WHERE a / (b - 2) > 0 GROUP BY a HAVING NULL IS NOT NULL").empty());
    CHECK(answers("SELECT a FROM cf WHERE a / (b - 2) > 0 GROUP BY a HAVING NOT NULL BETWEEN NULL AND avg(b)").empty());
    // An aggregate that folding took out is not computed.
    CHECK(answers("SELECT COALESCE(7, count(CASE 1 WHEN a THEN 45 / 0 END)) FROM cf") == rows{{"7"}});
    CHECK(answers("SELECT CASE 2 WHEN 3 THEN avg(NULLIF(-11, 89 / 0)) END FROM cf") == rows{{"<null>"}});
    // The cheaper conjunct first, as order_qual_clauses: its NULL ends the row before the costly one overflows.
    CHECK(answers("SELECT max(a) FROM cf WHERE a * a * a * a * 2000000000 IS NOT NULL AND NOT a BETWEEN -b AND NULL") == rows{{"<null>"}});
    // A NULL that does not decide leaves the row to the rest.
    CHECK(answers("SELECT a FROM cf WHERE a > 2 OR NULL") == rows{{"3"}});
    CHECK(f.run(s, "SELECT a / 0 FROM cf WHERE a > 0 OR NULL").state == "22012");
}
