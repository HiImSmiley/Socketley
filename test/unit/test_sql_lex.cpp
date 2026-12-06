#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "shared/sql/sql_fingerprint.h"
#include "shared/sql/sql_lex.h"

namespace sql = socketley::sql;
using sql::dialect;
using sql::kind;
using sql::pin;

namespace
{

sql::statement_info pg(std::string_view text)
{
    sql::statement_info i;
    REQUIRE(sql::analyze(text, dialect::postgres, i));
    return i;
}

sql::statement_info my(std::string_view text)
{
    sql::statement_info i;
    REQUIRE(sql::analyze(text, dialect::mysql, i));
    return i;
}

bool has_table(const sql::statement_info& i, std::string_view schema, std::string_view name)
{
    for (size_t k = 0; k < i.table_count; ++k)
        if (i.tables[k].schema == schema && i.tables[k].name == name)
            return true;
    return false;
}

}   // namespace

TEST_CASE("the kind is the statement's first keyword, WITH taking the kind of the statement after its CTEs")
{
    CHECK(pg("SELECT 1").first == kind::select);
    CHECK(pg("  (SELECT 1) UNION (SELECT 2)").first == kind::select);
    CHECK(pg("insert into t values (1)").first == kind::insert);
    CHECK(pg("UPDATE t SET a = 1").first == kind::update);
    CHECK(pg("DELETE FROM t").first == kind::remove);
    CHECK(pg("CREATE TABLE t (a int)").first == kind::ddl);
    CHECK(pg("COPY t FROM STDIN").first == kind::copy);
    CHECK(pg("BEGIN").first == kind::begin);
    CHECK(my("START TRANSACTION").first == kind::begin);
    CHECK(my("START REPLICA").first == kind::other);
    CHECK(pg("COMMIT").first == kind::commit);
    CHECK(pg("END").first == kind::commit);
    CHECK(pg("ROLLBACK").first == kind::rollback);
    CHECK(pg("ROLLBACK TO SAVEPOINT a").first == kind::other);
    CHECK(pg("COMMIT PREPARED 'x'").first == kind::other);
    CHECK(pg("SET a = 1").first == kind::set);
    CHECK(pg("SHOW search_path").first == kind::show);
    CHECK(pg("LISTEN ch").first == kind::listen);
    CHECK(pg("VACUUM t").first == kind::ddl);
    CHECK(pg("EXPLAIN SELECT 1").first == kind::other);
    CHECK(pg("").first == kind::empty);
    CHECK(pg("  -- only a comment\n").first == kind::empty);
    CHECK(pg("WITH x AS (SELECT 1) SELECT * FROM x").first == kind::select);
    CHECK(pg("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x").first == kind::insert);
    CHECK(pg("WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x").first == kind::select);
    CHECK(my("REPLACE INTO t VALUES (1)").first == kind::insert);
    CHECK(my("USE app").first == kind::set);
}

TEST_CASE("a read-only candidate is one SELECT without FOR UPDATE and without DML anywhere in it")
{
    CHECK(pg("SELECT * FROM t WHERE id = 1").read_only_candidate);
    CHECK(pg("WITH x AS (SELECT 1) SELECT * FROM x").read_only_candidate);
    CHECK_FALSE(pg("SELECT * FROM t FOR UPDATE").read_only_candidate);
    CHECK(pg("SELECT * FROM t FOR UPDATE").for_update);
    CHECK(pg("SELECT * FROM t FOR NO KEY UPDATE").for_update);
    CHECK(pg("SELECT * FROM t FOR SHARE").for_update);
    CHECK(my("SELECT * FROM t LOCK IN SHARE MODE").for_update);
    CHECK_FALSE(pg("WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x").read_only_candidate);
    CHECK_FALSE(pg("SELECT 1; SELECT 2").read_only_candidate);
    CHECK_FALSE(pg("SELECT * INTO newtab FROM t").read_only_candidate);
    CHECK_FALSE(my("SELECT * FROM t INTO OUTFILE '/tmp/x'").read_only_candidate);
    CHECK_FALSE(pg("INSERT INTO t VALUES (1)").read_only_candidate);
    // Words inside strings, quoted identifiers and comments are no keywords.
    CHECK(pg("SELECT 'delete from t', \"update\" FROM t /* insert */ -- update\n").read_only_candidate);
    CHECK(pg("SELECT $$ delete $$, $tag$ update $tag$").read_only_candidate);
}

TEST_CASE("statements are counted at semicolons outside quotes, comments, dollar quotes and routine bodies")
{
    CHECK(pg("SELECT 1").statements == 1);
    CHECK(pg("SELECT 1;").statements == 1);
    CHECK(pg("SELECT 1; SELECT ';'; ;; SELECT 3").statements == 3);
    CHECK(pg("SELECT E'a\\';b'; SELECT 2").statements == 2);
    CHECK(pg("SELECT 'a'';b'").statements == 1);
    CHECK(pg("DO $$ BEGIN PERFORM 1; PERFORM 2; END $$").statements == 1);
    CHECK(pg("CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; SELECT 2; END").statements == 1);
    CHECK(pg("SELECT 1 /* ; /* nested ; */ still ; */; SELECT 2").statements == 2);
    CHECK(my("SELECT 'a\\';b'; SELECT 2").statements == 2);
    CHECK(my("SELECT 1 # ; comment\n; SELECT 2").statements == 2);
    CHECK(my("SELECT `a;b` FROM t").statements == 1);
    CHECK(my("CREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END").statements == 1);
    // In MySQL, -- begins a comment only before a space.
    CHECK(my("SELECT 1--1; SELECT 2").statements == 2);
    CHECK(pg("SELECT 1 --1; SELECT 2").statements == 1);
}

TEST_CASE("tables are named after FROM, JOIN, INTO, UPDATE, COPY and TRUNCATE, with their schema")
{
    auto i = pg("SELECT * FROM public.orders o JOIN items i ON i.o = o.id, \"Mixed Case\" m WHERE x IN (SELECT id FROM s.u)");
    CHECK(has_table(i, "public", "orders"));
    CHECK(has_table(i, "", "items"));
    CHECK(has_table(i, "", "Mixed Case"));
    CHECK(has_table(i, "s", "u"));
    CHECK(i.table_count == 4);
    i = pg("SELECT extract(year FROM ts), a IS DISTINCT FROM b FROM t, generate_series(1, 3) g");
    CHECK(has_table(i, "", "t"));
    CHECK(i.table_count == 1);
    i = pg("INSERT INTO app.t (a, b) VALUES (1, 2)");
    CHECK(has_table(i, "app", "t"));
    i = pg("UPDATE ONLY t SET a = 1 FROM u WHERE t.id = u.id");
    CHECK(has_table(i, "", "t"));
    CHECK(has_table(i, "", "u"));
    i = pg("COPY t (a) FROM STDIN");
    CHECK(has_table(i, "", "t"));
    i = pg("TRUNCATE TABLE t");
    CHECK(has_table(i, "", "t"));
    i = my("SELECT * FROM `shop`.`orders` AS o LEFT JOIN db.items ON 1 = 1");
    CHECK(has_table(i, "shop", "orders"));
    CHECK(has_table(i, "db", "items"));
    i = my("UPDATE t1, t2 SET t1.a = t2.a");
    CHECK(has_table(i, "", "t1"));
    CHECK(has_table(i, "", "t2"));
    i = my("SELECT a INTO @x FROM t");
    CHECK(has_table(i, "", "t"));
    CHECK(i.table_count == 1);
    // A table named twice is listed once; more than eight are cut at eight.
    CHECK(pg("SELECT * FROM a, a").table_count == 1);
    CHECK(pg("SELECT * FROM a, b, c, d, e, f, g, h, i, j").table_count == sql::max_tables);
}

TEST_CASE("SET, SET SESSION and RESET are carried; SET LOCAL and SET TRANSACTION are not")
{
    auto i = pg("SET search_path TO app, public");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "search_path");
    CHECK(i.sets[0].value == "app, public");
    i = pg("SET SESSION statement_timeout = '5s'");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "statement_timeout");
    CHECK(i.sets[0].value == "'5s'");
    CHECK(pg("SET LOCAL statement_timeout = 0").set_count == 0);
    CHECK(pg("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE").set_count == 0);
    i = pg("SET TIME ZONE 'UTC'");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "timezone");
    CHECK(i.sets[0].value == "'UTC'");
    i = pg("SET myapp.tenant = 42");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "myapp.tenant");
    i = pg("RESET work_mem");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].reset);
    CHECK(i.sets[0].name == "work_mem");
    i = pg("RESET ALL");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].all);
    i = pg("DISCARD ALL");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].all);
    i = pg("SET a = 1; SET b TO 2");
    REQUIRE(i.set_count == 2);
    CHECK(i.sets[1].name == "b");
    CHECK(i.sets[1].value == "2");

    i = my("SET autocommit = 0, @@session.sql_mode = 'ANSI', SESSION wait_timeout = 30");
    REQUIRE(i.set_count == 3);
    CHECK(i.sets[0].name == "autocommit");
    CHECK(i.sets[0].value == "0");
    CHECK(i.sets[1].name == "sql_mode");
    CHECK(i.sets[1].value == "'ANSI'");
    CHECK(i.sets[2].name == "wait_timeout");
    i = my("SET LOCAL x = CONCAT('a', 'b')");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].value == "CONCAT('a', 'b')");
    CHECK(my("SET GLOBAL max_connections = 10").set_count == 0);
    CHECK(my("SET @@global.max_connections = 10").set_count == 0);
    i = my("SET NAMES utf8mb4 COLLATE utf8mb4_bin");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "names");
    CHECK(i.sets[0].value == "utf8mb4 COLLATE utf8mb4_bin");
    i = my("SET CHARACTER SET latin1");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].value == "latin1");
    i = my("SET @a = 1, sql_mode = ''");
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "sql_mode");
    CHECK(i.pins == pin::user_variable);
}

TEST_CASE("pins: temp tables, session advisory locks, WITH HOLD, LOAD, SET ROLE, LISTEN, PREPARE, and MySQL's three")
{
    CHECK(pg("CREATE TEMP TABLE x (a int)").pins == pin::temp_table);
    CHECK(pg("CREATE GLOBAL TEMPORARY TABLE x (a int)").pins == pin::temp_table);
    CHECK(pg("SELECT * INTO TEMP x FROM t").pins == pin::temp_table);
    CHECK(pg("CREATE TABLE temp (a int)").pins == pin::none);
    CHECK(pg("SELECT pg_advisory_lock(1)").pins == pin::advisory_lock);
    CHECK(pg("SELECT pg_advisory_xact_lock(1)").pins == pin::none);
    CHECK(pg("SELECT pg_advisory_xact_lock(1)").has_volatile_call);
    CHECK(pg("DECLARE c CURSOR WITH HOLD FOR SELECT 1").pins == pin::with_hold);
    CHECK(pg("DECLARE c CURSOR FOR SELECT 1").pins == pin::none);
    CHECK(pg("LOAD 'auto_explain'").pins == pin::load);
    CHECK(pg("SET ROLE admin").pins == pin::set_role);
    CHECK(pg("SET SESSION AUTHORIZATION bob").pins == pin::set_role);
    CHECK(pg("SET ROLE admin").set_count == 0);
    auto i = pg("LISTEN orders");
    CHECK(i.pins == pin::listen);
    CHECK(i.listen_channel == "orders");
    i = pg("UNLISTEN *");
    CHECK(i.pins == pin::none);
    CHECK(i.listen_channel == "*");
    CHECK(pg("LISTEN \"Mixed\"").listen_channel == "Mixed");
    CHECK(pg("PREPARE p AS SELECT 1").pins == pin::prepare_sql);
    CHECK(pg("PREPARE TRANSACTION 'x'").pins == pin::none);
    CHECK(my("PREPARE s FROM 'SELECT 1'").pins == pin::prepare_sql);
    CHECK(my("LOCK TABLES t READ").pins == pin::lock_tables);
    CHECK(my("SELECT @x := 1").pins == pin::user_variable);
    CHECK(my("SELECT a INTO @x FROM t").pins == pin::user_variable);
    CHECK(my("SELECT @@version").pins == pin::none);
    CHECK(my("SELECT SQL_CALC_FOUND_ROWS * FROM t").pins == pin::found_rows);
    CHECK(my("SELECT GET_LOCK('a', 1)").pins == pin::advisory_lock);
    CHECK(my("CREATE TEMPORARY TABLE x (a int)").pins == pin::temp_table);
}

TEST_CASE("volatile calls: writing, locking, random and time functions, called with parentheses")
{
    CHECK(pg("SELECT nextval('s')").has_volatile_call);
    CHECK(pg("SELECT now()").has_volatile_call);
    CHECK(pg("SELECT CURRENT_TIMESTAMP").has_volatile_call);
    CHECK(pg("SELECT lo_import('/x')").has_volatile_call);
    CHECK_FALSE(pg("SELECT now FROM t").has_volatile_call);
    CHECK_FALSE(pg("SELECT 'now()'").has_volatile_call);
    CHECK_FALSE(pg("SELECT lower(a) FROM t").has_volatile_call);
    CHECK(my("SELECT RAND()").has_volatile_call);
    CHECK(my("SELECT LAST_INSERT_ID()").has_volatile_call);
    CHECK(my("SELECT NEXT VALUE FOR s").has_volatile_call);
}

TEST_CASE("BEGIN READ ONLY and START TRANSACTION READ ONLY are told apart from READ WRITE")
{
    CHECK(pg("BEGIN READ ONLY").begin_read_only);
    CHECK(pg("BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY").begin_read_only);
    CHECK_FALSE(pg("BEGIN READ WRITE").begin_read_only);
    CHECK(my("START TRANSACTION READ ONLY").begin_read_only);
    CHECK_FALSE(my("START TRANSACTION").begin_read_only);
}

TEST_CASE("a socketley hint and a trailing sqlcommenter comment are found")
{
    auto i = pg("/* socketley: route=replica */ SELECT 1");
    CHECK(i.hint == "route=replica");
    i = pg("SELECT 1 /*controller='index',action='show'*/");
    CHECK(i.sqlcommenter == "controller='index',action='show'");
    i = pg("SELECT 1 /*controller='index'*/ + 2");
    CHECK(i.sqlcommenter.empty());
    i = my("SELECT 1 /*traceparent='00-ab-cd-01'*/;");
    CHECK(i.sqlcommenter == "traceparent='00-ab-cd-01'");
}

TEST_CASE("normalising: literals become placeholders, words lower case, one space where one belongs")
{
    CHECK(sql::normalize("SELECT * FROM t WHERE id = 42 AND name='x'", dialect::postgres) ==
          "select * from t where id = $1 and name = $2");
    CHECK(sql::normalize("select *   from t\n where id=42 and name = 'x'", dialect::postgres) ==
          "select * from t where id = $1 and name = $2");
    CHECK(sql::normalize("SELECT a FROM t WHERE b = $1 AND c = 5", dialect::postgres) ==
          "select a from t where b = $1 and c = $2");
    CHECK(sql::normalize("SELECT a FROM t WHERE b = ? AND c = 'z'", dialect::mysql) == "select a from t where b = ? and c = ?");
    // A dot after a MySQL variable keeps its space, or the next reading takes it into the variable's name.
    CHECK(sql::normalize("SELECT @v.\nf(1), @@s.\nx", dialect::mysql) == "select @v .f(?), @@s .x");
    CHECK(sql::normalize(sql::normalize("SELECT @v.\nf(1)", dialect::mysql), dialect::mysql) == "select @v .f(?)");
    CHECK(sql::normalize("SELECT @v.f(1)", dialect::mysql) == "select @v.f (?)");
    // A list re-read from inside MySQL's /*! ... */ knows its end, so the comment's */ is no operator.
    CHECK(sql::normalize("/*!5 a IN (1, */ 2, b)", dialect::mysql) == "a in (?, ?, b)");
    // A : before a :: keeps its space, or the next reading splits the colons the other way.
    CHECK(sql::normalize("SELECT a : ::int", dialect::postgres) == "select a : ::int");
    CHECK(sql::normalize(sql::normalize("SELECT a ::: :: 1", dialect::postgres), dialect::postgres) ==
          sql::normalize("SELECT a ::: :: 1", dialect::postgres));
    CHECK(sql::normalize("SELECT x::int, f(a, 2), -3, a - 4 FROM s.t", dialect::postgres) ==
          "select x::int, f(a, $1), -$2, a - $3 from s.t");
    CHECK(sql::normalize("SELECT E'a\\'b', $q$x$q$, B'101', 1.5e-3", dialect::postgres) == "select $1, $2, $3, $4");
    CHECK(sql::normalize("SELECT _utf8mb4'x', X'ff', 0x1f, `Col`", dialect::mysql) == "select ?, ?, ?, `Col`");
    CHECK(sql::normalize("SELECT 1; SELECT 2;", dialect::postgres) == "select $1; select $2");
    CHECK(sql::normalize("SELECT /* c */ 1 -- d\n", dialect::postgres) == "select $1");
}

TEST_CASE("an IN list of literals is one placeholder and VALUES rows after the first are dropped")
{
    CHECK(sql::normalize("SELECT * FROM t WHERE id IN (1, 2, 3)", dialect::postgres) ==
          "select * from t where id in ($1)");
    CHECK(sql::normalize("SELECT * FROM t WHERE id IN (1)", dialect::postgres) ==
          sql::normalize("select * from t where id in (7, 8, 9, -10)", dialect::postgres));
    CHECK(sql::normalize("SELECT * FROM t WHERE id IN (a, 2)", dialect::postgres) ==
          "select * from t where id in (a, $1)");
    CHECK(sql::normalize("SELECT * FROM t WHERE id IN (SELECT 1)", dialect::postgres) ==
          "select * from t where id in (select $1)");
    CHECK(sql::normalize("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')", dialect::mysql) ==
          "insert into t values (?, ?)");
    CHECK(sql::normalize("INSERT INTO t VALUES (1, 'a')", dialect::mysql) == "insert into t values (?, ?)");
    CHECK(sql::normalize("INSERT INTO t VALUES (1, 'a'), (2, now())", dialect::mysql) ==
          "insert into t values (?, ?), (?, now())");
    CHECK(sql::fingerprint("SELECT * FROM t WHERE id IN (1, 2)", dialect::mysql) ==
          sql::fingerprint("select * from t where id in (5)", dialect::mysql));
    CHECK(sql::fingerprint("SELECT * FROM t WHERE id = 1", dialect::mysql) !=
          sql::fingerprint("SELECT * FROM u WHERE id = 1", dialect::mysql));
}

TEST_CASE("analyze's fingerprint is the hash of normalize's text")
{
    for (const char* q : {"SELECT * FROM t WHERE a = 1", "INSERT INTO t VALUES (1,2),(3,4)", "SET x = 'y'; SELECT 2",
                          "SELECT a IN (1,2) FROM t"})
    {
        auto i = pg(q);
        CHECK(i.fingerprint == sql::fingerprint(q, dialect::postgres));
        CHECK(i.fingerprint != 0);
    }
}

TEST_CASE("bounds: text over 1 MiB and comments nested past 64 go through unanalysed")
{
    std::string big = "SELECT '" + std::string(sql::max_lex_bytes, 'a') + "'";
    auto i = pg(big);
    CHECK(i.unanalysed);
    CHECK(i.first == kind::other);
    std::string deep = "SELECT 1 ";
    for (int k = 0; k < 70; ++k)
        deep += "/*";
    for (int k = 0; k < 70; ++k)
        deep += "*/";
    CHECK(pg(deep).unanalysed);
    // In MySQL a comment does not nest, so the same text is read.
    CHECK_FALSE(my(deep).unanalysed);
    // Unterminated quotes and comments are read to the end, never past it.
    CHECK(pg("SELECT 'abc").statements == 1);
    CHECK(pg("SELECT $x$abc").statements == 1);
    CHECK(pg("SELECT /* abc").statements == 1);
    CHECK(my("SELECT `abc").statements == 1);
    sql::statement_info x;
    CHECK_FALSE(sql::analyze(std::string("SELECT 1\0", 9), dialect::postgres, x));
}

TEST_CASE("MySQL's executable comments are read as code")
{
    auto i = my("/*!40101 SET NAMES utf8 */");
    CHECK(i.first == kind::set);
    REQUIRE(i.set_count == 1);
    CHECK(i.sets[0].name == "names");
    CHECK(i.sets[0].value == "utf8");
    CHECK(my("SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM t").read_only_candidate);
}

TEST_CASE("the analysis cache keys on the whole text, keeps its own copy, and stays within its bounds")
{
    sql::analysis_cache c(dialect::postgres, 3, 1 << 20);
    std::string q = "SELECT * FROM orders WHERE id = 1";
    const sql::analysis& a = c.of(q);
    CHECK(a.info.fingerprint == sql::fingerprint(q, dialect::postgres));
    CHECK(a.normalized == "select * from orders where id = $1");
    REQUIRE(a.info.table_count == 1);
    // The caller's buffer changes; what the cache gave keeps pointing at its own copy.
    const std::string_view table = a.info.tables[0].name;
    q.assign(q.size(), 'x');
    CHECK(table == "orders");
    CHECK(c.of("SELECT * FROM orders WHERE id = 1").info.fingerprint == a.info.fingerprint);
    CHECK(c.hits() == 1);
    // Two texts of one fingerprint are two entries: a decision never rests on the hash alone.
    c.of("SELECT * FROM orders WHERE id = 2");
    CHECK(c.size() == 2);
    c.of("SELECT 3");
    c.of("SELECT 4");
    CHECK(c.size() == 3);
    // A text over 16 KiB is analysed and never kept.
    const std::string big = "SELECT '" + std::string(20000, 'a') + "'";
    CHECK(c.of(big).info.first == kind::select);
    CHECK(c.size() == 3);
    sql::analysis_cache tiny(dialect::mysql, 100, 64);
    tiny.of("SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'");
    tiny.of("SELECT 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'");
    tiny.of("SELECT 'cccccccccccccccccccccccccccccc'");
    CHECK(tiny.size() == 1);
}

namespace
{

// The plan key and its values as "key | class:value ...".
std::string keyed(std::string_view text)
{
    sql::statement_info i;
    sql::plan_text p;
    std::string n;
    REQUIRE(sql::analyze(text, dialect::postgres, i, &n, &p));
    CHECK(n == sql::normalize(text, dialect::postgres));
    if (!p.usable)
        return "unusable";
    std::string out = p.key + " |";
    for (size_t k = 0; k < p.classes.size(); ++k)
        out += std::string(" ") + p.classes[k] + ":" + p.values[k];
    return out;
}

}   // namespace

TEST_CASE("the plan key lifts the values of expressions out, with their class, and keeps every other literal")
{
    CHECK(keyed("UPDATE pgbench_accounts SET abalance = abalance + -1234 WHERE aid = 99;") ==
          "update pgbench_accounts set abalance = abalance + $1 where aid = $2 | i:-1234 i:99");
    CHECK(keyed("SELECT abalance FROM pgbench_accounts WHERE aid = 5") ==
          "select abalance from pgbench_accounts where aid = $1 | i:5");
    CHECK(keyed("INSERT INTO h (a, b, c) VALUES (1, 2147483648, 1.5e3, 'it''s', CURRENT_TIMESTAMP)") ==
          "insert into h ( a , b , c ) values ( $1 , $2 , $3 , $4 , current_timestamp ) | i:1 l:2147483648 n:1.5e3 s:it's");
    // The minus is the number's, so the smallest int4 is one.
    CHECK(keyed("SELECT -2147483648, -2147483649, 99999999999999999999") ==
          "select $1 , $2 , $3 | i:-2147483648 l:-2147483649 n:99999999999999999999");
    // A binary minus stays an operator.
    CHECK(keyed("SELECT a - 5 FROM t") == "select a - $1 from t | i:5");
    // Typmods, typed literals, ORDER BY / GROUP BY / DISTINCT ON items, LIMIT and OFFSET stay as written.
    CHECK(keyed("SELECT x::numeric(10,2), CAST(y AS varchar(3)), DATE '2020-01-01', INTERVAL '1 day' FROM t") ==
          "select x :: numeric ( 10 , 2 ) , cast ( y as varchar ( 3 ) ) , date '2020-01-01' , interval '1 day' from t |");
    CHECK(keyed("SELECT a, count(*) FROM t WHERE b > 3 GROUP BY 1 HAVING count(*) > 2 ORDER BY 2 DESC, 1 LIMIT 10 OFFSET 5") ==
          "select a , count ( * ) from t where b > $1 group by 1 having count ( * ) > $2 order by 2 desc , 1 limit 10 offset 5 | i:3 i:2");
    CHECK(keyed("SELECT DISTINCT ON (1) a FROM t WHERE b = 'x'") == "select distinct on ( 1 ) a from t where b = $1 | s:x");
    CHECK(keyed("SELECT sum(a) OVER (PARTITION BY 1 ORDER BY b ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t") ==
          "select sum ( a ) over ( partition by 1 order by b rows between 1 preceding and current row ) from t |");
    // A CTE's body is no typmod: its values are lifted.
    CHECK(keyed("WITH c AS (SELECT * FROM t WHERE a = 1) SELECT * FROM c") ==
          "with c as ( select * from t where a = $1 ) select * from c | i:1");
    // An alias before FROM ends a type's words.
    CHECK(keyed("SELECT a AS b FROM t WHERE c IN (1, 2)") == "select a as b from t where c in ( $1 , $2 ) | i:1 i:2");
    // Strings with a prefix, dollar quotes or a backslash stay; so do numbers Postgres reads otherwise.
    CHECK(keyed("SELECT E'a\\n', $$x$$, 'a\\b', 0x1F, 1_000 FROM t") ==
          "select E'a\\n' , $$x$$ , 'a\\b' , 0x1F , 1_000 from t |");
    // Comments go, case folds, spacing is one blank.
    CHECK(keyed("select /* c */ A  FROM   T where X=1 -- end") == "select a from t where x = $1 | i:1");
    // Not one statement of no parameters of its own: no key.
    CHECK(keyed("SELECT 1; SELECT 2") == "unusable");
    CHECK(keyed("SELECT $1") == "unusable");
    CHECK(keyed("SELECT 'a'\n'b'") == "unusable");
    sql::statement_info i;
    sql::plan_text p;
    REQUIRE(sql::analyze("SELECT 1", dialect::mysql, i, nullptr, &p));
    CHECK(!p.usable);
}
