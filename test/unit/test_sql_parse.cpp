#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <vector>

#include "shared/sql/sql_parse.h"

namespace ast = socketley::sql::ast;
using ast::stmt_kind;

namespace
{

std::vector<ast::statement_ptr> ok(std::string_view text)
{
    std::vector<ast::statement_ptr> out;
    ast::parse_error e;
    INFO(std::string(text));
    const bool parsed = ast::parse(text, out, e);
    INFO(e.message << " at " << e.position);
    REQUIRE(parsed);
    return out;
}

ast::parse_error bad(std::string_view text)
{
    std::vector<ast::statement_ptr> out;
    ast::parse_error e;
    INFO(std::string(text));
    REQUIRE_FALSE(ast::parse(text, out, e));
    CHECK(out.empty());
    return e;
}

std::string sql(std::string_view text)
{
    auto v = ok(text);
    REQUIRE(v.size() == 1);
    return ast::to_sql(*v[0]);
}

const ast::select_stmt& select_of(const ast::statement_ptr& s)
{
    REQUIRE(s->kind == stmt_kind::select);
    return *static_cast<const ast::select_statement&>(*s).select;
}

// The first target of SELECT <e>, written back.
std::string expr(std::string_view e)
{
    auto v = ok("SELECT " + std::string(e));
    return ast::to_sql(*select_of(v[0]).targets[0].value);
}

template <class T>
const T& as(const ast::statement_ptr& p, stmt_kind k)
{
    REQUIRE(p->kind == k);
    return static_cast<const T&>(*p);
}

template <class T>
const T& as(const ast::expr& e, ast::expr_kind k)
{
    REQUIRE(e.kind == k);
    return static_cast<const T&>(e);
}

const ast::constant& constant_of(std::string_view e)
{
    static std::vector<ast::statement_ptr> keep;
    keep = ok("SELECT " + std::string(e));
    return as<ast::constant>(*select_of(keep[0]).targets[0].value, ast::expr_kind::constant);
}

void error_is(std::string_view text, std::string_view message, uint32_t position, std::string_view state = "42601")
{
    const ast::parse_error e = bad(text);
    CHECK(e.message == message);
    CHECK(e.position == position);
    CHECK(e.sqlstate == state);
}

}   // namespace

TEST_CASE("operators bind as Postgres binds them")
{
    CHECK(expr("1 + 2 * 3") == "(1 + (2 * 3))");
    CHECK(expr("1 * 2 + 3") == "((1 * 2) + 3)");
    CHECK(expr("2 ^ 3 ^ 2") == "((2 ^ 3) ^ 2)");
    CHECK(expr("-2 ^ 2") == "((-2) ^ 2)");
    CHECK(expr("- x ^ 2") == "((- x) ^ 2)");
    CHECK(expr("-x::int") == "(- CAST(x AS pg_catalog.int4))");
    CHECK(expr("a OR b AND c") == "(a OR (b AND c))");
    CHECK(expr("a AND b AND c OR d") == "((a AND b AND c) OR d)");
    CHECK(expr("NOT a = b") == "(NOT (a = b))");
    CHECK(expr("NOT a AND b") == "((NOT a) AND b)");
    CHECK(expr("a = b IS NULL") == "((a = b) IS NULL)");
    CHECK(expr("a || b = c") == "((a || b) = c)");
    CHECK(expr("a + b || c") == "((a + b) || c)");
    CHECK(expr("a || b + c") == "(a || (b + c))");
    CHECK(expr("~ a + b") == "(~ (a + b))");
    CHECK(expr("a LIKE b || c ESCAPE '!'") == "(a LIKE (b || c) ESCAPE '!')");
    CHECK(expr("a NOT ILIKE b") == "(a NOT ILIKE b)");
    CHECK(expr("a SIMILAR TO 'x%'") == "(a SIMILAR TO 'x%')");
    CHECK(expr("a BETWEEN 1 AND 2 AND c") == "((a BETWEEN 1 AND 2) AND c)");
    CHECK(expr("a NOT BETWEEN SYMMETRIC b + 1 AND c") == "(a NOT BETWEEN SYMMETRIC (b + 1) AND c)");
    CHECK(expr("a AT TIME ZONE 'utc' + b") == "((a AT TIME ZONE 'utc') + b)");
    CHECK(expr("a COLLATE \"C\" < b") == "((a COLLATE \"C\") < b)");
    CHECK(expr("x::int[] = y") == "(CAST(x AS pg_catalog.int4[]) = y)");
    CHECK(expr("a=-1") == "(a = (-1))");
    CHECK(expr("a!=b") == "(a <> b)");
    CHECK(expr("a @> b AND c") == "((a @> b) AND c)");
    CHECK(expr("a OPERATOR(pg_catalog.+) b") == "(a OPERATOR(pg_catalog.+) b)");
    CHECK(expr("a IS NOT DISTINCT FROM b") == "(a IS NOT DISTINCT FROM b)");
    CHECK(expr("a ISNULL") == "(a IS NULL)");
    CHECK(expr("a IS NOT TRUE") == "(a IS NOT TRUE)");
    // A chain is written as one subscripting, [n] as [1:n] beside a slice: parentheses would make it two.
    CHECK(expr("a[1:2][3]") == "(a)[1:2][1:3]");
    CHECK(expr("a[1][2]") == "(a)[1][2]");
    CHECK(expr("a[:2][2:]") == "(a)[:2][2:]");
    CHECK(expr("(a).b") == "(a).b");
    CHECK(expr("a.b.c") == "a.b.c");
    CHECK(expr("t.*") == "t.*");
    // Comparisons, IS and LIKE do not chain.
    error_is("SELECT 1 < 2 < 3", "syntax error at or near \"<\"", 14);
    error_is("SELECT a = b = c FROM t", "syntax error at or near \"=\"", 14);
}

TEST_CASE("subqueries, lists and the special forms")
{
    CHECK(expr("a IN (1, 2)") == "(a IN (1, 2))");
    CHECK(expr("a NOT IN (SELECT b FROM t)") == "(a NOT IN (SELECT b FROM t))");
    CHECK(expr("a IN ((SELECT b FROM t))") == "(a IN (SELECT b FROM t))");
    CHECK(expr("a = ANY (SELECT b FROM t)") == "(a IN (SELECT b FROM t))");
    CHECK(expr("a < ALL (SELECT b FROM t)") == "(a < ALL (SELECT b FROM t))");
    CHECK(expr("a = ANY (arr)") == "(a = ANY (arr))");
    CHECK(expr("a LIKE ANY (arr)") == "(a ~~ ANY (arr))");
    CHECK(expr("EXISTS (SELECT 1)") == "EXISTS (SELECT 1)");
    CHECK(expr("(SELECT 1) + 1") == "((SELECT 1) + 1)");
    CHECK(expr("((SELECT 1) UNION (SELECT 2))") == "((SELECT 1) UNION (SELECT 2))");
    CHECK(expr("ARRAY[[1, 2], [3, 4]]") == "ARRAY[[1, 2], [3, 4]]");
    CHECK(expr("ARRAY(SELECT 1)") == "ARRAY(SELECT 1)");
    CHECK(expr("ROW(1, 'a')") == "ROW(1, 'a')");
    CHECK(expr("(1, 2)") == "(1, 2)");
    CHECK(expr("CASE WHEN a THEN 1 WHEN b THEN 2 ELSE 3 END") == "CASE WHEN a THEN 1 WHEN b THEN 2 ELSE 3 END");
    CHECK(expr("CASE x WHEN 1 THEN 'a' END") == "CASE x WHEN 1 THEN 'a' END");
    CHECK(expr("CAST(a AS varchar(10))") == "CAST(a AS pg_catalog.varchar(10))");
    CHECK(expr("a::timestamp(3) with time zone") == "CAST(a AS pg_catalog.timestamptz(3))");
    CHECK(expr("a::double precision") == "CAST(a AS pg_catalog.float8)");
    CHECK(expr("a::character varying") == "CAST(a AS pg_catalog.varchar)");
    CHECK(expr("a::float(10)") == "CAST(a AS pg_catalog.float4)");
    CHECK(expr("a::interval day to second(3)") == "CAST(a AS interval day to second(3))");
    CHECK(expr("DATE '2020-01-01'") == "CAST('2020-01-01' AS date)");
    CHECK(expr("interval '1' day") == "CAST('1' AS interval day)");
    CHECK(expr("timestamp with time zone 'now'") == "CAST('now' AS pg_catalog.timestamptz)");
    CHECK(expr("numeric(10, 2) '1.5'") == "CAST('1.5' AS pg_catalog.numeric(10, 2))");
    CHECK(expr("N'x'") == "CAST('x' AS pg_catalog.bpchar)");
    CHECK(expr("EXTRACT(year FROM d)") == "pg_catalog.extract('year', d)");
    CHECK(expr("POSITION('b' IN s)") == "pg_catalog.position(s, 'b')");
    CHECK(expr("SUBSTRING(s FROM 2 FOR 3)") == "pg_catalog.substring(s, 2, 3)");
    CHECK(expr("SUBSTRING(s FOR 3)") == "pg_catalog.substring(s, 1, 3)");
    CHECK(expr("substring(s, 2)") == "substring(s, 2)");
    CHECK(expr("TRIM(LEADING 'x' FROM s)") == "pg_catalog.ltrim(s, 'x')");
    CHECK(expr("TRIM(s)") == "pg_catalog.btrim(s)");
    CHECK(expr("OVERLAY(s PLACING 'x' FROM 2)") == "pg_catalog.overlay(s, 'x', 2)");
    CHECK(expr("COALESCE(a, b, 0)") == "coalesce(a, b, 0)");
    CHECK(expr("NULLIF(a, b)") == "nullif(a, b)");
    CHECK(expr("GREATEST(a, b)") == "greatest(a, b)");
    CHECK(expr("CURRENT_TIMESTAMP(3)") == "current_timestamp(3)");
    CHECK(expr("current_date") == "current_date");
    CHECK(expr("current_schema") == "current_schema");
    CHECK(expr("s IS NFC NORMALIZED") == "pg_catalog.is_normalized(s, 'nfc')");
    CHECK(expr("count(*)") == "count(*)");
    CHECK(expr("count(DISTINCT a)") == "count(DISTINCT a)");
    CHECK(expr("string_agg(a, ',' ORDER BY b DESC NULLS LAST)") == "string_agg(a, ',' ORDER BY b DESC NULLS LAST)");
    CHECK(expr("percentile_cont(0.5) WITHIN GROUP (ORDER BY x)") == "percentile_cont(0.5) WITHIN GROUP (ORDER BY x)");
    CHECK(expr("count(*) FILTER (WHERE a > 1)") == "count(*) FILTER (WHERE (a > 1))");
    CHECK(expr("f(a => 1, b := 2)") == "f(a => 1, b => 2)");
    CHECK(expr("f(VARIADIC arr)") == "f(VARIADIC arr)");
    CHECK(expr("row_number() OVER (PARTITION BY a ORDER BY b ROWS BETWEEN 1 PRECEDING AND CURRENT ROW EXCLUDE TIES)") ==
          "row_number() OVER (PARTITION BY a ORDER BY b ROWS BETWEEN 1 PRECEDING AND CURRENT ROW EXCLUDE TIES)");
    CHECK(expr("sum(x) OVER w") == "sum(x) OVER w");
    CHECK(expr("$1 + $2") == "($1 + $2)");
    error_is("SELECT f(a => 1, 2)", "positional argument cannot follow named argument", 18);
}

TEST_CASE("literals are decoded as Postgres decodes them")
{
    CHECK(constant_of("'it''s'").value == "it's");
    CHECK(constant_of("E'a\\nb\\x41\\101\\u00e4\\U0001F600'").value == "a\nbAA\xc3\xa4\xf0\x9f\x98\x80");
    CHECK(constant_of("E'\\uD83D\\uDE00'").value == "\xf0\x9f\x98\x80");
    CHECK(constant_of("'a\\nb'").value == "a\\nb");
    CHECK(constant_of("U&'d\\0061t\\+000061'").value == "data");
    CHECK(constant_of("U&'d!0061t' UESCAPE '!'").value == "dat");
    CHECK(constant_of("$$it's$$").value == "it's");
    CHECK(constant_of("$fn$a $$ b$fn$").value == "a $$ b");
    CHECK(constant_of("'foo'\n  -- a comment\n 'bar'").value == "foobar");
    CHECK(constant_of("B'0101'").value == "b0101");
    CHECK(constant_of("X'1F'").t == ast::constant::type::bit_string);
    CHECK(constant_of("0x1F").value == "31");
    CHECK(constant_of("0o17").value == "15");
    CHECK(constant_of("0b101").value == "5");
    CHECK(constant_of("0xFFFFFFFFFFFFFFFFFF").value == "4722366482869645213695");
    CHECK(constant_of("1_000_000").value == "1000000");
    CHECK(constant_of("1.5e3").t == ast::constant::type::numeric);
    CHECK(constant_of(".5").value == ".5");
    CHECK(constant_of("42").t == ast::constant::type::integer);
    CHECK(constant_of("-42").value == "-42");
    CHECK(constant_of("TRUE").t == ast::constant::type::boolean);
    // 'a' 'b' on one line are two tokens, which no rule takes.
    error_is("SELECT 'a' 'b'", "syntax error at or near \"'b'\"", 12);
}

TEST_CASE("names fold, quoted ones keep their case")
{
    auto v = ok("SELECT Foo, \"Foo\", \"a\"\"b\", U&\"\\0041\" FROM Sch.\"Tab\"");
    const auto& s = select_of(v[0]);
    CHECK(static_cast<const ast::column_ref&>(*s.targets[0].value).fields[0] == "foo");
    CHECK(static_cast<const ast::column_ref&>(*s.targets[1].value).fields[0] == "Foo");
    CHECK(static_cast<const ast::column_ref&>(*s.targets[2].value).fields[0] == "a\"b");
    CHECK(static_cast<const ast::column_ref&>(*s.targets[3].value).fields[0] == "A");
    const auto& t = static_cast<const ast::table_ref&>(*s.from[0]);
    CHECK(t.name.parts == std::vector<std::string>{"sch", "Tab"});
    // Longer than 63 bytes is cut at 63.
    const std::string longer(70, 'x');
    auto w = ok("SELECT " + longer);
    CHECK(static_cast<const ast::column_ref&>(*select_of(w[0]).targets[0].value).fields[0] == std::string(63, 'x'));
    // A keyword stands as a name where its class allows it.
    CHECK(sql("SELECT position, \"select\" FROM t AS \"from\"") == "SELECT \"position\", \"select\" FROM t AS \"from\"");
    CHECK(sql("SELECT 1 is, 2 rows, 3 and") == "SELECT 1 AS is, 2 AS rows, 3 AS and");
}

TEST_CASE("SELECT in full")
{
    auto v = ok("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 10) "
                "SELECT DISTINCT ON (a) a, count(*) AS c FROM t LEFT JOIN u USING (id) NATURAL JOIN w "
                "WHERE a > $1 GROUP BY ROLLUP (a, b), () HAVING count(*) > 1 WINDOW w AS (ORDER BY a) "
                "ORDER BY a DESC NULLS FIRST LIMIT 10 OFFSET 5 FOR UPDATE OF t SKIP LOCKED");
    const auto& s = select_of(v[0]);
    REQUIRE(s.with);
    CHECK(s.with->recursive);
    CHECK(s.with->ctes[0].columns == std::vector<std::string>{"n"});
    CHECK(s.dist == ast::select_stmt::distinct::on);
    CHECK(s.targets[1].alias == "c");
    const auto& j = static_cast<const ast::join_ref&>(*s.from[0]);
    CHECK(j.natural);
    const auto& inner = static_cast<const ast::join_ref&>(*j.left);
    CHECK(inner.t == ast::join_ref::type::left);
    CHECK(inner.using_cols == std::vector<std::string>{"id"});
    CHECK(s.group_by[0].t == ast::grouping::type::rollup);
    CHECK(s.group_by[1].t == ast::grouping::type::empty);
    CHECK(s.windows[0].name == "w");
    CHECK(s.order_by[0].n == ast::sort_by::nulls::first);
    CHECK(s.locks[0].w == ast::locking::wait::skip_locked);

    // INTERSECT binds tighter than UNION, both to the left.
    const auto keep = ok("SELECT 1 UNION SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4");
    const auto& u = select_of(keep[0]);
    CHECK(sql("SELECT 1 UNION SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4") ==
          "((SELECT 1) UNION ((SELECT 2) INTERSECT (SELECT 3))) EXCEPT (SELECT 4)");
    CHECK(u.op == ast::select_stmt::set_op::except);

    // a JOIN b JOIN c ON x ON y nests the second join to the right.
    CHECK(sql("SELECT * FROM a JOIN b JOIN c ON x ON y") == "SELECT * FROM (a JOIN (b JOIN c ON x) ON y)");
    CHECK(sql("SELECT * FROM a, LATERAL (SELECT 1) s(x), generate_series(1, 3) WITH ORDINALITY AS g(v, n)") ==
          "SELECT * FROM a, LATERAL (SELECT 1) AS s (x), generate_series(1, 3) WITH ORDINALITY AS g (v, n)");
    CHECK(sql("SELECT * FROM json_to_record(j) AS r(a int, b text)") ==
          "SELECT * FROM json_to_record(j) AS r (a pg_catalog.int4, b text)");
    CHECK(sql("SELECT * FROM ((SELECT 1) UNION (SELECT 2)) s") == "SELECT * FROM ((SELECT 1) UNION (SELECT 2)) AS s");
    CHECK(sql("SELECT * FROM ONLY t TABLESAMPLE bernoulli (10) REPEATABLE (1)") ==
          "SELECT * FROM ONLY t TABLESAMPLE bernoulli(10) REPEATABLE (1)");
    CHECK(sql("TABLE t") == "SELECT * FROM t");
    CHECK(sql("VALUES (1, 'a'), (2, 'b') ORDER BY 1") == "VALUES (1, 'a'), (2, 'b') ORDER BY 1");
    CHECK(sql("SELECT 1 FETCH FIRST 3 ROWS ONLY") == "SELECT 1 LIMIT 3");
    CHECK(sql("SELECT a FROM t ORDER BY a FETCH NEXT ROW WITH TIES") == "SELECT a FROM t ORDER BY a FETCH FIRST 1 ROWS WITH TIES");
    CHECK(sql("SELECT 1 LIMIT ALL") == "SELECT 1 LIMIT ALL");
    CHECK(sql("SELECT a INTO TEMP x FROM t") == "SELECT a INTO TEMPORARY TABLE x FROM t");
    CHECK(sql("SELECT FROM t") == "SELECT FROM t");
    CHECK(sql("SELECT * FROM t GROUP BY GROUPING SETS ((a, b), a, ())") ==
          "SELECT * FROM t GROUP BY GROUPING SETS ((a, b), a, ())");
    CHECK(sql("SELECT * FROM t FOR NO KEY UPDATE NOWAIT FOR KEY SHARE") ==
          "SELECT * FROM t FOR NO KEY UPDATE NOWAIT FOR KEY SHARE");

    error_is("SELECT 1 LIMIT 1, 2", "LIMIT #,# syntax is not supported", 10);
    error_is("(SELECT 1 ORDER BY 1) ORDER BY 1", "multiple ORDER BY clauses not allowed", 32);
    error_is("VALUES (1), (1, 2)", "VALUES lists must all be the same length", 14);
    error_is("SELECT 1 FETCH FIRST 1 ROW WITH TIES", "WITH TIES cannot be specified without ORDER BY clause", 28);
    error_is("SELECT * FROM (SELECT 1 INTO x) s", "SELECT ... INTO is not allowed here", 30);
    error_is("SELECT 1 FROM t JOIN u", "syntax error at end of input", 23);
}

TEST_CASE("INSERT, UPDATE, DELETE, COPY")
{
    auto v = ok("INSERT INTO s.t AS x (a, b[1], c.f) OVERRIDING SYSTEM VALUE VALUES (1, DEFAULT, $1), (2, 3, 4) "
                "ON CONFLICT (a, lower(b) text_pattern_ops) WHERE a > 0 DO UPDATE SET b = excluded.b, (c, d) = ROW(1, 2) "
                "WHERE x.a <> 1 RETURNING *, a AS b");
    const auto& i = as<ast::insert_statement>(v[0], stmt_kind::insert);
    CHECK(i.table.parts == std::vector<std::string>{"s", "t"});
    CHECK(i.alias == "x");
    CHECK(i.columns == std::vector<std::string>{"a", "b", "c"});
    CHECK(i.over == ast::insert_statement::overriding::system);
    CHECK(i.source->values.size() == 2);
    CHECK(i.source->values[0][1]->kind == ast::expr_kind::default_);
    REQUIRE(i.conflict);
    CHECK(i.conflict->target.size() == 2);
    CHECK(i.conflict->target[1].opclass.parts == std::vector<std::string>{"text_pattern_ops"});
    CHECK(i.conflict->do_update);
    CHECK(i.conflict->set[1].columns.size() == 2);
    CHECK(i.returning.targets.size() == 2);

    CHECK(sql("INSERT INTO t DEFAULT VALUES") == "INSERT INTO t DEFAULT VALUES");
    CHECK(sql("INSERT INTO t SELECT * FROM u ON CONFLICT DO NOTHING") == "INSERT INTO t SELECT * FROM u ON CONFLICT DO NOTHING");
    CHECK(sql("INSERT INTO t VALUES (1) ON CONFLICT (a) DO SELECT FOR NO KEY UPDATE WHERE excluded.b > 1 RETURNING a") ==
          "INSERT INTO t VALUES (1) ON CONFLICT (a) DO SELECT FOR NO KEY UPDATE WHERE (excluded.b > 1) RETURNING a");
    CHECK(sql("INSERT INTO t VALUES (1) ON CONFLICT (a) DO SELECT RETURNING *") ==
          "INSERT INTO t VALUES (1) ON CONFLICT (a) DO SELECT RETURNING *");
    CHECK(sql("INSERT INTO t (SELECT 1)") == "INSERT INTO t SELECT 1");
    CHECK(sql("INSERT INTO t VALUES (1) ON CONFLICT ON CONSTRAINT t_pkey DO NOTHING") ==
          "INSERT INTO t VALUES (1) ON CONFLICT ON CONSTRAINT t_pkey DO NOTHING");
    CHECK(sql("WITH d AS (DELETE FROM t RETURNING *) INSERT INTO u SELECT * FROM d") ==
          "WITH d AS (DELETE FROM t RETURNING *) INSERT INTO u SELECT * FROM d");
    CHECK(sql("INSERT INTO t DEFAULT VALUES RETURNING WITH (OLD AS o, NEW AS n) n.a") ==
          "INSERT INTO t DEFAULT VALUES RETURNING WITH (OLD AS o, NEW AS n) n.a");

    CHECK(sql("UPDATE ONLY t x SET a = a + 1, b = DEFAULT FROM u WHERE u.id = x.id RETURNING x.*") ==
          "UPDATE ONLY t AS x SET a = (a + 1), b = DEFAULT FROM u WHERE (u.id = x.id) RETURNING x.*");
    CHECK(sql("UPDATE t SET (a, b) = (SELECT 1, 2) WHERE CURRENT OF c") ==
          "UPDATE t SET (a, b) = (SELECT 1, 2) WHERE CURRENT OF c");
    // SET after the table is the keyword, not an alias.
    const auto upd = ok("UPDATE t SET set = 1");
    CHECK(as<ast::update_statement>(upd[0], stmt_kind::update).alias.empty());

    CHECK(sql("DELETE FROM t AS x USING u WHERE x.id = u.id RETURNING x.id") ==
          "DELETE FROM t AS x USING u WHERE (x.id = u.id) RETURNING x.id");

    CHECK(sql("COPY t (a, b) FROM STDIN WITH (FORMAT csv, HEADER, NULL '', FORCE_NOT_NULL (a))") ==
          "COPY t (a, b) FROM STDIN (format csv, header, null '', force_not_null (a))");
    CHECK(sql("COPY t TO '/tmp/x' CSV HEADER DELIMITER ';'") ==
          "COPY t TO '/tmp/x' (format csv, header, delimiter ';')");
    CHECK(sql("COPY (SELECT * FROM t) TO STDOUT BINARY") == "COPY (SELECT * FROM t) TO STDOUT (format binary)");
    CHECK(sql("COPY t FROM PROGRAM 'zcat x.gz' WHERE a > 1") == "COPY t FROM PROGRAM 'zcat x.gz' WHERE (a > 1)");

    error_is("INSERT INTO t VALUES (1", "syntax error at end of input", 24);
    error_is("UPDATE t SET a = 1 WHERE", "syntax error at end of input", 25);
    error_is("DELETE t", "syntax error at or near \"t\"", 8);
}

TEST_CASE("CREATE TABLE with its columns and constraints")
{
    auto v = ok("CREATE UNLOGGED TABLE IF NOT EXISTS s.t ("
                "id bigint GENERATED BY DEFAULT AS IDENTITY (START WITH 10 INCREMENT BY 5) PRIMARY KEY,"
                "code varchar(20) COLLATE \"C\" NOT NULL UNIQUE NULLS NOT DISTINCT,"
                "price numeric(10, 2) DEFAULT 0 CHECK (price >= 0),"
                "total numeric GENERATED ALWAYS AS (price * 2) STORED,"
                "parent int REFERENCES s.t (id) MATCH FULL ON DELETE SET NULL (parent) ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED,"
                "tags text[] DEFAULT '{}' NOT NULL,"
                "at timestamptz DEFAULT now(),"
                "CONSTRAINT t_code UNIQUE (code, price) INCLUDE (id) WITH (fillfactor = 70),"
                "FOREIGN KEY (parent, code) REFERENCES u (a, b) NOT VALID,"
                "CHECK (price < 1000) NO INHERIT,"
                "LIKE base INCLUDING ALL EXCLUDING INDEXES"
                ") PARTITION BY RANGE (at) WITH (autovacuum_enabled = false) TABLESPACE fast");
    const auto& t = as<ast::create_table_statement>(v[0], stmt_kind::create_table);
    CHECK(t.p == ast::create_table_statement::persistence::unlogged);
    CHECK(t.if_not_exists);
    REQUIRE(t.columns.size() == 7);
    CHECK(t.columns[0].type.name.parts == std::vector<std::string>{"pg_catalog", "int8"});
    CHECK(t.columns[0].constraints[0].t == ast::constraint::type::identity);
    CHECK_FALSE(t.columns[0].constraints[0].always);
    CHECK(t.columns[0].constraints[0].identity.items.size() == 2);
    CHECK(t.columns[1].constraints[0].t == ast::constraint::type::collate);
    CHECK(t.columns[1].constraints[2].nulls_not_distinct);
    CHECK(t.columns[2].type.mods.size() == 2);
    CHECK(t.columns[3].constraints[0].t == ast::constraint::type::generated);
    const auto& fk = t.columns[4].constraints[0];
    CHECK(fk.t == ast::constraint::type::foreign_key);
    CHECK(fk.m == ast::constraint::match::full);
    CHECK(fk.on_delete == ast::constraint::action::set_null);
    CHECK(fk.on_delete_columns == std::vector<std::string>{"parent"});
    CHECK(fk.on_update == ast::constraint::action::cascade);
    CHECK(fk.deferrable);
    CHECK(fk.initially_deferred);
    CHECK(t.columns[5].type.array_dims == 1);
    REQUIRE(t.constraints.size() == 3);
    CHECK(t.constraints[0].name == "t_code");
    CHECK(t.constraints[0].include == std::vector<std::string>{"id"});
    CHECK(t.constraints[1].not_valid);
    CHECK(t.constraints[2].no_inherit);
    CHECK(t.like[0].second == "including all excluding indexes");
    CHECK(t.partition_by == "RANGE (at)");
    CHECK(t.tablespace == "fast");

    CHECK(sql("CREATE TEMP TABLE x (a serial, b bigserial) ON COMMIT DROP") ==
          "CREATE TEMPORARY TABLE x (a serial, b bigserial) ON COMMIT DROP");
    CHECK(sql("CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (MINVALUE) TO (10)") ==
          "CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (MINVALUE) TO (10)");
    CHECK(sql("CREATE TABLE x (a, b) AS SELECT 1, 2 WITH NO DATA") == "CREATE TABLE x (a, b) AS SELECT 1, 2 WITH NO DATA");
    CHECK(sql("CREATE TABLE x () INHERITS (y)") == "CREATE TABLE x () INHERITS (y)");

    error_is("CREATE TABLE t (a int,)", "syntax error at or near \")\"", 23);
    error_is("CREATE TABLE t (a int REFERENCES)", "syntax error at or near \")\"", 33);
    error_is("CREATE TABLE t (a int NOT DEFERRABLE)", "misplaced NOT DEFERRABLE clause", 23);
}

TEST_CASE("indexes, sequences, views, schemas, ALTER, DROP")
{
    CHECK(sql("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON ONLY t USING btree (a DESC NULLS LAST, lower(b) "
              "varchar_pattern_ops, (a + b)) INCLUDE (c) NULLS NOT DISTINCT WITH (fillfactor = 80) WHERE a > 0") ==
          "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON ONLY t USING btree (a DESC NULLS LAST, lower(b) "
          "varchar_pattern_ops, ((a + b))) INCLUDE (c) NULLS NOT DISTINCT WITH (fillfactor = 80) WHERE (a > 0)");
    CHECK(sql("CREATE INDEX ON t (a)") == "CREATE INDEX ON t (a)");
    CHECK(sql("CREATE SEQUENCE IF NOT EXISTS s AS bigint INCREMENT 2 MINVALUE -10 NO MAXVALUE START 1 CACHE 5 CYCLE OWNED BY t.a") ==
          "CREATE SEQUENCE IF NOT EXISTS s AS pg_catalog.int8 INCREMENT BY 2 MINVALUE -10 NO MAXVALUE START WITH 1 CACHE 5 CYCLE OWNED BY t.a");
    CHECK(sql("ALTER SEQUENCE s RESTART WITH 5 NO CYCLE") == "ALTER SEQUENCE s RESTART WITH 5 NO CYCLE");
    CHECK(sql("CREATE OR REPLACE TEMP VIEW v (a) WITH (security_barrier) AS SELECT 1 WITH CASCADED CHECK OPTION") ==
          "CREATE OR REPLACE TEMPORARY VIEW v (a) WITH (security_barrier) AS SELECT 1 WITH CASCADED CHECK OPTION");
    CHECK(sql("CREATE MATERIALIZED VIEW IF NOT EXISTS m AS SELECT 1 WITH NO DATA") ==
          "CREATE MATERIALIZED VIEW IF NOT EXISTS m AS SELECT 1 WITH NO DATA");
    // makeRecursiveViewSelect: the view's query is WITH RECURSIVE over its own name.
    CHECK(sql("CREATE RECURSIVE VIEW v (n) AS VALUES (1)") ==
          "CREATE VIEW v (n) AS WITH RECURSIVE v(n) AS (VALUES (1)) SELECT n FROM v");
    CHECK(sql("REFRESH MATERIALIZED VIEW CONCURRENTLY s.m WITH NO DATA") ==
          "REFRESH MATERIALIZED VIEW CONCURRENTLY s.m WITH NO DATA");
    CHECK(sql("refresh materialized view m with data") == "REFRESH MATERIALIZED VIEW m");
    CHECK(sql("CREATE SCHEMA IF NOT EXISTS s AUTHORIZATION bob") == "CREATE SCHEMA IF NOT EXISTS s AUTHORIZATION bob");
    CHECK(sql("CREATE SCHEMA s CREATE TABLE t (a int) CREATE VIEW v AS SELECT 1") ==
          "CREATE SCHEMA s CREATE TABLE t (a pg_catalog.int4) CREATE VIEW v AS SELECT 1");
    CHECK(sql("CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\" WITH SCHEMA public CASCADE") ==
          "CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\" SCHEMA public CASCADE");

    auto v = ok("ALTER TABLE IF EXISTS ONLY t ADD COLUMN IF NOT EXISTS c int NOT NULL DEFAULT 0, DROP COLUMN d CASCADE, "
                "ALTER COLUMN e SET DATA TYPE bigint USING e::bigint, ALTER e SET DEFAULT 1, ALTER e DROP NOT NULL, "
                "ADD CONSTRAINT k FOREIGN KEY (c) REFERENCES u DEFERRABLE, DROP CONSTRAINT IF EXISTS z, "
                "ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY, VALIDATE CONSTRAINT k, ENABLE ROW LEVEL SECURITY");
    const auto& a = as<ast::alter_table_statement>(v[0], stmt_kind::alter_table);
    using T = ast::alter_table_cmd::type;
    REQUIRE(a.cmds.size() == 10);
    CHECK(a.if_exists);
    CHECK(a.only);
    CHECK(a.cmds[0].t == T::add_column);
    CHECK(a.cmds[0].if_not_exists);
    CHECK(a.cmds[1].t == T::drop_column);
    CHECK(a.cmds[1].cascade);
    CHECK(a.cmds[2].t == T::alter_type);
    CHECK(a.cmds[2].e);
    CHECK(a.cmds[3].t == T::set_default);
    CHECK(a.cmds[4].t == T::drop_not_null);
    CHECK(a.cmds[5].t == T::add_constraint);
    CHECK(a.cmds[5].con.deferrable);
    CHECK(a.cmds[6].if_exists);
    CHECK(a.cmds[7].t == T::add_identity);
    CHECK(a.cmds[8].t == T::validate_constraint);
    CHECK(a.cmds[9].t == T::row_security);
    CHECK(sql("ALTER TABLE t RENAME COLUMN a TO b") == "ALTER TABLE t RENAME COLUMN a TO b");
    CHECK(sql("ALTER TABLE t RENAME TO u") == "ALTER TABLE t RENAME TO u");
    CHECK(sql("ALTER INDEX i RENAME TO j") == "ALTER INDEX i RENAME TO j");
    CHECK(sql("ALTER TABLE t ATTACH PARTITION p FOR VALUES IN (1, 2)") == "ALTER TABLE t ATTACH PARTITION p FOR VALUES IN (1, 2)");
    CHECK(sql("ALTER SCHEMA a RENAME TO b") == "ALTER SCHEMA a RENAME TO b");
    CHECK(sql("DROP TABLE IF EXISTS a, s.b CASCADE") == "DROP TABLE IF EXISTS a, s.b CASCADE");
    CHECK(sql("DROP INDEX CONCURRENTLY i") == "DROP INDEX CONCURRENTLY i");
    CHECK(sql("DROP MATERIALIZED VIEW m") == "DROP MATERIALIZED VIEW m");
    CHECK(sql("CREATE DATABASE d WITH OWNER = app TEMPLATE template0 ENCODING 'UTF8' CONNECTION LIMIT 3") ==
          "CREATE DATABASE d OWNER app TEMPLATE template0 ENCODING 'UTF8' CONNECTION LIMIT 3");
    CHECK(sql("DROP DATABASE IF EXISTS d WITH (FORCE)") == "DROP DATABASE IF EXISTS d WITH (FORCE)");
    CHECK(sql("DROP DATABASE d (force)") == "DROP DATABASE d WITH (FORCE)");
    CHECK(sql("TRUNCATE TABLE ONLY a, b RESTART IDENTITY CASCADE") == "TRUNCATE ONLY a, b RESTART IDENTITY CASCADE");
    CHECK(sql("COMMENT ON COLUMN t.a IS 'x'") == "COMMENT ON COLUMN t.a IS 'x'");
    CHECK(sql("COMMENT ON CONSTRAINT c ON t IS NULL") == "COMMENT ON CONSTRAINT c ON t IS NULL");

    error_is("CREATE INDEX ON t", "syntax error at end of input", 18);
    error_is("ALTER TABLE t ADD", "syntax error at end of input", 18);
    error_is("DROP TABLE", "syntax error at end of input", 11);
    error_is("ALTER TABLE t ALTER CONSTRAINT c NOT DEFERRABLE INITIALLY DEFERRED",
             "constraint declared INITIALLY DEFERRED must be DEFERRABLE", 34);
}

TEST_CASE("transactions, settings, prepared statements, the rest")
{
    using T = ast::transaction_statement::type;
    const auto begin = ok("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY DEFERRABLE");
    const auto& b = as<ast::transaction_statement>(begin[0], stmt_kind::transaction);
    CHECK(b.t == T::begin);
    CHECK(b.isolation == "repeatable read");
    CHECK(b.access == ast::transaction_statement::rw::read_only);
    CHECK(sql("START TRANSACTION READ WRITE") == "START TRANSACTION READ WRITE");
    CHECK(sql("COMMIT AND CHAIN") == "COMMIT AND CHAIN");
    CHECK(sql("END") == "COMMIT");
    CHECK(sql("ABORT WORK") == "ROLLBACK");
    CHECK(sql("SAVEPOINT \"s1_x\"") == "SAVEPOINT s1_x");
    CHECK(sql("RELEASE s") == "RELEASE SAVEPOINT s");
    CHECK(sql("ROLLBACK TO s") == "ROLLBACK TO SAVEPOINT s");
    CHECK(sql("PREPARE TRANSACTION 'g'") == "PREPARE TRANSACTION 'g'");
    CHECK(sql("COMMIT PREPARED 'g'") == "COMMIT PREPARED 'g'");

    CHECK(sql("SET search_path TO public, \"$user\"") == "SET search_path TO 'public', '$user'");
    CHECK(sql("SET LOCAL statement_timeout = 5000") == "SET LOCAL statement_timeout TO 5000");
    CHECK(sql("SET TIME ZONE 'UTC'") == "SET timezone TO 'UTC'");
    CHECK(sql("SET TIME ZONE INTERVAL '+01:00' HOUR TO MINUTE") == "SET TIME ZONE INTERVAL '+01:00' hour to minute");
    CHECK(sql("SET NAMES 'UTF8'") == "SET client_encoding TO 'UTF8'");
    CHECK(sql("SET ROLE bob") == "SET role TO 'bob'");
    CHECK(sql("SET role TO bob") == "SET role TO 'bob'");
    CHECK(sql("SET SESSION AUTHORIZATION DEFAULT") == "SET session_authorization TO DEFAULT");
    CHECK(sql("SET client_min_messages TO DEFAULT") == "SET client_min_messages TO DEFAULT");
    CHECK(sql("SET plpgsql.extra_warnings = 'all'") == "SET plpgsql.extra_warnings TO 'all'");
    CHECK(sql("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE") == "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
    CHECK(sql("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY") ==
          "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY");
    CHECK(sql("SET CONSTRAINTS ALL IMMEDIATE") == "SET CONSTRAINTS ALL IMMEDIATE");
    CHECK(sql("SET CONSTRAINTS a, s.b DEFERRED") == "SET CONSTRAINTS a, s.b DEFERRED");
    CHECK(sql("RESET ALL") == "RESET ALL");
    CHECK(sql("RESET TIME ZONE") == "RESET timezone");
    CHECK(sql("SHOW TRANSACTION ISOLATION LEVEL") == "SHOW transaction_isolation");
    CHECK(sql("SHOW ALL") == "SHOW ALL");
    // A quoted setting name with an empty part is written back as one identifier, which reads the same.
    CHECK(sql("SHOW \"a..b\"") == "SHOW \"a..b\"");
    CHECK(sql("SHOW \"*\"") == "SHOW \"*\"");
    // A setting's part after the dot is a ColId, so a reserved word there stays quoted.
    CHECK(sql("SHOW \"r.similar\"") == "SHOW r.\"similar\"");
    CHECK(sql("ALTER TABLE t SET (\"a.b\".c = 1)") == "ALTER TABLE t SET (\"a.b.c\" = 1)");
    // Parts that held dots and run past max_name together are written as parts that each fit, so nothing is cut.
    {
        const std::string a(40, 'a'), b(40, 'b');
        const std::string once = sql("SHOW \"" + a + ".\".\"." + b + "\"");
        CHECK(sql(once) == once);
        auto v = ok(once);
        CHECK(static_cast<const ast::show_statement&>(*v[0]).name == a + "..." + b);
    }
    CHECK(sql(sql("SET \".x\" = 1")) == sql("SET \".x\" = 1"));

    CHECK(sql("EXPLAIN (ANALYZE, BUFFERS OFF, FORMAT JSON) SELECT 1") ==
          "EXPLAIN (analyze, buffers off, format json) SELECT 1");
    CHECK(sql("EXPLAIN ANALYZE VERBOSE DELETE FROM t") == "EXPLAIN (analyze, verbose) DELETE FROM t");
    CHECK(sql("EXPLAIN (SELECT 1)") == "EXPLAIN SELECT 1");
    CHECK(sql("PREPARE p (int, text) AS SELECT $1, $2") == "PREPARE p (pg_catalog.int4, text) AS SELECT $1, $2");
    CHECK(sql("EXECUTE p (1, 'x')") == "EXECUTE p (1, 'x')");
    CHECK(sql("DEALLOCATE PREPARE ALL") == "DEALLOCATE ALL");
    CHECK(sql("DISCARD TEMPORARY") == "DISCARD TEMP");
    CHECK(sql("LISTEN \"Chan\"") == "LISTEN \"Chan\"");
    CHECK(sql("UNLISTEN *") == "UNLISTEN *");
    CHECK(sql("NOTIFY c, 'payload'") == "NOTIFY c, 'payload'");
    CHECK(sql("DO $$BEGIN RAISE NOTICE 'x'; END$$") == "DO 'BEGIN RAISE NOTICE ''x''; END'");
    CHECK(sql("DO LANGUAGE plpgsql 'BEGIN END'") == "DO LANGUAGE plpgsql 'BEGIN END'");

    error_is("BEGIN ISOLATION LEVEL", "syntax error at end of input", 22);
    error_is("SET search_path =", "syntax error at end of input", 18);
}

TEST_CASE("roles, GRANT and REVOKE, owners")
{
    CHECK(sql("GRANT SELECT, INSERT (a, b) ON t, s.u TO bob, PUBLIC WITH GRANT OPTION") ==
          "GRANT SELECT, INSERT (a, b) ON TABLE t, s.u TO bob, PUBLIC WITH GRANT OPTION");
    CHECK(sql("grant all on table t to \"Bob\"") == "GRANT ALL PRIVILEGES ON TABLE t TO \"Bob\"");
    CHECK(sql("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO CURRENT_USER") ==
          "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO CURRENT_USER");
    CHECK(sql("GRANT USAGE, SELECT ON SEQUENCE s TO r GRANTED BY SESSION_USER") ==
          "GRANT USAGE, SELECT ON SEQUENCE s TO r GRANTED BY SESSION_USER");
    CHECK(sql("GRANT CREATE, USAGE ON SCHEMA a, b TO r") == "GRANT CREATE, USAGE ON SCHEMA a, b TO r");
    CHECK(sql("GRANT CONNECT, TEMP ON DATABASE d TO r") == "GRANT CONNECT, TEMPORARY ON DATABASE d TO r");
    CHECK(sql("GRANT EXECUTE ON FUNCTION f(int, text) TO r") == "GRANT EXECUTE ON FUNCTION f TO r");
    CHECK(sql("REVOKE GRANT OPTION FOR UPDATE ON t FROM r CASCADE") == "REVOKE GRANT OPTION FOR UPDATE ON TABLE t FROM r CASCADE");
    CHECK(sql("REVOKE ALL ON SCHEMA public FROM public") == "REVOKE ALL PRIVILEGES ON SCHEMA public FROM PUBLIC");
    const auto g = ok("GRANT admins, \"select\" TO bob WITH ADMIN OPTION");
    const auto& gr = as<ast::grant_role_statement>(g[0], stmt_kind::grant_role);
    CHECK(gr.roles == std::vector<std::string>{"admins", "select"});
    CHECK(gr.admin_option);
    CHECK(sql("GRANT a TO b WITH INHERIT FALSE, SET TRUE") == "GRANT a TO b WITH INHERIT FALSE");
    CHECK(sql("REVOKE ADMIN OPTION FOR a FROM b") == "REVOKE ADMIN OPTION FOR a FROM b");
    CHECK(sql("ALTER GROUP g ADD USER a, b") == "GRANT g TO a, b");
    CHECK(sql("ALTER GROUP g DROP USER a") == "REVOKE g FROM a");

    CHECK(sql("CREATE ROLE r WITH LOGIN SUPERUSER PASSWORD 'x' CONNECTION LIMIT 3 VALID UNTIL 'infinity' IN ROLE a, b") ==
          "CREATE ROLE r LOGIN SUPERUSER PASSWORD 'x' CONNECTION LIMIT 3 VALID UNTIL 'infinity' IN ROLE a, b");
    CHECK(sql("CREATE USER u ENCRYPTED PASSWORD 'p' NOCREATEDB") == "CREATE USER u PASSWORD 'p' NOCREATEDB");
    CHECK(sql("CREATE GROUP g ROLE a ADMIN b") == "CREATE ROLE g ROLE a ADMIN b");
    CHECK(sql("ALTER ROLE r PASSWORD NULL NOLOGIN") == "ALTER ROLE r PASSWORD NULL NOLOGIN");
    CHECK(sql("ALTER USER CURRENT_USER WITH PASSWORD 'n'") == "ALTER ROLE CURRENT_USER PASSWORD 'n'");
    CHECK(sql("ALTER ROLE r RENAME TO s") == "ALTER ROLE r RENAME TO s");
    CHECK(sql("ALTER ROLE r SET search_path TO a, b") == "ALTER ROLE r SET search_path TO 'a', 'b'");
    CHECK(sql("ALTER ROLE r IN DATABASE d RESET ALL") == "ALTER ROLE r IN DATABASE d RESET all");
    CHECK(sql("DROP ROLE IF EXISTS a, b") == "DROP ROLE IF EXISTS a, b");
    CHECK(sql("DROP USER u") == "DROP ROLE u");
    CHECK(sql("DROP OWNED BY a, CURRENT_USER CASCADE") == "DROP OWNED BY a, CURRENT_USER CASCADE");
    CHECK(sql("REASSIGN OWNED BY a TO b") == "REASSIGN OWNED BY a TO b");
    CHECK(sql("ALTER TABLE t OWNER TO CURRENT_USER") == "ALTER TABLE t OWNER TO CURRENT_USER");
    CHECK(sql("ALTER SCHEMA s OWNER TO bob") == "ALTER SCHEMA s OWNER TO bob");
    CHECK(sql("ALTER SEQUENCE s OWNER TO bob") == "ALTER SEQUENCE s OWNER TO bob");

    CHECK(bad("GRANT frobnicate ON t TO r").message == "unrecognized privilege type \"frobnicate\"");
    CHECK(bad("CREATE ROLE r FLYING").message == "unrecognized role option \"flying\"");
    CHECK(bad("CREATE ROLE r UNENCRYPTED PASSWORD 'x'").sqlstate == "0A000");
    // An option list cut off by the end of the text is a syntax error, not a read past the last token.
    CHECK(bad("VACUUM (").sqlstate == "42601");
    CHECK(bad("ANALYZE (FULL").sqlstate == "42601");
    bad("GRANT a (x) TO b");
    bad("REVOKE GRANT OPTION FOR a FROM b");
}

TEST_CASE("several statements, their places, and errors at a character position")
{
    auto v = ok(" SELECT 1 ;; INSERT INTO t VALUES (1);\nCOMMIT ;");
    REQUIRE(v.size() == 3);
    CHECK(v[0]->loc == 1);
    CHECK(v[0]->len == 8);
    CHECK(v[1]->kind == stmt_kind::insert);
    CHECK(v[2]->loc == 39);
    CHECK(v[2]->len == 6);
    CHECK(ok("").empty());
    CHECK(ok(" ; -- nothing\n").empty());

    error_is("SELECT 1 +", "syntax error at end of input", 11);
    error_is("SELECT * FORM t", "syntax error at or near \"FORM\"", 10);
    error_is("SELECT 'ä' + FROM", "syntax error at or near \"FROM\"", 14);
    error_is("SELECT 1;\nSELECT 2 +", "syntax error at end of input", 21);
    error_is("SELECT\n  a,\n  b\nFROM\n  t\nWHERE x ==", "syntax error at end of input", 36);
    error_is("SELECT 1 SELECT 2", "syntax error at or near \"2\"", 17);
    error_is("SELECT 'abc", "unterminated quoted string at or near \"'abc\"", 8);
    error_is("SELECT \"abc", "unterminated quoted identifier at or near \"\"abc\"", 8);
    error_is("SELECT \"\"", "zero-length delimited identifier at or near \"\"\"\"", 8);
    error_is("SELECT 1 /* x", "unterminated /* comment at or near \"/* x\"", 10);
    error_is("SELECT $$abc", "unterminated dollar-quoted string at or near \"$$abc\"", 8);
    error_is("SELECT 123abc", "trailing junk after numeric literal at or near \"123abc\"", 8);
    error_is("SELECT 0x", "invalid hexadecimal integer at or near \"0x\"", 8);
    error_is("SELECT 1_000_", "trailing junk after numeric literal at or near \"1_000_\"", 8);
    error_is("SELECT $1a", "trailing junk after parameter at or near \"$1a\"", 8);
    error_is("SELECT E'\\u12'", "invalid Unicode escape", 10, "22025");
    error_is("SELECT U&'\\12'", "invalid Unicode escape", 11);
    error_is("SELECT U&'d!0061t' UESCAPE '+'", "invalid Unicode escape character at or near \"'+'\"", 28);
    error_is("SELECT E'\\xff'", "invalid byte sequence for encoding \"UTF8\": 0xff", 0, "22021");
    error_is("SELECT E'\\xe4bc'", "invalid byte sequence for encoding \"UTF8\": 0xe4 0x62 0x63", 0, "22021");
    // A query that is no UTF-8 is refused before it is parsed, wherever the bytes stand.
    error_is("SELECT c\xb0\xdc FROM t", "invalid byte sequence for encoding \"UTF8\": 0xb0", 0, "22021");
    error_is("SELECT 1 -- \xff\n", "invalid byte sequence for encoding \"UTF8\": 0xff", 0, "22021");
    error_is("SELECT CAST(1 AS)", "syntax error at or near \")\"", 17);
    error_is("SELECT CASE WHEN 1 THEN 2", "syntax error at end of input", 26);
    error_is("SELECT count(*", "syntax error at end of input", 15);
    // Nesting past the limit is refused before the stack runs out.
    const ast::parse_error deep = bad("SELECT " + std::string(5000, '(') + "1" + std::string(5000, ')'));
    CHECK(deep.sqlstate == "54001");
    // So is a chain each operator of which wraps the last, a + b + c as deep as (a + b) + c; AND and OR are flat.
    std::string chain = "SELECT 1", ors = "SELECT 1 = 1";
    for (int i = 0; i < 5000; ++i)
        chain += " + 1", ors += " OR 1 = 1";
    CHECK(bad(chain).sqlstate == "54001");
    CHECK(ok(ors).size() == 1);
    std::string unions = "SELECT 1";
    for (int i = 0; i < 5000; ++i)
        unions += " UNION SELECT 1";
    CHECK(bad(unions).sqlstate == "54001");
    std::string short_chain = "SELECT 1";
    for (int i = 0; i < 300; ++i)
        short_chain += " + 1";
    CHECK(ok(short_chain).size() == 1);
}

TEST_CASE("what Django and Rails send parses and writes back to the same tree")
{
    // From Django 5.2's migrate and ORM queries and Rails 8's db:migrate and Active Record, as Postgres logged them.
    static const char* const statements[] = {
        "CREATE TABLE \"django_migrations\" (\"id\" bigint NOT NULL PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY, \"app\" varchar(255) NOT NULL, \"name\" varchar(255) NOT NULL, \"applied\" timestamp with time zone NOT NULL)",
        "ALTER TABLE \"django_content_type\" ADD CONSTRAINT \"django_content_type_app_label_model_76bd3d3b_uniq\" UNIQUE (\"app_label\", \"model\")",
        "INSERT INTO \"django_migrations\" (\"app\", \"name\", \"applied\") VALUES ('contenttypes', '0001_initial', '2026-11-30 02:45:18.017366+00:00'::timestamptz) RETURNING \"django_migrations\".\"id\"",
        "ALTER TABLE \"auth_permission\" ADD CONSTRAINT \"auth_permission_content_type_id_2f476e4b_fk_django_co\" FOREIGN KEY (\"content_type_id\") REFERENCES \"django_content_type\" (\"id\") DEFERRABLE INITIALLY DEFERRED",
        "CREATE INDEX \"auth_group_name_a6ea08ec_like\" ON \"auth_group\" (\"name\" varchar_pattern_ops)",
        "SET CONSTRAINTS \"auth_permission_content_type_id_2f476e4b_fk_django_co\" IMMEDIATE",
        "ALTER TABLE \"auth_user\" ALTER COLUMN \"email\" TYPE varchar(254) USING \"email\"::varchar(254)",
        "ALTER TABLE \"shop_product\" ADD CONSTRAINT \"price_nonneg\" CHECK (\"price\" >= 0)",
        "CREATE INDEX \"prod_active_stock\" ON \"shop_product\" (\"stock\") WHERE \"active\"",
        "SELECT c.relname, CASE WHEN c.relispartition THEN 'p' WHEN c.relkind IN ('m', 'v') THEN 'v' ELSE 't' END, obj_description(c.oid, 'pg_class') FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('f', 'm', 'p', 'r', 'v') AND n.nspname NOT IN ('pg_catalog', 'pg_toast') AND pg_catalog.pg_table_is_visible(c.oid)",
        "SELECT \"shop_product\".\"id\", ROW_NUMBER() OVER (PARTITION BY \"shop_product\".\"category_id\" ORDER BY \"shop_product\".\"price\" DESC) AS \"r\" FROM \"shop_product\"",
        "SELECT EXISTS(SELECT 1 AS \"a\" FROM \"auth_user\" WHERE \"auth_user\".\"username\" = $1 LIMIT 1) AS \"a\"",
        "INSERT INTO \"shop_product\" (\"title\", \"price\") VALUES ($1, $2) ON CONFLICT(\"title\", \"category_id\") DO UPDATE SET \"price\" = EXCLUDED.\"price\" RETURNING \"shop_product\".\"id\"",
        "SELECT \"shop_product\".\"id\" FROM \"shop_product\" WHERE (\"shop_product\".\"data\" -> $1) @> $2 AND \"shop_product\".\"tags\" @> $3::varchar(30)[] AND CARDINALITY(\"shop_product\".\"tags\") = $4",
        "SELECT DATE_TRUNC('month', \"shop_product\".\"created\" AT TIME ZONE 'UTC') AS \"m\", EXTRACT(YEAR FROM \"shop_product\".\"created\" AT TIME ZONE 'UTC') AS \"y\" FROM \"shop_product\"",
        "SELECT ARRAY_AGG(\"shop_product\".\"title\" ORDER BY \"shop_product\".\"title\") AS \"a\", STRING_AGG(DISTINCT \"shop_product\".\"title\", $1) AS \"b\" FROM \"shop_product\"",
        "SELECT \"shop_product\".\"id\" FROM \"shop_product\" WHERE to_tsvector(COALESCE(\"shop_product\".\"title\", '') || ' ' || COALESCE(\"shop_product\".\"description\", '')) @@ (plainto_tsquery($1))",
        "SELECT \"shop_product\".\"id\" FROM \"shop_product\" WHERE \"shop_product\".\"id\" = $1 LIMIT 1 FOR UPDATE OF \"shop_product\" NOWAIT",
        "SAVEPOINT \"s140213361493824_x1\"",
        "RELEASE SAVEPOINT \"s140213361493824_x1\"",
        "TRUNCATE \"shop_order\", \"auth_user\" RESTART IDENTITY CASCADE",
        "SELECT set_config('TimeZone', $1, false)",
        "CREATE EXTENSION IF NOT EXISTS \"pgcrypto\"",
        "CREATE TABLE \"schema_migrations\" (\"version\" character varying NOT NULL PRIMARY KEY)",
        "CREATE TABLE \"ar_internal_metadata\" (\"key\" character varying NOT NULL PRIMARY KEY, \"value\" character varying, \"created_at\" timestamp(6) NOT NULL, \"updated_at\" timestamp(6) NOT NULL)",
        "CREATE TABLE \"posts\" (\"id\" bigserial primary key, \"title\" character varying, \"author_id\" bigint NOT NULL, CONSTRAINT \"fk_rails_e2925fd8ce\" FOREIGN KEY (\"author_id\") REFERENCES \"authors\" (\"id\"))",
        "CREATE UNIQUE INDEX \"index_authors_on_email\" ON \"authors\" (\"email\")",
        "ALTER TABLE \"posts\" ADD \"tags\" character varying[] DEFAULT '{}'",
        "CREATE INDEX \"index_posts_on_tags\" ON \"posts\" USING gin (\"tags\")",
        "CREATE INDEX \"index_posts_on_author_id_and_published_at\" ON \"posts\" (\"author_id\", \"published_at\" DESC)",
        "ALTER TABLE \"posts\" ADD CONSTRAINT views_nonneg CHECK (views >= 0)",
        "UPDATE \"posts\" SET \"title\"='untitled' WHERE \"title\" IS NULL",
        "ALTER TABLE \"posts\" ALTER COLUMN \"title\" SET NOT NULL",
        "ALTER TABLE \"posts\" RENAME COLUMN \"body\" TO \"content\"",
        "SELECT pg_try_advisory_lock(7183014087306766110)",
        "SELECT a.attname, format_type(a.atttypid, a.atttypmod), pg_get_expr(d.adbin, d.adrelid), a.attnotnull, a.atttypid, a.atttypmod, c.collname, col_description(a.attrelid, a.attnum) AS comment, attidentity AS identity, attgenerated as attgenerated FROM pg_attribute a LEFT JOIN pg_attrdef d ON a.attrelid = d.adrelid AND a.attnum = d.adnum LEFT JOIN pg_type t ON a.atttypid = t.oid LEFT JOIN pg_collation c ON a.attcollation = c.oid AND a.attcollation <> t.typcollation WHERE a.attrelid = '\"authors\"'::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
        "SELECT t.oid, t.typname FROM pg_type as t WHERE t.typname IN ('int2', 'int4', 'int8', 'oid', 'float4', 'float8', 'bool')",
        "SELECT \"authors\".* FROM \"authors\" WHERE (name LIKE 'x%' OR \"authors\".\"email\" IS NULL)",
        "INSERT INTO \"authors\" (\"name\",\"email\",\"created_at\",\"updated_at\") VALUES ('z', 'z@example.org', '2026-11-30 02:50:00.1', '2026-11-30 02:50:00.1') ON CONFLICT (\"email\") DO UPDATE SET updated_at=(CASE WHEN (\"authors\".\"name\" IS NOT DISTINCT FROM excluded.\"name\") THEN \"authors\".updated_at ELSE CURRENT_TIMESTAMP END),\"name\"=excluded.\"name\" RETURNING \"id\"",
        "SELECT \"authors\".* FROM \"authors\" WHERE \"authors\".\"id\" = $1 LIMIT $2 FOR UPDATE",
        "SELECT COUNT(*) AS \"count_all\", \"authors\".\"id\" AS \"authors_id\" FROM \"authors\" INNER JOIN \"posts\" ON \"posts\".\"author_id\" = \"authors\".\"id\" GROUP BY authors.id HAVING (count(posts.id) > 0)",
        "SELECT COUNT(*) FROM \"posts\" LEFT OUTER JOIN \"authors\" ON \"authors\".\"id\" = \"posts\".\"author_id\" WHERE \"authors\".\"id\" IS NULL",
        "SELECT \"posts\".* FROM \"posts\" WHERE (tags @> ARRAY['a']::varchar[])",
        "SELECT 1 AS one FROM \"authors\" WHERE (data->>'k' IS NOT NULL) LIMIT $1",
    };
    for (const char* s : statements)
    {
        INFO(s);
        const std::string once = sql(s);
        CHECK(sql(once) == once);
    }
}

TEST_CASE("functions and triggers parse and write back to the same tree")
{
    static const char* const statements[] = {
        "CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.updated := now(); RETURN NEW; END $$",
        "CREATE OR REPLACE FUNCTION public.add(a integer, b integer DEFAULT 1, OUT s integer) LANGUAGE sql IMMUTABLE "
        "STRICT AS 'SELECT a + b'",
        "CREATE FUNCTION inc(i int) RETURNS int LANGUAGE sql RETURN i + 1",
        "CREATE TRIGGER t BEFORE INSERT OR UPDATE OF a, b ON s.tab FOR EACH ROW WHEN (NEW.a IS DISTINCT FROM OLD.a) "
        "EXECUTE FUNCTION touch('x', '2')",
        "CREATE OR REPLACE TRIGGER t2 AFTER DELETE ON tab FOR EACH STATEMENT EXECUTE PROCEDURE f()",
        "DROP FUNCTION IF EXISTS add(int, int), touch CASCADE",
        "DROP TRIGGER IF EXISTS t ON s.tab",
        "ALTER FUNCTION add(int, int) OWNER TO bob",
        "ALTER PROCEDURE p RENAME TO q",
        "ALTER FUNCTION touch() SET SCHEMA other",
        "ALTER TRIGGER t ON tab RENAME TO t3",
        "COMMENT ON TRIGGER t ON tab IS 'stamps rows'",
    };
    for (const char* s : statements)
    {
        INFO(s);
        const std::string once = sql(s);
        CHECK(sql(once) == once);
    }
    CHECK(bad("CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END").sqlstate == "0A000");
    CHECK(bad("ALTER FUNCTION f() IMMUTABLE").sqlstate == "0A000");
    CHECK(bad("CREATE TRIGGER t ON tab EXECUTE FUNCTION f()").sqlstate == "42601");
}
