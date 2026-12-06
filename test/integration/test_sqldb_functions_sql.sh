#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Functions in LANGUAGE sql and plpgsql called in queries (plan 6.2 [P2] "LANGUAGE sql (einfache)", PL/pgSQL in the
# same reach): a SQL function's one SELECT or RETURN over its arguments by name, by $n and qualified by the function's
# name, a PL/pgSQL function's DECLARE, assignments, IF, RETURN, RAISE, ASSERT, SELECT ... INTO and PERFORM; in the
# target list, WHERE, UPDATE, views, aggregates and sub-selects. Each value and error is what Postgres 18.7 gives.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a call refused (0A000) where Postgres runs it, an argument read from the wrong frame column or level
#   * a parameter shadowing a column of the body's own FROM, $n or fn.arg not reaching the argument
#   * a volatile function's run reused for the next row (nextval once), a STRICT function run on a NULL
#   * a body's first row not the result, no row not NULL, several OUT columns not one composite
#   * a body reading a table without the caller's SELECT right, a void function not NULL
#   * PL/pgSQL: a branch, FOUND, a variable default or NOT NULL, a RETURN's cast, RAISE/ASSERT/STRICT's SQLSTATE,
#     control reaching the end without RETURN, RETURN with a value in a void function at CREATE
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_functions_sql
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2320))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: functions in LANGUAGE sql and plpgsql in queries ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# Statements of one session, their rows on one line, an error as its SQLSTATE and message.
q() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=default "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^\|^CONTEXT\|^DETAIL\|^PL/pgSQL\|^SQL ' | tr '\n' ' ' | sed 's/ $//'; }
qs() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=verbose "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
       sed -n 's/^ERROR:  \([0-9A-Z]\{5\}\):.*/\1/p' | head -1; }

q "CREATE TABLE t (id int PRIMARY KEY, v text, n numeric)" >/dev/null
q "INSERT INTO t VALUES (1,'a',1.5),(2,'b',NULL),(3,'c',4)" >/dev/null
q "CREATE SEQUENCE s" >/dev/null

# ── LANGUAGE sql ─────────────────────────────────────────────────────────────
q "CREATE FUNCTION add(a int, b int) RETURNS int LANGUAGE sql AS 'SELECT a + b'" >/dev/null
q "CREATE FUNCTION add_pos(int, int) RETURNS int LANGUAGE sql AS 'SELECT \$1 + \$2'" >/dev/null
q "CREATE FUNCTION mul(x int, y int) RETURNS int LANGUAGE sql RETURN mul.x * y" >/dev/null
ok "$(q "SELECT add(1,2), add_pos(3,4), mul(5,6)")" "3|7|30" "arguments by name, by \$n, qualified by the function's name in RETURN"
ok "$(q "SELECT id, add(id, 10) FROM t ORDER BY id")" "1|11 2|12 3|13" "a call per row over the row's column"
q "CREATE FUNCTION vof(i int) RETURNS text LANGUAGE sql STABLE AS 'SELECT v FROM t WHERE id = i'" >/dev/null
ok "$(q "SELECT vof(2), vof(9) IS NULL")" "b|t" "a body reading a table; no row is NULL"
q "CREATE FUNCTION firstv() RETURNS text LANGUAGE sql AS 'SELECT v FROM t ORDER BY id DESC'" >/dev/null
ok "$(q "SELECT firstv()")" "c" "several rows: the first is the result"
q "CREATE FUNCTION prec(id int) RETURNS int LANGUAGE sql AS 'SELECT id FROM t WHERE id = 1'" >/dev/null
ok "$(q "SELECT prec(5)")" "1" "a column of the body's FROM before a parameter of the same name"
q "CREATE FUNCTION st(a int) RETURNS int LANGUAGE sql STRICT AS 'SELECT coalesce(a, 7)'" >/dev/null
q "CREATE FUNCTION ns(a int) RETURNS int LANGUAGE sql AS 'SELECT coalesce(a, 7)'" >/dev/null
ok "$(q "SELECT st(NULL) IS NULL, ns(NULL), st(2)")" "t|7|2" "STRICT: a NULL argument is NULL without a run"
q "CREATE FUNCTION nx() RETURNS bigint LANGUAGE sql AS \$\$SELECT nextval('s')\$\$" >/dev/null
ok "$(q "SELECT count(DISTINCT nx()) FROM t")" "3" "a volatile function runs again for each row"
q "CREATE FUNCTION dflt(a int, b int DEFAULT 100) RETURNS int LANGUAGE sql AS 'SELECT a - b'" >/dev/null
ok "$(q "SELECT dflt(1), dflt(b => 1, a => 5)")" "-99|4" "defaults and named arguments"
q "CREATE FUNCTION firstel(anyarray) RETURNS anyelement LANGUAGE sql AS 'SELECT \$1[1]'" >/dev/null
ok "$(q "SELECT firstel(ARRAY[4,5]), firstel(ARRAY['x','y'])")" "4|x" "a polymorphic function, its result the call's type"
q "CREATE FUNCTION pair(i int, OUT a int, OUT b text) LANGUAGE sql AS \$\$SELECT i, i::text || '!'\$\$" >/dev/null
ok "$(q "SELECT pair(3), (pair(4)).b")" "(3,3!)|4!" "OUT parameters: the columns are one composite"
q "CREATE FUNCTION nothing() RETURNS void LANGUAGE sql AS 'SELECT 1'" >/dev/null
ok "$(q "SELECT nothing(), nothing() IS NULL, pg_typeof(nothing())")" "|t|void" "a void function's value is NULL"
ok "$(q "SELECT id FROM t WHERE add(id, 1) = 3")" "2" "a call in WHERE"
ok "$(q "UPDATE t SET n = add(id, 100) WHERE id = 3 RETURNING n")" "103" "a call in UPDATE's SET"
q "CREATE FUNCTION twice(x int) RETURNS int LANGUAGE sql AS 'SELECT add(x, x)'" >/dev/null
ok "$(q "SELECT twice(21)")" "42" "a function calling a function"
ok "$(qs "SELECT add(1)")" "42883" "no function of the arguments: 42883"
q "CREATE FUNCTION dz(a int) RETURNS int LANGUAGE sql AS 'SELECT 1/a'" >/dev/null
ok "$(qs "SELECT dz(0)")" "22012" "an error inside the body is the statement's"
q "CREATE FUNCTION cnt(lim int) RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM t WHERE id <= lim'" >/dev/null
ok "$(q "SELECT id, cnt(id) FROM t ORDER BY id")" "1|1 2|2 3|3" "an aggregate in the body, per argument"
ok "$(q "SELECT sum(add(id, 1)), max(twice(id)) FROM t")" "9|6" "calls inside aggregates"
ok "$(q "SELECT (SELECT add(t2.id, 1) FROM t t2 WHERE t2.id = t.id + 1) FROM t ORDER BY id")" "3 4 " \
   "a call in a correlated sub-select"
q "CREATE FUNCTION txt(a text, b text DEFAULT 'z') RETURNS text LANGUAGE sql IMMUTABLE AS \$\$SELECT a || '-' || b\$\$" >/dev/null
ok "$(q "SELECT txt(v), txt(v, 'q') FROM t ORDER BY id")" "a-z|a-q b-z|b-q c-z|c-q" "an immutable function with a default, per row"
q "CREATE VIEW vw AS SELECT id, add(id, 1000) AS a FROM t" >/dev/null
ok "$(q "SELECT * FROM vw ORDER BY id")" "1|1001 2|1002 3|1003" "a call in a view"
q "CREATE ROLE fnr" >/dev/null
ok "$(qs "SET ROLE fnr; SELECT vof(1)")" "42501" "the body reads with the caller's rights"
ok "$(q "SET ROLE fnr; SELECT add(1, 1)")" "2" "a body reading no table runs for any role"

# ── LANGUAGE plpgsql ─────────────────────────────────────────────────────────
q "CREATE FUNCTION grade(score int) RETURNS text LANGUAGE plpgsql AS \$\$ DECLARE g text; BEGIN IF score >= 90 THEN g := 'A'; ELSIF score >= 80 THEN g := 'B'; ELSE g := 'C'; END IF; RETURN g || score; END \$\$" >/dev/null
ok "$(q "SELECT grade(95), grade(85), grade(10)")" "A95|B85|C10" "IF, ELSIF, ELSE and assignments"
q "CREATE FUNCTION lookup(i int) RETURNS text LANGUAGE plpgsql AS \$\$ DECLARE r text; BEGIN SELECT v INTO r FROM t WHERE id = i; IF NOT FOUND THEN RETURN 'none'; END IF; RETURN r; END \$\$" >/dev/null
ok "$(q "SELECT id, lookup(id) FROM generate_series(1,4) id")" "1|a 2|b 3|c 4|none" "SELECT ... INTO and FOUND, per row"
q "CREATE FUNCTION chk(i int) RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN IF i < 0 THEN RAISE EXCEPTION 'negative: %', i USING ERRCODE = '22023'; END IF; RETURN i * 2; END \$\$" >/dev/null
ok "$(q "SELECT chk(4)")" "8" "a RAISE not reached"
ok "$(q "SELECT chk(-1)")" "ERROR: negative: -1" "RAISE EXCEPTION's message"
ok "$(qs "SELECT chk(-1)")" "22023" "RAISE's ERRCODE"
q "CREATE FUNCTION loud(i int) RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN RAISE NOTICE 'got %', i; RETURN i; END \$\$" >/dev/null
ok "$(q "SELECT loud(7)")" "NOTICE:  got 7 7" "RAISE NOTICE reaches the client"
q "CREATE FUNCTION noret(i int) RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN IF i > 0 THEN RETURN 1; END IF; END \$\$" >/dev/null
ok "$(q "SELECT noret(1)")" "1" "RETURN inside IF"
ok "$(q "SELECT noret(0)")" "ERROR: control reached end of function without RETURN" "the end without RETURN: 2F005"
q "CREATE FUNCTION calc(int, int) RETURNS numeric LANGUAGE plpgsql AS \$\$ DECLARE a numeric := \$1; b CONSTANT int := 2; c numeric; BEGIN c := a * b + \$2; RETURN round(c / 3, 2); END \$\$" >/dev/null
ok "$(q "SELECT calc(5, 1)")" "3.67" "\$n, variable defaults and a CONSTANT"
q "CREATE FUNCTION pst(i int) RETURNS int LANGUAGE plpgsql STRICT AS \$\$ BEGIN RETURN 5; END \$\$" >/dev/null
ok "$(q "SELECT pst(NULL) IS NULL, pst(1)")" "t|5" "STRICT PL/pgSQL"
q "CREATE FUNCTION pnx() RETURNS bigint LANGUAGE plpgsql AS \$\$ BEGIN RETURN nextval('s'); END \$\$" >/dev/null
ok "$(q "SELECT count(DISTINCT pnx()) FROM t")" "3" "a volatile PL/pgSQL function per row"
ok "$(q "SELECT id FROM t WHERE grade(id * 30) = 'A90'")" "3" "a PL/pgSQL call in WHERE"
q "CREATE FUNCTION pv() RETURNS void LANGUAGE plpgsql AS \$\$ BEGIN RAISE NOTICE 'pv ran'; RETURN; END \$\$" >/dev/null
ok "$(q "SELECT pv()")" "NOTICE:  pv ran " "a void PL/pgSQL function runs, its value empty"
q "CREATE FUNCTION asrt(i int) RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN ASSERT i > 0, 'need positive'; RETURN i; END \$\$" >/dev/null
ok "$(qs "SELECT asrt(0)")" "P0004" "ASSERT"
q "CREATE FUNCTION strictinto(i int) RETURNS text LANGUAGE plpgsql AS \$\$ DECLARE r text; BEGIN SELECT v INTO STRICT r FROM t WHERE id = i; RETURN r; END \$\$" >/dev/null
ok "$(q "SELECT strictinto(1)")" "a" "INTO STRICT of one row"
ok "$(qs "SELECT strictinto(9)")" "P0002" "INTO STRICT of none: P0002"
q "CREATE FUNCTION typed(i int) RETURNS text LANGUAGE plpgsql AS \$\$ DECLARE x t.v%TYPE; y i%TYPE; BEGIN x := 'q'; y := i + 1; RETURN x || y; END \$\$" >/dev/null
ok "$(q "SELECT typed(1)")" "q2" "%TYPE of a column and of a parameter"
q "CREATE FUNCTION mix(i int) RETURNS bigint LANGUAGE plpgsql AS \$\$ BEGIN RETURN (SELECT count(*) FROM t WHERE id <= i) + add(i, 0); END \$\$" >/dev/null
ok "$(q "SELECT id, mix(id) FROM t ORDER BY id")" "1|2 2|4 3|6" "a sub-select over a variable and a SQL function inside PL/pgSQL"
q "CREATE FUNCTION perf(i int) RETURNS boolean LANGUAGE plpgsql AS \$\$ BEGIN PERFORM 1 FROM t WHERE id = i; RETURN FOUND; END \$\$" >/dev/null
ok "$(q "SELECT perf(1), perf(5)")" "t|f" "PERFORM sets FOUND"
q "CREATE VIEW vg AS SELECT id, grade(id * 30) AS g FROM t" >/dev/null
ok "$(q "SELECT * FROM vg ORDER BY id")" "1|C30 2|C60 3|A90" "a PL/pgSQL call in a view"
q "CREATE FUNCTION nn(i int) RETURNS int LANGUAGE plpgsql AS \$\$ DECLARE x int NOT NULL := 1; BEGIN x := i; RETURN x; END \$\$" >/dev/null
ok "$(q "SELECT nn(3)")" "3" "a NOT NULL variable"
ok "$(qs "SELECT nn(NULL)")" "22004" "NULL into a NOT NULL variable: 22004"
ok "$(qs "CREATE FUNCTION retvoid(i int) RETURNS void LANGUAGE plpgsql AS \$\$ BEGIN RETURN i; END \$\$")" "42804" \
   "RETURN with a value in a void function, refused at CREATE"
q "CREATE FUNCTION fnret(i int) RETURNS text LANGUAGE plpgsql AS \$\$ BEGIN RETURN i; END \$\$" >/dev/null
ok "$(q "SELECT fnret(12), pg_typeof(fnret(12))")" "12|text" "RETURN's value cast to the result type"
q "CREATE FUNCTION pinc(i int) RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN i := i + 1; RETURN i; END \$\$" >/dev/null
ok "$(q "SELECT pinc(1)")" "2" "a parameter assigned to"
ok "$(qs "SET ROLE fnr; SELECT lookup(1)")" "42501" "PL/pgSQL's queries read with the caller's rights"
q "CREATE FUNCTION cntp() RETURNS bigint LANGUAGE plpgsql AS \$\$ BEGIN RETURN (SELECT count(*) FROM t); END \$\$" >/dev/null
ok "$(qs "SET ROLE fnr; SELECT cntp()")" "42501" "a sub-select in a PL/pgSQL expression reads with the caller's rights"

# ── a SQL function whose body changes rows, called by a top-level SELECT: run as CALL runs a procedure ──────────
q "CREATE FUNCTION ins(k int, v text) RETURNS void LANGUAGE sql AS \$\$ INSERT INTO t SELECT k, v, NULL WHERE NOT EXISTS (SELECT 1 FROM t WHERE id = k) \$\$" >/dev/null
q "CREATE FUNCTION ins2(k int) RETURNS int LANGUAGE sql AS \$\$ INSERT INTO t VALUES (k, 'y', NULL); SELECT count(*)::int FROM t WHERE id >= 10 \$\$" >/dev/null
q "CREATE FUNCTION ins3(k int) RETURNS text LANGUAGE sql AS \$\$ INSERT INTO t VALUES (k, 'z', NULL) RETURNING v || k \$\$" >/dev/null
q "CREATE FUNCTION ins4(k int) RETURNS int LANGUAGE sql STRICT AS \$\$ INSERT INTO t VALUES (k, 'w', NULL); SELECT 1 \$\$" >/dev/null
ok "$(q "SELECT ins(10, 'x'); SELECT ins(10, 'again'); SELECT v FROM t WHERE id = 10")" "  x" \
   "a void function's INSERT ... SELECT runs once, its value empty, not NULL"
ok "$(q "SELECT ins2(11) AS c")|$(q "SELECT ins3(12)")" "2|z12" "the last statement's value, an INSERT's RETURNING one"
ok "$(q "SELECT ins4(NULL); SELECT count(*) FROM t WHERE v = 'w'")" " 0" "a STRICT function's NULL argument runs nothing"
ok "$(q "BEGIN; SELECT ins(20, 'r'); ROLLBACK; SELECT count(*) FROM t WHERE id = 20")" " 0" \
   "the body's change belongs to the caller's transaction"
ok "$(printf 'SELECT ins3($1) \\bind 13 \\g\nSELECT ins2($1::int) AS n \\gdesc\n' | timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 | tr '\n' ' ' | sed 's/ $//')" \
   "z13 n|integer" "through Parse, Bind and Describe: the parameter, the column's name and type"
ok "$(q "SELECT setseed(0.5); SELECT random(), random(), random()")" " 0.9851677175347999|0.825301858027981|0.12974610012450416" \
   "setseed(0.5) then random(): Postgres 18's values"
ok "$(q "SELECT setseed(1); SELECT random_normal(), random(); SELECT random_normal(5, 2) > -100")" " 1.0065327837413809|0.3875091442400458 t" \
   "random_normal after setseed(1): Postgres 18's value, then the next draw"
ok "$(qs "SELECT setseed(2)")" "22003" "setseed outside [-1,1]: 22003"
ok "$(q "SELECT convert_to('aé', 'UTF8'), convert_to('aé', 'LATIN1'), convert_from('\\x61e9'::bytea, 'LATIN1'), convert_from(convert_to('xé','utf-8'), 'UTF8'), convert('\\x61e9'::bytea, 'LATIN1', 'UTF8')")" \
   '\x61c3a9|\x61e9|aé|xé|\x61c3a9' "convert_to, convert_from and convert between UTF8 and LATIN1, as Postgres 18"
ok "$(qs "SELECT convert_to('€', 'LATIN1')") $(qs "SELECT convert_from('\\xff'::bytea, 'UTF8')") $(qs "SELECT convert_to('a', 'nope')")" \
   "22P05 22021 22023" "a character LATIN1 lacks, bytes that are no UTF-8 and an unknown encoding refused"
ok "$(q "SELECT bit_and(x), bit_or(x), bit_xor(x), pg_typeof(bit_and(x::int2)) FROM (VALUES (12),(10),(NULL::int)) v(x)") $(q "SELECT bit_and(x) IS NULL FROM (SELECT 1 x WHERE false) s")" \
   "8|14|6|smallint t" "bit_and, bit_or and bit_xor of the integers, NULL over no rows"
echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
