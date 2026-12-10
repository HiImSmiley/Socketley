#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# CREATE FUNCTION ... LANGUAGE lua (plan 6.10): a superuser's functions called from queries, each value what
# Postgres 18.7 gives for the same function written in SQL -- integers, text, numeric kept exact, booleans, arrays in
# and out, jsonb out, STRICT, overloads, an immutable one in an index, a replaced body, after a restart -- inside a
# sandbox: no io, os or ffi, no global written, statement_timeout ends a loop, an error is 38000 with Lua's words.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a Lua function still refused as one a query cannot call (0A000), or its arguments passed by the wrong position
#   * numeric passed as a float (its digits past 2^53 lost), int8 past 2^53 rounded, a NULL passed as something
#   * a Lua table returned as an array or jsonb written in another text, a nested array flattened
#   * STRICT not honoured (the body called with nil), an overload chosen against the argument types
#   * a replaced body still running the old compiled function; a function lost on restart
#   * the sandbox open: io, os or require reachable, a global left for the next call, a loop never ended
#   * a SETOF, RETURNS TABLE, OUT or record function refused or its rows shaped otherwise than Postgres' (a column
#     named or typed otherwise, a field read from the wrong place); VARIADIC values not gathered into the array; DO in
#     lua refused, run outside the sandbox or by a non-superuser
#   * a trigger's function refused, its row changes lost, false not dropping the row, an AFTER trigger's error not
#     failing the statement, triggers fired out of their names' order
#   * a non-superuser allowed to create one; pg_language and pg_proc without the language; plpgsql under other OIDs
#     than Postgres 18.7's (13681, its handlers 13678-13680, its extension 13677)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_lua_functions
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2300))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: CREATE FUNCTION ... LANGUAGE lua ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no second users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
# public gives app USAGE alone, as since Postgres 15: its functions are a GRANT's, so only the language stops one.
"$BIN" db query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# One statement, its rows on one line, an error as its first line.
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^' | tr '\n' ' ' | sed 's/ $//'; }
qa() { PGPASSWORD=app-pw timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres" -c "$1" 2>&1 |
       sed 's/^ERROR:  /ERROR: /' | head -1; }

q "CREATE FUNCTION add_l(a int, b int) RETURNS int LANGUAGE lua IMMUTABLE AS 'return a + b'" >/dev/null
q "CREATE FUNCTION add_s(a int, b int) RETURNS int LANGUAGE lua STRICT AS 'return a + b'" >/dev/null
q "CREATE FUNCTION greet(name text) RETURNS text LANGUAGE lua AS \$\$ return \"hi \" .. name \$\$" >/dev/null
q "CREATE FUNCTION idn(x numeric) RETURNS numeric LANGUAGE lua AS 'return x'" >/dev/null
q "CREATE FUNCTION big(x bigint) RETURNS bigint LANGUAGE lua AS 'return x'" >/dev/null
q "CREATE FUNCTION gt3(x float8) RETURNS bool LANGUAGE lua AS 'return x > 3'" >/dev/null
q "CREATE FUNCTION tenth(x float8) RETURNS float8 LANGUAGE lua AS 'return x * 3'" >/dev/null
q "CREATE FUNCTION sumarr(xs int[]) RETURNS int LANGUAGE lua AS 'local s = 0 for _, v in ipairs(xs) do s = s + v end return s'" >/dev/null
q "CREATE FUNCTION words() RETURNS text[] LANGUAGE lua AS \$\$ return {'a', 'b,c', 'd\"e'} \$\$" >/dev/null
q "CREATE FUNCTION grid(xs int[]) RETURNS int[] LANGUAGE lua AS 'return xs'" >/dev/null
q "CREATE FUNCTION doc() RETURNS jsonb LANGUAGE lua AS 'return {k = 1, l = {1, 2}}'" >/dev/null
q "CREATE FUNCTION empty_doc() RETURNS jsonb LANGUAGE lua AS 'return {}'" >/dev/null
q "CREATE FUNCTION isnil(x int) RETURNS bool LANGUAGE lua AS 'return x == nil'" >/dev/null
q "CREATE FUNCTION kind(x int) RETURNS text LANGUAGE lua AS \$\$ return 'int' \$\$" >/dev/null
q "CREATE FUNCTION kind(x text) RETURNS text LANGUAGE lua AS \$\$ return 'text' \$\$" >/dev/null

# ── values, each as PG 18.7 gives the same function in SQL ──────────────────
ok "$(q "SELECT add_l(2, 3)")" "5" "integers in and out"
ok "$(q "SELECT greet('bob')")" "hi bob" "text in and out"
ok "$(q "SELECT idn(12345678901234567890.123)")" "12345678901234567890.123" "numeric passed exact"
ok "$(q "SELECT big(9007199254740993)")" "9007199254740993" "bigint past 2^53 passed exact"
ok "$(q "SELECT gt3(5), gt3(1)")" "t|f" "boolean out"
ok "$(q "SELECT tenth(0.1)")" "0.30000000000000004" "float8 as Lua computes it"
ok "$(q "SELECT sumarr('{1,2,3}')")" "6" "an array in as a sequence"
ok "$(q "SELECT words()")" '{a,"b,c","d\"e"}' "a sequence out as text[]"
ok "$(q "SELECT grid('{{1,2},{3,4}}')")" "{{1,2},{3,4}}" "a two-dimensional array through"
ok "$(q "SELECT doc()")" '{"k": 1, "l": [1, 2]}' "a table out as jsonb"
ok "$(q "SELECT empty_doc()")" "{}" "an empty table as an empty object"
ok "$(q "SELECT isnil(NULL), add_s(2, NULL) IS NULL")" "t|t" "NULL as nil, STRICT not called"
ok "$(q "SELECT kind(1), kind('x'::text), kind('x')")" "int|text|text" "overloads by the argument types"
ok "$(q "SELECT sum(add_l(g, 1)) FROM generate_series(1, 1000) g")" "501500" "called per row"

# ── where a query uses it ───────────────────────────────────────────────────
q "CREATE TABLE t (id int PRIMARY KEY, name text)" >/dev/null
q "INSERT INTO t SELECT g, 'n' || g FROM generate_series(1, 2000) g" >/dev/null
q "CREATE FUNCTION up(s text) RETURNS text LANGUAGE lua IMMUTABLE AS 'return s:upper()'" >/dev/null
q "CREATE INDEX t_up ON t (up(name))" >/dev/null
ok "$(q "SELECT id FROM t WHERE up(name) = 'N1234'")" "1234" "an immutable one in an index expression"
ok "$(q "CREATE INDEX t_bad ON t (greet(name))")" \
   "ERROR: functions in index expression must be marked IMMUTABLE" "a volatile one refused in an index"
q "CREATE OR REPLACE FUNCTION greet(name text) RETURNS text LANGUAGE lua AS \$\$ return 'hello ' .. name \$\$" >/dev/null
ok "$(q "SELECT greet('bob')")" "hello bob" "a replaced body runs"

# ── errors and the sandbox ──────────────────────────────────────────────────
q "CREATE FUNCTION boom() RETURNS int LANGUAGE lua AS \$\$ error('boom') \$\$" >/dev/null
ok "$(q "SELECT boom()")" "ERROR: boom:1: boom" "an error is the statement's, in Lua's words"
ok "$(timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -v VERBOSITY=verbose -c "SELECT boom()" 2>&1 | head -1)" \
   "ERROR:  38000: boom:1: boom" "an error is SQLSTATE 38000"
ok "$(q "CREATE FUNCTION bad() RETURNS int LANGUAGE lua AS 'return +'")" \
   "ERROR: bad:1: unexpected symbol near '+'" "a body that does not compile refused at CREATE"
q "CREATE FUNCTION reach() RETURNS text LANGUAGE lua AS \$\$ return tostring(io) .. tostring(os) .. tostring(require) .. tostring(load) \$\$" >/dev/null
ok "$(q "SELECT reach()")" "nilnilnilnil" "no io, os, require or load"
q "CREATE FUNCTION leave() RETURNS int LANGUAGE lua AS \$\$ x = 1 return 1 \$\$" >/dev/null
ok "$(q "SELECT leave()")" "ERROR: leave:1: Script attempted to create global variable 'x'" "no global written"
q "CREATE FUNCTION spin() RETURNS int LANGUAGE lua AS \$\$ while true do end \$\$" >/dev/null
ok "$(timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "SET statement_timeout = 200" -c "SELECT spin()" 2>&1 | head -1)" \
   "ERROR:  canceling statement due to statement timeout" "statement_timeout ends a loop"
ok "$(q "SELECT add_l(1, 1)")" "2" "the runtime answers after the loop"
ok "$(qa "CREATE FUNCTION mine() RETURNS int LANGUAGE lua AS 'return 1'")" \
   "ERROR: permission denied for language lua" "a non-superuser may not create one"
ok "$(qa "SELECT add_l(20, 22)")" "42" "a non-superuser calls one"

# ── sets, records, VARIADIC and DO ──────────────────────────────────────────
# Each answer is Postgres 18.7's for the same function in LANGUAGE sql.
q "CREATE FUNCTION nums(n int) RETURNS SETOF int LANGUAGE lua AS \$\$ local t = {} for i = 1, n do t[i] = i * 10 end return t \$\$" >/dev/null
ok "$(q "SELECT * FROM nums(3)")" "10 20 30" "SETOF int: a sequence's elements are its rows"
ok "$(q "SELECT nums(2), 'x'")" "10|x 20|x" "a set in the select list, a row per element"
ok "$(q "SELECT v, o FROM nums(2) WITH ORDINALITY AS t(v, o)")" "10|1 20|2" "WITH ORDINALITY over one"
ok "$(q "SELECT g, n FROM generate_series(1, 2) g, LATERAL nums(g) n")" "1|10 2|10 2|20" "LATERAL: called per outer row"
q "CREATE FUNCTION pairs_t(n int) RETURNS TABLE(k int, v text) LANGUAGE lua AS \$\$ local t = {} for i = 1, n do t[i] = {k = i, v = 'v' .. i} end return t \$\$" >/dev/null
ok "$(q "SELECT * FROM pairs_t(2)")" "1|v1 2|v2" "RETURNS TABLE: a row's fields by their names"
ok "$(q "SELECT pairs_t(2)")" "(1,v1) (2,v2)" "RETURNS TABLE in the select list: a record per row"
ok "$(q "SELECT (pairs_t(2)).v")" "v1 v2" "a field of its rows"
ok "$(q "SELECT pg_get_function_result('pairs_t'::regproc)")" "TABLE(k integer, v text)" "pg_get_function_result says TABLE"
q "CREATE FUNCTION one_t() RETURNS TABLE(x int) LANGUAGE lua AS 'return {1, 2}'" >/dev/null
ok "$(q "SELECT prorettype::regtype, proretset, string_agg(x::text, ',') FROM pg_proc, one_t() WHERE proname = 'one_t' GROUP BY 1, 2")" \
   "integer|t|1,2" "RETURNS TABLE of one column: the result type is that column's, as prorettype"
q "CREATE FUNCTION outs(a int, OUT s int, OUT d int) LANGUAGE lua AS 'return {a + 1, a * 2}'" >/dev/null
ok "$(q "SELECT * FROM outs(5)")" "6|10" "OUT arguments: a sequence's values in their order"
ok "$(q "SELECT outs(5), (outs(5)).d")" "(6,10)|10" "OUT arguments in the select list: a record and its field"
q "CREATE FUNCTION recs() RETURNS SETOF record LANGUAGE lua AS \$\$ return {{1, 'a'}, {2, 'b'}} \$\$" >/dev/null
ok "$(q "SELECT * FROM recs() AS r(i int, t text)")" "1|a 2|b" "SETOF record: the column definition list types it"
ok "$(q "SELECT * FROM recs()")" 'ERROR: a column definition list is required for functions returning "record"' \
   "SETOF record without a column definition list"
q "CREATE TYPE pt AS (x int, y int)" >/dev/null
q "CREATE FUNCTION pts() RETURNS SETOF pt LANGUAGE lua AS \$\$ return {{x = 1, y = 2}, {y = 4}, nil} \$\$" >/dev/null
ok "$(q "SELECT coalesce(x, -1), y FROM pts()")" "1|2 -1|4" "SETOF a composite type: its fields by name, a missing one NULL"
q "CREATE FUNCTION bad_set() RETURNS SETOF int LANGUAGE lua AS 'return 5'" >/dev/null
ok "$(q "SELECT * FROM bad_set()")" "ERROR: a LANGUAGE lua function returning a set returns a table of its rows, not a number" \
   "a set that is not a table"
ok "$(q "SELECT * FROM nums(2) WHERE nums(1) = 10")" "ERROR: set-returning functions are not allowed in WHERE" \
   "a set in WHERE refused, as Postgres"
ok "$(q "SELECT * FROM add_l(40, 2)")" "42" "a scalar function in FROM: one row of its value"
q "CREATE FUNCTION vsum(VARIADIC xs int[]) RETURNS int LANGUAGE lua AS \$\$ local s = 0 for _, x in ipairs(xs) do s = s + x end return s \$\$" >/dev/null
ok "$(q "SELECT vsum(1, 2, 3), vsum(VARIADIC ARRAY[4, 5]), vsum(7)")" "6|9|7" "VARIADIC: spread values and an array alike"
ok "$(q "SELECT vsum()")" "ERROR: function vsum() does not exist DETAIL:  No function of that name accepts the given number of arguments." "VARIADIC takes at least one value"
q "CREATE FUNCTION vcat(sep text, VARIADIC xs text[]) RETURNS text LANGUAGE lua AS 'return table.concat(xs, sep)'" >/dev/null
ok "$(q "SELECT vcat('-', 'a', 'b', 'c')")" "a-b-c" "VARIADIC after a plain argument"
ok "$(q "DO LANGUAGE lua \$\$ local x = 1 + 1 \$\$")" "" "DO LANGUAGE lua runs a block"
ok "$(q "DO LANGUAGE lua \$\$ error('boom') \$\$")" "ERROR: DO:1: boom" "an error in DO is Lua's words"
ok "$(q "DO LANGUAGE lua 'x = 1'")" "ERROR: DO:1: Script attempted to create global variable 'x'" "DO in the same sandbox"
ok "$(qa "DO LANGUAGE lua 'local x = 1'")" "ERROR: permission denied for language lua" "a non-superuser runs no DO in lua"

# ── triggers ────────────────────────────────────────────────────────────────
# A trigger's function sees `trigger` (name, when, level, op, table, schema, args), `old` and `new` by column name;
# false drops the row, a table is the row kept, nil keeps `new` as the function left it.
q "CREATE TABLE tt (id int PRIMARY KEY, name text, n int, note text)" >/dev/null
q "CREATE FUNCTION stamp() RETURNS trigger LANGUAGE lua AS \$\$ new.name = string.upper(new.name) new.note = trigger.op .. ' ' .. trigger.when .. ' ' .. trigger.level .. ' ' .. trigger.table .. ' ' .. trigger.schema .. ' ' .. table.concat(trigger.args, ',') \$\$" >/dev/null
q "CREATE TRIGGER t1 BEFORE INSERT OR UPDATE ON tt FOR EACH ROW EXECUTE FUNCTION stamp('a', 'b')" >/dev/null
q "INSERT INTO tt VALUES (1, 'ann', 1), (2, 'bob', 2)" >/dev/null
q "UPDATE tt SET name = 'carl' WHERE id = 2" >/dev/null
ok "$(q "SELECT id, name, note FROM tt ORDER BY id")" "1|ANN|INSERT BEFORE ROW tt public a,b 2|CARL|UPDATE BEFORE ROW tt public a,b" \
   "BEFORE ROW: new changed in place is the row stored, the trigger's fields and arguments"
q "CREATE FUNCTION nodel() RETURNS trigger LANGUAGE lua AS 'if old.n == 1 then return false end'" >/dev/null
q "CREATE TRIGGER t2 BEFORE DELETE ON tt FOR EACH ROW EXECUTE FUNCTION nodel()" >/dev/null
ok "$(q "DELETE FROM tt RETURNING id")" "2" "false drops the row: its DELETE skipped"
q "CREATE FUNCTION repl() RETURNS trigger LANGUAGE lua AS \$\$ return {id = new.id, name = 'replaced', n = new.n * 100} \$\$" >/dev/null
q "CREATE TRIGGER t3 BEFORE INSERT ON tt FOR EACH ROW WHEN (NEW.n > 5) EXECUTE FUNCTION repl()" >/dev/null
q "INSERT INTO tt VALUES (7, 'x', 7), (3, 'y', 3)" >/dev/null
ok "$(q "SELECT id, name, n, note IS NULL FROM tt ORDER BY id")" "1|ANN|1|f 3|Y|3|f 7|replaced|700|t" \
   "a table returned is the whole row; WHEN chooses the rows; triggers fire in their names' order"
q "CREATE FUNCTION guard() RETURNS trigger LANGUAGE lua AS \$\$ if new.n > 1000 then error('n too large: ' .. new.n) end \$\$" >/dev/null
q "CREATE TRIGGER t4 AFTER INSERT ON tt FOR EACH ROW EXECUTE FUNCTION guard()" >/dev/null
ok "$(q "INSERT INTO tt VALUES (9, 'z', 2000)")" "ERROR: guard:1: n too large: 200000" "an error in an AFTER trigger fails the statement"
ok "$(q "SELECT count(*) FROM tt WHERE id = 9")" "0" "and its row is not there"
q "CREATE FUNCTION stmt() RETURNS trigger LANGUAGE lua AS \$\$ if new ~= nil or old ~= nil then error('a row') end error(trigger.level .. ' ' .. trigger.when .. ' ' .. trigger.op) \$\$" >/dev/null
q "CREATE TRIGGER t5 AFTER TRUNCATE ON tt FOR EACH STATEMENT EXECUTE FUNCTION stmt()" >/dev/null
ok "$(q "TRUNCATE tt")" "ERROR: stmt:1: STATEMENT AFTER TRUNCATE" "a statement trigger: no rows, its level and operation"
q "CREATE FUNCTION badret() RETURNS trigger LANGUAGE lua AS 'return 5'" >/dev/null
q "CREATE TRIGGER t6 BEFORE UPDATE ON tt FOR EACH ROW EXECUTE FUNCTION badret()" >/dev/null
ok "$(q "UPDATE tt SET n = n WHERE id = 1")" "ERROR: a trigger's LANGUAGE lua function returns a table, nil or false, not a number" \
   "a trigger's function returning something else"
ok "$(q "SELECT badret()")" "ERROR: trigger functions can only be called as triggers" "a trigger's function called by a query"

# ── the catalog ─────────────────────────────────────────────────────────────
ok "$(q "SELECT lanname, lanispl, lanpltrusted FROM pg_language WHERE lanname = 'lua'")" "lua|t|f" "pg_language has lua, untrusted"
# Calls over batches: NULL arguments passed to a function that takes them and skipped for a STRICT one, NULL results,
# and an error at one row of a batch.
q "CREATE FUNCTION lb(a int, b int) RETURNS int LANGUAGE lua AS \$\$ if a == nil then return -1 end if a % 5 == 0 then return nil end return a + (b or 100) \$\$" >/dev/null
q "CREATE FUNCTION lbs(a int) RETURNS int LANGUAGE lua STRICT AS 'return a * 2'" >/dev/null
q "CREATE FUNCTION lbe(a int) RETURNS int LANGUAGE lua AS \$\$ if a == 300 then error('stop at ' .. a, 0) end return a \$\$" >/dev/null
ok "$(q "SELECT count(lb(an, b)), sum(lb(an, b)), count(*) FILTER (WHERE lb(an, b) IS NULL), sum(lbs(an)), count(lbs(an)) FROM (SELECT CASE WHEN a % 7 = 0 THEN NULL ELSE a END AS an, CASE WHEN a % 3 = 0 THEN NULL ELSE 1 END AS b FROM generate_series(1, 600) a) s")" \
   "497|137660|103|309430|515" "a batch's calls: NULL arguments in, NULL results out, a STRICT function's NULL rows skipped"
ok "$(q "SELECT sum(lbe(a)) FROM generate_series(1, 600) a")" "ERROR: stop at 300" "an error at one row of a batch ends the statement"

# plpgsql numbered as Postgres 18.7 numbers it, which tools that compare catalogs read.
q "CREATE FUNCTION pl_one() RETURNS int LANGUAGE plpgsql AS 'BEGIN RETURN 1; END'" >/dev/null
ok "$(q "SELECT l.oid, l.lanplcallfoid, l.laninline, l.lanvalidator, e.oid, p.prolang FROM pg_language l, pg_extension e, pg_proc p WHERE l.lanname = 'plpgsql' AND e.extname = 'plpgsql' AND p.proname = 'pl_one'")" \
   "13681|13678|13679|13680|13677|13681" "plpgsql's OIDs as Postgres 18.7's"
ok "$(q "SELECT p.provolatile, l.lanname FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.proname = 'add_l'")" \
   "i|lua" "pg_proc names the language and the volatility"

# Negative integers reach Lua as themselves, an OID as its unsigned value: a literal, a column over a batch, a parameter.
q "CREATE FUNCTION oid_l(o oid) RETURNS text LANGUAGE lua IMMUTABLE AS 'return string.format(\"%d\", o)'" >/dev/null
ok "$(q "SELECT add_l(-1, 0), add_l(-40, -2), add_l(-2147483647, -1), oid_l(4294967295::oid)")" \
   "-1|-42|-2147483648|4294967295" "negative int arguments, the largest OID"
ok "$(q "SELECT sum(add_l(-a, 0)) FROM generate_series(1, 600) a")" "-180300" "negative int arguments over a batch"
ok "$(q "PREPARE ng(int) AS SELECT add_l(\$1, 0); EXECUTE ng(-7)")" "-7" "a negative int parameter"

# ── after a restart ─────────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(q "SELECT add_l(40, 2), greet('x'), id FROM t WHERE up(name) = 'N7'")" "42|hello x|7" "the functions after a restart"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
