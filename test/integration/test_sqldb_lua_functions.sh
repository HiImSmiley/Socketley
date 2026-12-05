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

# ── the catalog ─────────────────────────────────────────────────────────────
ok "$(q "SELECT lanname, lanispl, lanpltrusted FROM pg_language WHERE lanname = 'lua'")" "lua|t|f" "pg_language has lua, untrusted"
# plpgsql numbered as Postgres 18.7 numbers it, which tools that compare catalogs read.
q "CREATE FUNCTION pl_one() RETURNS int LANGUAGE plpgsql AS 'BEGIN RETURN 1; END'" >/dev/null
ok "$(q "SELECT l.oid, l.lanplcallfoid, l.laninline, l.lanvalidator, e.oid, p.prolang FROM pg_language l, pg_extension e, pg_proc p WHERE l.lanname = 'plpgsql' AND e.extname = 'plpgsql' AND p.proname = 'pl_one'")" \
   "13681|13678|13679|13680|13677|13681" "plpgsql's OIDs as Postgres 18.7's"
ok "$(q "SELECT p.provolatile, l.lanname FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.proname = 'add_l'")" \
   "i|lua" "pg_proc names the language and the volatility"

# ── after a restart ─────────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(q "SELECT add_l(40, 2), greet('x'), id FROM t WHERE up(name) = 'N7'")" "42|hello x|7" "the functions after a restart"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
