#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# SQL from LANGUAGE lua and CALL (plan 6.10): sql.query and sql.exec in DO, in a procedure and in AFTER and statement
# triggers, each statement run in the caller's transaction; CALL of Lua, PL/pgSQL and SQL procedures with IN, INOUT,
# OUT, defaults, named arguments and VARIADIC; named arguments and defaults of Lua functions. Each value and error is
# what Postgres 18.7 gives for the same procedure written in SQL or PL/pgSQL.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * sql.query's rows, columns, count or command shaped otherwise than socketley.sql's, a value of the wrong Lua type
#   * a parameter dropped, a nil parameter not a NULL, a statement run outside the block's transaction
#   * an error of a statement Lua asked for lost or turned into another SQLSTATE; a COMMIT from Lua inside a block
#     accepted (test_sqldb_procedure_commit.sh has the one outside)
#   * sql.* reachable where nothing can wait (a function in a query, a BEFORE ROW trigger)
#   * an AFTER trigger in Lua that cannot write, a nested run (DO -> INSERT -> Lua trigger -> sql.exec) losing its place
#   * CALL refused, a procedure's INOUT/OUT values not answered as a row, a default or named argument misplaced,
#     a function CALLed or a procedure SELECTed without Postgres' 42809, a missing one without 42883
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_lua_sql
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2310))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: SQL from LANGUAGE lua, CALL ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# Statements of one session, their rows on one line, an error as its SQLSTATE and message.
q() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=default "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^\|^CONTEXT\|^DETAIL' | tr '\n' ' ' | sed 's/ $//'; }
qs() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=verbose "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
       sed -n 's/^ERROR:  \([0-9A-Z]\{5\}\):.*/\1/p' | head -1; }

q "CREATE TABLE t (id int PRIMARY KEY, v text)" >/dev/null
q "CREATE TABLE audit (op text, id int, n int)" >/dev/null

# ── sql.query and sql.exec in DO ─────────────────────────────────────────────
q "DO LANGUAGE lua \$\$
  local r = sql.exec('INSERT INTO t VALUES (\$1, \$2), (\$3, NULL)', {1, 'one', 2})
  sql.exec('INSERT INTO audit VALUES (\$1, \$2, \$3)', {r.command, nil, r.count})
\$\$" >/dev/null
ok "$(q "SELECT * FROM t ORDER BY id")" "1|one 2|" "sql.exec inserts with its parameters, nil a NULL"
ok "$(q "SELECT op, id IS NULL, n FROM audit")" "INSERT|t|2" "sql.exec answers command and count, a hole in the parameters a NULL"
q "DELETE FROM audit" >/dev/null
q "DO LANGUAGE lua \$\$
  local r = sql.query('SELECT id, v, id * 1.5 AS f, id > 1 AS b, ARRAY[id, 7] AS a FROM t ORDER BY id')
  local s = r.command .. ' ' .. r.count .. ' ' .. #r.columns .. ' ' .. r.columns[2].name .. ':' .. r.columns[2].type
  for _, row in ipairs(r.rows) do
    s = s .. ' ' .. type(row.id) .. row.id .. '/' .. tostring(row.v) .. '/' .. type(row.f) .. '/' .. tostring(row.b) .. '/' .. row.a[2]
  end
  sql.exec('INSERT INTO audit VALUES (\$1, 0, 0)', {s})
\$\$" >/dev/null
ok "$(q "SELECT op FROM audit")" "SELECT 2 5 v:text number1/one/string/false/7 number2/nil/string/true/7" \
   "sql.query's rows by column, ints numbers, numeric text, booleans, arrays, NULL absent"
q "DELETE FROM audit" >/dev/null

# Errors of a statement asked for end the block with the statement's own error, in its transaction.
ok "$(qs "DO LANGUAGE lua \$\$ sql.exec('INSERT INTO t VALUES (1, \$1)', {'dup'}) \$\$")" "23505" "a unique violation ends DO as 23505"
ok "$(q "BEGIN; DO LANGUAGE lua \$\$ sql.exec('INSERT INTO t VALUES (3, NULL)') \$\$; ROLLBACK; SELECT count(*) FROM t")" "2" \
   "the block's statements roll back with its transaction"
ok "$(qs "BEGIN; DO LANGUAGE lua \$\$ sql.exec('COMMIT') \$\$")" "2D000" "COMMIT from Lua in a block: invalid transaction termination"
ok "$(qs "DO LANGUAGE lua \$\$ sql.query('SELEC 1') \$\$")" "42601" "a syntax error asked for is 42601"
ok "$(qs "DO LANGUAGE lua \$\$ sql.query('SELECT \$1::int', {1, 2}) \$\$")" "08P01" "more parameters than the statement takes"
ok "$(q "DO LANGUAGE lua \$\$ local ok = pcall(sql.query, 'SELECT 1', function() end) if ok then error('took a function') end \$\$")" "" \
   "a function as a parameter is refused inside Lua"

# ── where nothing can wait: refused ──────────────────────────────────────────
q "CREATE FUNCTION asks() RETURNS int LANGUAGE lua AS 'return sql.query(\"SELECT 1\").count'" >/dev/null
ok "$(qs "SELECT asks()")" "0A000" "sql.query in a function a query calls is 0A000"
q "CREATE FUNCTION before_asks() RETURNS trigger LANGUAGE lua AS 'sql.exec(\"SELECT 1\") return new'" >/dev/null
q "CREATE TABLE b (x int)" >/dev/null
q "CREATE TRIGGER b_before BEFORE INSERT ON b FOR EACH ROW EXECUTE FUNCTION before_asks()" >/dev/null
ok "$(qs "INSERT INTO b VALUES (1)")" "0A000" "sql.exec in a BEFORE ROW trigger is 0A000"

# ── AFTER and statement triggers in Lua write through sql.exec ──────────────
q "CREATE FUNCTION log_row() RETURNS trigger LANGUAGE lua AS \$\$
  sql.exec('INSERT INTO audit VALUES (\$1, \$2, \$3)', {trigger.op, (new or old).id, sql.query('SELECT count(*) AS n FROM t').rows[1].n})
\$\$" >/dev/null
q "CREATE FUNCTION log_stmt() RETURNS trigger LANGUAGE lua AS \$\$ sql.exec('INSERT INTO audit VALUES (\$1, NULL, NULL)', {trigger.level .. ' ' .. trigger.op}) \$\$" >/dev/null
q "CREATE TRIGGER t_after AFTER INSERT OR DELETE ON t FOR EACH ROW EXECUTE FUNCTION log_row()" >/dev/null
q "CREATE TRIGGER t_stmt AFTER INSERT ON t FOR EACH STATEMENT EXECUTE FUNCTION log_stmt()" >/dev/null
q "INSERT INTO t VALUES (10, 'a'), (11, 'b')" >/dev/null
q "DELETE FROM t WHERE id = 10" >/dev/null
ok "$(q "SELECT op, id, n FROM audit ORDER BY op, id")" "DELETE|10|3 INSERT|10|4 INSERT|11|4 STATEMENT INSERT||" \
   "AFTER ROW and statement triggers in Lua write, reading the table as the statement left it"
q "DELETE FROM audit" >/dev/null
# A block whose statement fires a Lua trigger that asks in turn.
q "DO LANGUAGE lua \$\$ sql.exec('INSERT INTO t VALUES (12, \$1)', {'nested'}) \$\$" >/dev/null
ok "$(q "SELECT op, id FROM audit ORDER BY op")" "INSERT|12 STATEMENT INSERT|" "DO -> INSERT -> Lua trigger -> sql.exec"
ok "$(qs "BEGIN; INSERT INTO t VALUES (13, 'x'); DROP TABLE audit; INSERT INTO t VALUES (14, 'y'); COMMIT")" "42P01" \
   "a trigger's failing statement fails the statement that fired it"
q "DROP TRIGGER t_after ON t; DROP TRIGGER t_stmt ON t" >/dev/null

# ── CALL ─────────────────────────────────────────────────────────────────────
q "CREATE PROCEDURE ins(a int, b text DEFAULT 'dflt') LANGUAGE sql AS \$\$ INSERT INTO t VALUES (a, b) \$\$" >/dev/null
q "CALL ins(20, 'twenty')" >/dev/null; q "CALL ins(21)" >/dev/null; q "CALL ins(b => 'x', a => 22)" >/dev/null
ok "$(q "SELECT id, v FROM t WHERE id >= 20 ORDER BY id")" "20|twenty 21|dflt 22|x" "a SQL procedure with a default and named arguments"
q "CREATE PROCEDURE dbl(INOUT x int, OUT y text) LANGUAGE plpgsql AS \$\$ BEGIN x := x * 2; y := 'v' || x; END \$\$" >/dev/null
ok "$(q "CALL dbl(21, NULL)")" "42|v42" "a PL/pgSQL procedure's INOUT and OUT as a row"
q "CREATE PROCEDURE cnt(OUT n bigint) LANGUAGE sql AS \$\$ SELECT count(*) FROM t WHERE id >= 20 \$\$" >/dev/null
ok "$(q "CALL cnt(NULL)")" "3" "a SQL procedure's OUT from its last row"
q "CREATE PROCEDURE ldbl(INOUT x int, OUT y text) LANGUAGE lua AS \$\$ return {x = x * 2, y = 'v' .. x * 2} \$\$" >/dev/null
ok "$(q "CALL ldbl(21, NULL)")" "42|v42" "a Lua procedure's INOUT and OUT, as PL/pgSQL's"
q "CREATE PROCEDURE lmove(src int, dst int, OUT moved bigint) LANGUAGE lua AS \$\$
  local r = sql.exec('UPDATE t SET id = \$2 WHERE id = \$1', {src, dst})
  return r.count
\$\$" >/dev/null
ok "$(q "CALL lmove(21, 31, NULL)")" "1" "a Lua procedure writes through sql.exec and answers its count"
ok "$(q "SELECT id, v FROM t WHERE id = 31")" "31|dflt" "the procedure's write is there"
q "CREATE PROCEDURE lsum(VARIADIC xs int[], OUT s int) LANGUAGE lua AS 'local s = 0 for _, v in ipairs(xs) do s = s + v end return s'" >/dev/null
ok "$(q "CALL lsum(1, 2, 3, NULL)")" "ERROR: procedure lsum(integer, integer, integer, unknown) does not exist" \
   "VARIADIC before an OUT does not spread, as in Postgres"
q "CREATE PROCEDURE lvar(VARIADIC xs int[]) LANGUAGE lua AS \$\$ sql.exec('INSERT INTO t VALUES (\$1, \$2)', {#xs + 40, 'var'}) \$\$" >/dev/null
q "CALL lvar(5, 6, 7)" >/dev/null
ok "$(q "SELECT v FROM t WHERE id = 43")" "var" "a Lua procedure's VARIADIC gathers the arguments"
ok "$(q "BEGIN; CALL ins(50, 'r'); ROLLBACK; SELECT count(*) FROM t WHERE id = 50")" "0" "CALL runs in the caller's transaction"
ok "$(qs "CALL ins(20, 'dup')")" "23505" "a procedure's statement error is CALL's"
ok "$(q "CALL nosuch(1)")" "ERROR: procedure nosuch(integer) does not exist" "a missing procedure, Postgres' words"
q "CREATE FUNCTION f1(a int) RETURNS int LANGUAGE lua AS 'return a'" >/dev/null
ok "$(q "CALL f1(1)")" "ERROR: f1(integer) is not a procedure" "CALL of a function: 42809"
ok "$(q "SELECT ins(9)")" "ERROR: ins(integer) is a procedure" "SELECT of a procedure: 42809"
ok "$(q "CALL ins()")" "ERROR: procedure ins() does not exist" "a parameter without a default not given"
ok "$(q "CALL ins(1, b => 'x', a => 2)")" "ERROR: procedure ins(integer, b => unknown, a => integer) does not exist" \
   "a parameter given twice, by place and by name"
ok "$(q "CALL ins(a => 1, 'x')")" "ERROR: positional argument cannot follow named argument" "a positional argument after a named one"
q "CREATE PROCEDURE ins(a text) LANGUAGE sql AS \$\$ INSERT INTO t VALUES (60, a) \$\$" >/dev/null
q "CALL ins('5')" >/dev/null
ok "$(q "SELECT v FROM t WHERE id = 60")" "5" "an unknown literal picks the text overload"
q "CALL ins(61::int)" >/dev/null
ok "$(q "SELECT v FROM t WHERE id = 61")" "dflt" "an integer picks the integer overload"

# Through the extended protocol, as psycopg sends CALL with parameters: $n typed by the procedure, OUT a row.
PY=${SQL_PYTHON:-python3}
if "$PY" -c 'import psycopg' 2>/dev/null; then
    ok "$("$PY" - "$P" <<'PYEOF' 2>&1
import sys, psycopg
c = psycopg.connect(host="127.0.0.1", port=int(sys.argv[1]), user="postgres", password="postgres", dbname="postgres", sslmode="disable")
out = []
with c.cursor() as cur:
    cur.execute("CALL ldbl(%s, NULL)", (21,), prepare=True)
    out.append(repr(cur.fetchone()) + " " + ",".join(d.name for d in cur.description))
    cur.execute("CALL ins(%s, %s)", (70, "py"), prepare=True)
    cur.execute("CALL ins(%s)", (71,))
    cur.execute("SELECT v FROM t WHERE id IN (70, 71) ORDER BY id")
    out.append(",".join(r[0] for r in cur.fetchall()))
c.commit()
print(" ".join(out))
PYEOF
)" "(42, 'v42') x,y py,dflt" "psycopg's CALL with parameters, prepared and not"
else
    # Without psycopg the same messages from the tests' own client: Parse with no types, Bind, Describe, Execute, Sync.
    ok "$(PYTHONPATH="$HERE" python3 - "$P" <<'PYEOF' 2>&1
import sys
from lib_sql_pg import Raw
c = Raw(int(sys.argv[1]), "postgres", "postgres", "postgres")
out = []
rows, err = c.extended("CALL ldbl($1, NULL)", [b"21"])
out.append(err or "(%s, '%s') %s" % (rows[0][0].decode(), rows[0][1].decode(), ",".join(c.columns)))
# A Python int goes as int2, as psycopg sends it, so ins(int, text DEFAULT) is chosen over ins(text).
for sql, ps, ts in (("CALL ins($1, $2)", [b"70", b"py"], [21, 0]), ("CALL ins($1)", [b"71"], [21])):
    _, err = c.extended(sql, ps, types=ts)
    if err:
        out.append(err)
rows, err = c.query("SELECT v FROM t WHERE id IN (70, 71) ORDER BY id")
out.append(err or ",".join(r[0] for r in rows))
print(" ".join(out))
PYEOF
)" "(42, 'v42') x,y py,dflt" "CALL with parameters over the extended protocol, from the tests' own client (no psycopg)"
fi

# ── defaults and named arguments of Lua functions ───────────────────────────
q "CREATE FUNCTION fd(a int, b int DEFAULT 10, c int DEFAULT 100) RETURNS int LANGUAGE lua AS 'return a + b + c'" >/dev/null
ok "$(q "SELECT fd(1), fd(1, 2), fd(1, c => 5), fd(c => 1, a => 2)")" "111|103|16|13" "defaults and named arguments, as SQL's"
ok "$(q "SELECT fd(b => 1)")" "ERROR: function fd(b => integer) does not exist" "a named call missing a parameter"

# ── composite values and polymorphic types, as the same functions in SQL ───
q "CREATE TYPE pair AS (a int, b text)" >/dev/null
q "CREATE FUNCTION mkpair(x int) RETURNS pair LANGUAGE lua AS \$\$ return {a = x, b = 'n' .. x} \$\$" >/dev/null
ok "$(q "SELECT mkpair(3), (mkpair(3)).b, (mkpair(5)).*")" "(3,n3)|n3|5|n5" "a composite result in the select list"
ok "$(q "SELECT * FROM mkpair(4)")" "4|n4" "a composite result in FROM"
q "CREATE FUNCTION takepair(p pair) RETURNS text LANGUAGE lua AS \$\$ return p.b .. p.a \$\$" >/dev/null
ok "$(q "SELECT takepair(ROW(7, 'z')), takepair((8,'y')::pair), takepair(mkpair(9))")" "z7|y8|n99" \
   "a composite argument as a table of its fields, a ROW coerced to it"
q "CREATE FUNCTION ident(x anyelement) RETURNS anyelement LANGUAGE lua AS 'return x'" >/dev/null
ok "$(q "SELECT ident(1), ident(2.5), ident('a'::text), pg_typeof(ident(1::int8))")" "1|2.5|a|bigint" "anyelement in and out"
ok "$(q "SELECT ident('x')")" "ERROR: could not determine polymorphic type because input has type unknown" "anyelement of an unknown literal"
q "CREATE FUNCTION firstof(xs anyarray) RETURNS anyelement LANGUAGE lua AS 'return xs[1]'" >/dev/null
q "CREATE FUNCTION wrap(x anyelement) RETURNS anyarray LANGUAGE lua AS 'return {x, x}'" >/dev/null
ok "$(q "SELECT firstof(ARRAY[4,5]), firstof(ARRAY['p','q']), wrap(3), pg_typeof(wrap(3)), wrap('t'::text)")" \
   "4|p|{3,3}|integer[]|{t,t}" "anyarray to anyelement and back"
q "CREATE FUNCTION pick2(a anyelement, b anyelement) RETURNS anyelement LANGUAGE lua AS 'return b'" >/dev/null
ok "$(q "SELECT pick2(1, 2.5)")" "ERROR: function pick2(integer, numeric) does not exist" "anyelement binds one type"
ok "$(q "SELECT pick2(1, 'x')")" "ERROR: invalid input syntax for type integer: \"x\"" "an unknown literal takes the bound type"
q "CREATE FUNCTION cmp(a anycompatible, b anycompatible) RETURNS anycompatible LANGUAGE lua AS 'return b'" >/dev/null
ok "$(q "SELECT cmp(1, 2.5), pg_typeof(cmp(1, 2.5)), cmp(1, '7'), pg_typeof(cmp(1, '7'))")" "2.5|numeric|7|integer" \
   "anycompatible takes the common type"
ok "$(q "CREATE FUNCTION bad(x int) RETURNS anyelement LANGUAGE lua AS 'return 1'")" "ERROR: cannot determine result data type" \
   "a polymorphic result without a polymorphic input"
q "CREATE FUNCTION nonarr(x anynonarray) RETURNS text LANGUAGE lua AS 'return tostring(x)'" >/dev/null
ok "$(q "SELECT nonarr(ARRAY[1])")" "ERROR: function nonarr(integer[]) does not exist" "anynonarray refuses an array"
ok "$(q "SELECT firstof(1)")" "ERROR: function firstof(integer) does not exist" "anyarray refuses a scalar"

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
