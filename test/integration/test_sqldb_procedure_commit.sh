#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Transaction control in procedures (Postgres 11 on, as 18 has it): COMMIT and ROLLBACK [AND CHAIN] in a PL/pgSQL
# procedure or DO block run at the top level outside a block end its transaction and the body goes on in a new one;
# inside BEGIN, in one of several statements of a query string, in a function called by a query they are 2D000; a
# LANGUAGE sql procedure refuses them with 0A000, SAVEPOINT in PL/pgSQL is 0A000. Lua's sql.exec('COMMIT') follows the
# PL/pgSQL rule, as PL/Python's plpy.commit() does. Each answer is what Postgres 18.7 gives for the same statements.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * COMMIT in a procedure refused (2D000) where Postgres allows it, or accepted inside a block or a query string
#   * a ROLLBACK that takes back what an earlier COMMIT of the same CALL made durable, or keeps what it should drop
#   * an error after a COMMIT that also takes back the committed rows
#   * a variable or INOUT parameter lost across the COMMIT, SET LOCAL outliving it, AND CHAIN not starting another
#   * a nested CALL that cannot commit although its caller may
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_procedure_commit
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2321))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: COMMIT and ROLLBACK in procedures ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# Statements of one session, their rows on one line, an error as its SQLSTATE and message.
q() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=default "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^\|^CONTEXT\|^DETAIL\|^PL/pgSQL\|^SQL ' |
      tr '\n' ' ' | sed 's/ $//'; }
qs() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=verbose "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
       sed -n 's/^ERROR:  \([0-9A-Z]\{5\}\):.*/\1/p' | head -1; }
rows() { q "SELECT array_agg(i ORDER BY i) FROM a"; }

q "CREATE TABLE a (i int)" >/dev/null
q "CREATE PROCEDURE p1() LANGUAGE plpgsql AS \$\$ BEGIN INSERT INTO a VALUES (1); COMMIT; INSERT INTO a VALUES (2);
   ROLLBACK; INSERT INTO a VALUES (3); END \$\$" >/dev/null
ok "$(q "CALL p1()")" "" "CALL of a procedure that commits and rolls back"
ok "$(rows)" "{1,3}" "COMMIT keeps 1, ROLLBACK drops 2, the end commits 3"
ok "$(qs "BEGIN; CALL p1(); ROLLBACK")" "2D000" "inside BEGIN: invalid transaction termination"
ok "$(rows)" "{1,3}" "the refused CALL left nothing"
ok "$(qs "CALL p1(); SELECT 1")" "2D000" "one of several statements of a query string: 2D000"
ok "$(rows)" "{1,3}" "the refused string left nothing"
q "CREATE PROCEDURE p2() LANGUAGE plpgsql AS \$\$ BEGIN INSERT INTO a VALUES (10); COMMIT;
   RAISE EXCEPTION 'boom'; END \$\$" >/dev/null
ok "$(qs "CALL p2()")" "P0001" "an error after the COMMIT"
ok "$(rows)" "{1,3,10}" "what the COMMIT made durable stays"
q "CREATE PROCEDURE p3() LANGUAGE sql AS \$\$ INSERT INTO a VALUES (20); COMMIT; \$\$" >/dev/null
ok "$(q "CALL p3()")" "ERROR: COMMIT is not allowed in an SQL function" "a LANGUAGE sql procedure's COMMIT"
ok "$(qs "CALL p3()")" "0A000" "is 0A000"
q "CREATE PROCEDURE p4() LANGUAGE plpgsql AS \$\$ BEGIN SAVEPOINT x; END \$\$" >/dev/null
ok "$(q "CALL p4()")" "ERROR: unsupported transaction command in PL/pgSQL" "SAVEPOINT in PL/pgSQL: 0A000"
q "DO \$\$ BEGIN INSERT INTO a VALUES (30); COMMIT; INSERT INTO a VALUES (31); ROLLBACK; END \$\$" >/dev/null
ok "$(rows)" "{1,3,10,30}" "a DO block commits and rolls back too"
q "CREATE PROCEDURE inner_p() LANGUAGE plpgsql AS \$\$ BEGIN INSERT INTO a VALUES (41); COMMIT; END \$\$" >/dev/null
q "CREATE PROCEDURE outer_p() LANGUAGE plpgsql AS \$\$ BEGIN INSERT INTO a VALUES (40); CALL inner_p();
   INSERT INTO a VALUES (42); ROLLBACK; END \$\$" >/dev/null
q "CALL outer_p()" >/dev/null
ok "$(rows)" "{1,3,10,30,40,41}" "a nested CALL's COMMIT ends its caller's transaction"
q "CREATE PROCEDURE p5(INOUT x int) LANGUAGE plpgsql AS \$\$ BEGIN x := x + 1; COMMIT; x := x * 10; END \$\$" >/dev/null
ok "$(q "CALL p5(1)")" "20" "an INOUT parameter across the COMMIT"
q "CREATE PROCEDURE p6() LANGUAGE plpgsql AS \$\$ DECLARE t text; BEGIN SET LOCAL application_name = 'inproc';
   COMMIT; t := current_setting('application_name'); RAISE NOTICE 'after commit: %', t; END \$\$" >/dev/null
ok "$(q "CALL p6()")" "NOTICE:  after commit: psql" "SET LOCAL ends with the COMMIT"
q "CREATE PROCEDURE p7() LANGUAGE plpgsql AS \$\$ BEGIN INSERT INTO a VALUES (50); COMMIT AND CHAIN;
   INSERT INTO a VALUES (51); ROLLBACK AND CHAIN; INSERT INTO a VALUES (52); END \$\$" >/dev/null
q "CALL p7()" >/dev/null
ok "$(rows)" "{1,3,10,30,40,41,50,52}" "COMMIT AND CHAIN and ROLLBACK AND CHAIN"
q "CREATE PROCEDURE p8() LANGUAGE plpgsql AS \$\$ BEGIN COMMIT; SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;
   COMMIT AND CHAIN; RAISE NOTICE '%', current_setting('transaction_isolation'); COMMIT;
   RAISE NOTICE '%', current_setting('transaction_isolation'); END \$\$" >/dev/null
ok "$(q "CALL p8()")" "NOTICE:  repeatable read NOTICE:  read committed" \
   "SET TRANSACTION after a COMMIT; AND CHAIN keeps its level, a plain COMMIT does not"
q "CREATE FUNCTION f8() RETURNS int LANGUAGE plpgsql AS \$\$ BEGIN COMMIT; RETURN 1; END \$\$" >/dev/null
ok "$(qs "SELECT f8()")" "2D000" "COMMIT in a function a query calls: 2D000"

# ── Lua, by the PL/pgSQL rule ────────────────────────────────────────────────
q "DELETE FROM a" >/dev/null
q "DO LANGUAGE lua \$\$ sql.exec('INSERT INTO a VALUES (60)'); sql.exec('COMMIT')
   sql.exec('INSERT INTO a VALUES (61)'); sql.exec('ROLLBACK'); sql.exec('INSERT INTO a VALUES (62)') \$\$" >/dev/null
ok "$(rows)" "{60,62}" "Lua's sql.exec('COMMIT') and ('ROLLBACK') in a DO at the top level"
q "CREATE PROCEDURE pl() LANGUAGE lua AS \$\$ sql.exec('INSERT INTO a VALUES (70)'); sql.exec('COMMIT');
   error('late') \$\$" >/dev/null
q "CALL pl()" >/dev/null
ok "$(rows)" "{60,62,70}" "a Lua procedure's COMMIT holds past its error"
ok "$(qs "BEGIN; DO LANGUAGE lua \$\$ sql.exec('COMMIT') \$\$")" "2D000" "Lua in a block: 2D000"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
