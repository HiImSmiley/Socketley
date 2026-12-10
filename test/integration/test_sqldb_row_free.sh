#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A step of an expression that reads no row (a stable call of constants, parameters or the outer row) is computed
# once per batch of 256 rows and copied to the rest: the values each row gets, and the rows a CASE branch keeps.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the once-computed value copied to too few rows of a batch, or into rows of another branch
#   * a row-free step run on a row its CASE branch does not take (an error the branch guards raised)
#   * a step computed on the first row of the batch rather than the first row of its mask
#   * the outer row's value kept from one run of a correlated sub-select to the next
#   * a parameter's value kept from one EXECUTE of a prepared statement to the next
#   * a stored range check's other side kept from one rescan of a LATERAL scan to the next
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_row_free
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2310))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: row-free steps computed once per batch ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^' | tr '\n' ' ' | sed 's/ $//'; }

q "CREATE FUNCTION plus(a int, b int) RETURNS int LANGUAGE lua STABLE AS 'return a + b'" >/dev/null
q "CREATE FUNCTION boom(a int) RETURNS int LANGUAGE lua STABLE AS 'error(\"boom\", 0)'" >/dev/null
q "CREATE TABLE r (i int, r tstzrange)" >/dev/null
q "INSERT INTO r SELECT i, tstzrange('2020-01-01'::timestamptz + i * interval '1 minute', '2020-01-01'::timestamptz + (i + 1) * interval '1 minute') FROM generate_series(1, 1000) i" >/dev/null

# 600 rows: three batches, the last one short.
ok "$(q "SELECT sum(a + plus(2, 3)) FROM generate_series(1, 600) a")" "183300" "a stable call of constants: every row of every batch gets its value"
ok "$(q "SELECT sum(CASE WHEN a > 1000 THEN boom(1) ELSE a END) FROM generate_series(1, 600) a")" "180300" \
   "a row-free call in a branch no row takes is never run"
ok "$(q "SELECT sum(CASE WHEN a % 2 = 0 THEN a ELSE plus(1, 1) END) FROM generate_series(1, 600) a")" "90900" \
   "a row-free call in a branch fills that branch's rows alone"
ok "$(q "SELECT sum(CASE WHEN a = 600 THEN plus(a, 0) + plus(7, 0) ELSE 0 END) FROM generate_series(1, 600) a")" "607" \
   "a branch whose one row is the batch's last"
ok "$(q "SELECT sum((SELECT plus(t.a, 1))) FROM generate_series(1, 600) AS t(a)")" "180900" \
   "the outer row's value is read again by each run of a correlated sub-select"
ok "$(q "SELECT count(*) FROM r WHERE r && tstzrange('2020-01-01'::timestamptz + 5 * interval '1 minute', '2020-01-01'::timestamptz + 65 * interval '1 minute')")" \
   "60" "a stable range of constants over a scan"
ok "$(q "PREPARE p(int) AS SELECT count(*) FROM r WHERE r && tstzrange('2020-01-01'::timestamptz + \$1 * interval '1 minute', '2020-01-01'::timestamptz + (\$1 + 60) * interval '1 minute'); EXECUTE p(5); EXECUTE p(970); EXECUTE p(2000)")" \
   "60 31 0" "a parameter's range is computed again for each EXECUTE"
ok "$(q "SELECT count(*) FILTER (WHERE now() > '2000-01-01'), sum(CASE WHEN now() > '2000-01-01' THEN a END), sum(CASE WHEN a % 3 = 0 THEN plus(plus(1, 2), plus(3, 4)) - 10 + a END) FROM generate_series(1, 600) a")" \
   "600|180300|60300" "row-free steps only row-free steps read: the result, a CASE's test and a branch's sum still see every row"
ok "$(q "PREPARE pc(int) AS SELECT sum(CASE WHEN plus(\$1, 0) > 5 THEN a ELSE 0 END) FROM generate_series(1, 600) a; EXECUTE pc(9); EXECUTE pc(1); EXECUTE pc(9); EXECUTE pc(1)")" \
   "180300 0 180300 0" "a CASE whose test is a row-free call of a parameter: every row sees the test of this EXECUTE"

q "CREATE TABLE rr (i int, r int8range)" >/dev/null
q "INSERT INTO rr SELECT i, CASE WHEN i % 7 = 0 THEN NULL ELSE int8range(i, i + 10) END FROM generate_series(1, 1000) i" >/dev/null
ok "$(q "SELECT (SELECT count(*) FROM rr WHERE r && int8range(100, 150)), (SELECT count(*) FROM rr WHERE r @> int8range(120, 125)), (SELECT count(*) FROM rr WHERE r << int8range(100, 150)), (SELECT count(*) FROM rr WHERE r >> int8range(100, 150)), (SELECT count(*) FROM rr WHERE r &< int8range(100, 150)), (SELECT count(*) FROM rr WHERE r &> int8range(100, 150)), (SELECT count(*) FROM rr WHERE r <@ int8range(100, 200)), (SELECT count(*) FROM rr WHERE r && int8range(100, 150) AND i % 2 = 0), (SELECT count(*) FROM rr WHERE r && NULL::int8range)")" \
   "50|5|78|730|120|773|78|25|0" "a stored range column against a range no row changes, compared on its stored bytes: each relation, NULL rows, inside an AND, a NULL side"
ok "$(q "SELECT string_agg((SELECT count(*) FROM rr WHERE r && int8range(o * 100, o * 100 + 50))::text, ' ' ORDER BY o) FROM generate_series(1, 3) o")" \
   "50 51 51" "a stored range check whose other side reads the outer row is computed again for each outer row"
ok "$(q "SELECT string_agg(o::text || ':' || c::text, ' ' ORDER BY o) FROM generate_series(1, 3) o, LATERAL (SELECT count(*) c FROM rr WHERE rr.r && int8range(o * 100, o * 100 + 50)) l")" \
   "1:50 2:51 3:51" "a LATERAL scan run again for each outer row checks its stored ranges against that row's range"
echo ""
echo "row-free: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
