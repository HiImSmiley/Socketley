#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# An INSERT ... SELECT's bare literals take the target column's type, as Postgres 18.7's transformInsertStmt leaves
# them unknown until then: NULL and a string into jsonb, int[] and a subscripted slot; and where Postgres has made
# them text first -- DISTINCT, a GROUP BY on them, a UNION's sides, a cast -- the same refusal.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the source's output literals resolved to text before the insert (42804 for NULL into jsonb)
#   * DISTINCT or GROUP BY on an unknown literal grouping on an unknown type instead of refusing as Postgres does
#   * a UNION's NULLs or an explicit ::text cast taken as unknown and accepted
#   * a source with fewer columns than the table refused, its count taken before the omitted columns are dropped
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_insert_select
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2299))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: INSERT ... SELECT's unknown literals ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | sed 's/^ERROR:  /ERROR: /' | head -1; }

q "CREATE TABLE ut (a int, b jsonb, c text, d int[])" >/dev/null
ok "$(q "INSERT INTO ut SELECT 1, NULL, 'x', NULL")" "" "NULL into jsonb and int[]"
ok "$(q "INSERT INTO ut SELECT 2, '{\"k\":1}', 'y', '{1,2}'")" "" "strings into jsonb and int[]"
ok "$(q "INSERT INTO ut SELECT g, '{\"k\":3}', 'w', NULL FROM generate_series(4, 5) g ORDER BY 1")" "" "with an ORDER BY on another column"
ok "$(q "INSERT INTO ut SELECT DISTINCT 3, '{\"k\":2}', 'z', '{3}'")" \
   "ERROR: column \"b\" is of type jsonb but expression is of type text" "DISTINCT makes them text"
ok "$(q "INSERT INTO ut SELECT 6, '{\"k\":3}', 'q', NULL GROUP BY 2")" \
   "ERROR: column \"b\" is of type jsonb but expression is of type text" "a GROUP BY on one makes it text"
ok "$(q "INSERT INTO ut SELECT 8, NULL UNION ALL SELECT 9, NULL")" \
   "ERROR: column \"b\" is of type jsonb but expression is of type text" "a UNION's sides are text"
ok "$(q "INSERT INTO ut SELECT 10, '1'::text")" \
   "ERROR: column \"b\" is of type jsonb but expression is of type text" "a cast to text stays text"
ok "$(q "INSERT INTO ut SELECT 11")" "" "fewer expressions than the table's columns"
ok "$(q "SELECT string_agg(a || ':' || coalesce(b::text, '-') || ':' || coalesce(c, '-') || ':' || coalesce(d::text, '-'), ' ' ORDER BY a) FROM ut")" \
   '1:-:x:- 2:{"k": 1}:y:{1,2} 4:{"k": 3}:w:- 5:{"k": 3}:w:- 11:-:-:-' "the rows as Postgres holds them"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
