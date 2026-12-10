#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# An aggregate stepped row by row over a batch: each row's group state, NULL arguments kept by an aggregate that
# takes them and skipped by a strict one, states of bytes, numerics and ranges.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a NULL argument skipped where the aggregate is not strict (array_agg, json_agg), or stepped where it is
#   * a row's step applied to another group's state
#   * a state of bytes not kept from one step to the next
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_agg_step
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2335))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: aggregate steps over a batch ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^' | tr '\n' ' ' | sed 's/ $//'; }

q "CREATE TABLE ag AS SELECT i % 4 AS g, CASE WHEN i % 5 = 0 THEN NULL ELSE 'x' || i END AS t, CASE WHEN i % 7 = 0 THEN NULL ELSE int4range(i, i + 2) END AS r, (i / 3.0)::numeric AS n FROM generate_series(1, 600) i" >/dev/null

ok "$(q "SELECT g, array_length(array_agg(t), 1), length(string_agg(t, '')), json_array_length(json_agg(t)), count(t), lower(range_agg(r)), upper(range_agg(r)), avg(n)::numeric(10,4) FROM ag GROUP BY g ORDER BY g")" \
   "0|150|458|150|120|4|602|100.6667 1|150|458|150|120|1|599|99.6667 2|150|458|150|120|2|600|100.0000 3|150|458|150|120|3|601|100.3333" \
   "aggregates of four groups over three batches: NULLs kept by the ones that take them, skipped by the strict ones"
ok "$(q "SELECT count(*) FILTER (WHERE x IS NULL) FROM (SELECT g, string_agg(t, ',') FILTER (WHERE g > 9) AS x FROM ag GROUP BY g) s")" "4" \
   "a FILTER no row passes leaves the state NULL"

echo ""
echo "aggregate steps: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
