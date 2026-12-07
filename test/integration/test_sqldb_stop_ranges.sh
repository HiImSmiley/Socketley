#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A stop while other shards' split ranges run here: the sessions that read them end before the engines they read close,
# so a shard ends without a crash and starts again with its answers unchanged.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a range's session (or a participant's) kept past the engines' close: its rollback reads the closed engine's
#     transactions (MALLOC_PERTURB_ fills them), the shard dies on SIGSEGV as it stops, and `ls` names the signal
#   * the stops not landing while ranges run: no range ran on another shard, so the first check proves nothing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sqldb_stop_ranges
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2326))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a stop while split ranges run ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
# Freed memory filled, so a rollback that reads it faults rather than reading what was there.
export MALLOC_PERTURB_=165
daemon_start "$BIN"
"$BIN" create sql sr -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1
q() { SQL_PSQL_TIMEOUT=120 sql_psql "$P" app app-pw r "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
stat_sum() { "$BIN" stats sr 2>/dev/null | awk -F: -v k="$1" '$1 == k { s += $2 } END { print s + 0 }'; }
# A connection on each shard asks for its mirror, which a range needs.
warm() { local pids=() _; for _ in $(seq 1 24); do q "SELECT 1" >/dev/null & pids+=($!); done; wait "${pids[@]}"; sleep 1; }

sql_psql "$P" app app-pw postgres "CREATE DATABASE r" >/dev/null
q "CREATE TABLE ga (id int PRIMARY KEY, a int, b int NOT NULL)" \
  "INSERT INTO ga SELECT g, g % 7, (g % 100003) * 7919 % 100003 FROM generate_series(1, 400000) g" "ANALYZE ga" >/dev/null
want=$(q "SELECT count(*), sum(b) FROM ga")
# Work on every row keeps each range running long enough for a stop to land inside one.
reader() { local end=$((SECONDS + 6)); while [ $SECONDS -lt $end ]; do
    q "SELECT count(*) FROM ga WHERE md5(b::text) < '8'" >/dev/null; done; }

crashed=""; ran=0
for i in 1 2 3 4 5 6 7 8; do
    warm
    pids=(); for _ in 1 2 3 4 5 6 7 8; do reader & pids+=($!); done
    sleep 1.5
    ran=$((ran + $(stat_sum db_ranges_run_for_others)))
    why=$(runtime_stop_reaped "$BIN" sr)
    [ -n "$why" ] && crashed+="stop $i: $why; "
    wait "${pids[@]}" 2>/dev/null
    "$BIN" start sr >/dev/null 2>&1
    sql_ready "$P" >/dev/null 2>&1
done
ok "${crashed:-none}" none "eight stops while ranges run on the other shards end without a signal"
ok "$([ "$ran" -gt 0 ] && echo yes || echo "no ($ran)")" yes "and ranges ran for other shards before the stops"
ok "$(grep -c 'killed by signal' "$SOCKETLEY_DLOG" 2>/dev/null)" 0 "the daemon's log names no signal"
ok "$(q "SELECT count(*), sum(b) FROM ga")" "$want" "the table answers as before the stops"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
