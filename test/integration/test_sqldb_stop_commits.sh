#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A stop under a commit load: the commits still waiting on the log are answered as failed while the transactions and
# locks their answers release are still there, so the worker ends without a crash and what it committed adds up.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the store answering its pending commits after the engine freed the transaction manager and the lock manager:
#     the answer reads freed memory (MALLOC_PERTURB_ fills it), the worker dies on SIGSEGV as it stops, and `ls`
#     names the signal as the stop's
#   * a commit answered as done but lost across the stop, or half of one kept: the balances no longer equal the
#     history's deltas (-n, or pgbench truncates pgbench_history before each run)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PGBENCH=$(pg_tool pgbench)
[ -n "$(pg_tool psql)" ] && [ -n "$PGBENCH" ] || { echo "  SKIP: psql and pgbench (postgresql-NN) are required"; exit 0; }

daemon_isolate sqldb_stop_commits
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2317))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a stop under a commit load ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
# Freed memory filled, so an answer that reads it faults rather than reading what was there.
export MALLOC_PERTURB_=165
daemon_start "$BIN"
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
"$BIN" create sql sc -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$T/sc" --fsync always -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --fsync always starts"
sql_ready "$P" >/dev/null 2>&1
q() { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
"$PGBENCH" -i -s 1 -h 127.0.0.1 -p "$P" -U postgres postgres >/dev/null 2>&1
ok "$?" 0 "pgbench -i loads"

crashed=""
for i in 1 2 3 4 5; do
    "$PGBENCH" -n -N -c 32 -j 4 -T 30 -h 127.0.0.1 -p "$P" -U postgres postgres >/dev/null 2>&1 &
    PB=$!
    sleep 2
    why=$(runtime_stop_reaped "$BIN" sc)
    [ -n "$why" ] && crashed+="stop $i: $why; "
    wait "$PB" 2>/dev/null
    "$BIN" start sc >/dev/null 2>&1
    sql_ready "$P" >/dev/null 2>&1
done
ok "${crashed:-none}" none "five stops under 32 committing clients end without a signal"
ok "$(grep -c 'killed by signal' "$SOCKETLEY_DLOG" 2>/dev/null)" 0 "and the daemon's log names none"
ok "$(q "SELECT (SELECT sum(abalance) FROM pgbench_accounts) = (SELECT coalesce(sum(delta), 0) FROM pgbench_history)")" t \
   "the balances add up to the history's deltas after the stops"
ok "$(q "SELECT count(*) > 0 FROM pgbench_history")" t "and the load committed between the stops"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
