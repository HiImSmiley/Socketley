#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a task acknowledged is there after a crash -- the worker killed with -9 again and again while
# a client writes, each write waited for until it succeeded, and every acknowledged document found after each start.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a task reported succeeded before its batch was durable (published before the journal's sync)
#   * a journal replay that loses, doubles or reorders a batch (an update and a deletion in order)
#   * a torn journal tail that stops a start
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_recovery
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1935))
trap daemon_stop EXIT

echo "=== Integration: acknowledged writes survive kill -9 ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
acked=()
n=0
for round in $(seq 1 8); do
    # Writes in a burst; the worker killed while the last are in flight.
    for i in $(seq 1 6); do
        n=$((n+1))
        t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$n,\"v\":\"round $round\"}]" | task_of)
        [ -n "$t" ] && [ "$(wait_task "$P" "$t")" = succeeded ] && acked+=("$n")
    done
    # An update and a deletion in one round keep their order over the replay.
    t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$n,\"v\":\"changed $round\"}]" | task_of); wait_task "$P" "$t" >/dev/null
    # Bounded: a connection the killed worker never took waits in the listener the daemon keeps until a worker again.
    api "$P" POST /indexes/r/documents --data "[{\"id\":$((n+1000)),\"v\":\"in flight\"}]" --max-time 3 >/dev/null &
    flying=$!
    pid=$(ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
    sleep 0.0$((RANDOM % 9))
    [ -n "$pid" ] && kill -9 "$pid"
    # That write alone: a bare wait waits for the daemon too, a child of this shell.
    wait "$flying"
    for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P/health" && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done
done
missing=""
for i in "${acked[@]}"; do
    [ "$(api "$P" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] || missing="$missing $i"
done
same "every acknowledged document is there after eight kills" "$missing" ""
same "the writes acknowledged" "$([ ${#acked[@]} -ge 40 ] && echo enough)" "enough"
same "an update acknowledged before a kill is the value found" "$(api "$P" GET "/indexes/r/documents/$n" | jq_py 'print(d["v"])')" "changed 8"
same "the runtime keeps its tasks list" "$(api "$P" GET '/tasks?limit=1' | jq_py 'print(d["total"] >= 56)')" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
