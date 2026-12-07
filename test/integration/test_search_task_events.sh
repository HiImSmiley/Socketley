#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: GET /tasks/events, the tasks as Server-Sent Events -- each task that ends an event with its id, a
# comment to keep a quiet stream alive, Last-Event-ID resuming, a reset for an id it does not hold, a key asked for.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a task's end not sent, or sent without its id and status as the event's name
#   * a quiet stream left without a keepalive
#   * a resumed stream sending again what came before Last-Event-ID, or nothing after it
#   * an id from another run resumed rather than reset
#   * the stream open without a key
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_task_events
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1974))
trap 'kill $CP 2>/dev/null; daemon_stop' EXIT
CP=""

echo "=== Integration: task events as Server-Sent Events ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
curl -s -N -H "Authorization: Bearer $SKEY" --max-time 40 "http://127.0.0.1:$P/tasks/events" > "$T/stream" &
CP=$!
sleep 0.5
api "$P" POST /indexes/x/documents --data '[{"id":1}]' >/dev/null
# Eleven quiet seconds for the keepalive, then the second task, its event waited for rather than a second slept.
sleep 11
api "$P" POST /indexes/x/documents --data '[{"id":2}]' >/dev/null
for _ in $(seq 1 200); do [ "$(grep -c '^event: succeeded' "$T/stream")" -ge 2 ] && break; sleep 0.1; done
kill "$CP" 2>/dev/null
same "each task's end is an event named by its status" "$(grep -c '^event: succeeded' "$T/stream")" "2"
same "with its number as the id" "$(grep '^id:' "$T/stream" | tr '\n' ' ')" "id: 1 id: 2 "
same "a quiet stream is kept alive" "$([ "$(grep -c '^: ping' "$T/stream")" -ge 1 ] && echo yes)" "yes"
same "Last-Event-ID resumes after it" "$(curl -s -N -H "Authorization: Bearer $SKEY" -H 'Last-Event-ID: 1' --max-time 2 "http://127.0.0.1:$P/tasks/events" | grep -E '^(id|event):' | tr '\n' ' ')" "id: 2 event: succeeded "
same "an id it does not hold is a reset" "$(curl -s -N -H "Authorization: Bearer $SKEY" -H 'Last-Event-ID: 999' --max-time 2 "http://127.0.0.1:$P/tasks/events" | grep -E '^event:' | tr '\n' ' ')" "event: reset "
same "no key, no stream" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$P/tasks/events")" "401"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 6 ] || exit 1
