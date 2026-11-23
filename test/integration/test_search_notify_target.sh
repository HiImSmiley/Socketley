#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: search://<runtime>/<index> in --notify-targets -- each event a document of another search
# runtime's index, and an event made while that runtime is stopped delivered once it is back.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an event not made a document, or not searchable by what it says
#   * an event lost while its target is stopped
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_notify_target
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE+1972)); P2=$((SL_PORT_BASE+1973))
trap daemon_stop EXIT

echo "=== Integration: events into a search index ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'ev search://s2/events\n' > "$T/targets"
"$BIN" create search s2 -p "$P2" --keys "$T/keys" --dir "$T/s2" -s >/dev/null 2>&1 || bad "create s2" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search s1 -p "$P1" --keys "$T/keys" --dir "$T/s1" --notify-targets "$T/targets" -s >/dev/null 2>&1 || bad "create s1" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P1"; wait_health "$P2"
api "$P1" POST /indexes/x/documents --data '[{"id":1,"t":"hello"}]' >/dev/null
n=""; for _ in $(seq 1 100); do n=$(api "$P2" GET /indexes/events/stats | jq_py 'print(d.get("numberOfDocuments",0))'); [ "${n:-0}" -ge 1 ] && break; sleep 0.1; done
same "a task's end is a document of the target index" "$([ "${n:-0}" -ge 1 ] && echo yes)" "yes"
same "searchable by what it says" "$(api "$P2" POST /indexes/events/search --data '{"q":"succeeded"}' | jq_py 'print(len(d["hits"]) >= 1)')" "True"
"$BIN" stop s2 >/dev/null 2>&1
api "$P1" POST /indexes/x/documents --data '[{"id":2,"t":"again"}]' >/dev/null
sleep 1
"$BIN" start s2 >/dev/null 2>&1; wait_health "$P2"
m=""; for _ in $(seq 1 300); do m=$(api "$P2" GET /indexes/events/stats | jq_py 'print(d.get("numberOfDocuments",0))'); [ "${m:-0}" -gt "${n:-0}" ] && break; sleep 0.1; done
same "an event made while the target was stopped arrives after" "$([ "${m:-0}" -gt "${n:-0}" ] && echo yes)" "yes"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 3 ] || exit 1
