#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: tasks.log and the bodies finished tasks hold stay bounded in normal running -- the log is rewritten
# as it grows by two lines a task, a document's body is let go once newer writes pass it, and a megabyte write does
# not stay in the log and in memory once the bodies held pass their bound.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a threshold that two lines a task never reaches (lines > 2 * tasks + 4096): the log is never rewritten
#   * a deleted document's text kept in tasks.log for ever, against the deletion it was meant to honour
#   * bodies held by count alone: 100 one-megabyte writes kept whole in the log and in RAM
#   * a rewrite that loses the tasks: their count and the newest task's status read back after a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_tasks_log
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1988))
trap daemon_stop EXIT

echo "=== Integration: tasks.log and held bodies stay bounded ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
LOG="$T/s/tasks.log"

wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":"gone","t":"secretmarkerword"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" DELETE /indexes/d/documents/gone | task_of)" >/dev/null
# 6000 small writes on one connection, each its own task.
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
for i in range(6000):
    c.request("POST", "/indexes/d/documents", json.dumps([{"id": i, "t": "row %d" % i}]), h)
    c.getresponse().read()
PY
wait_idle "$P"
lines=$(wc -l < "$LOG")
[ "$lines" -lt 9000 ] && ok "tasks.log is rewritten as it grows ($lines lines for 6002 tasks)" \
    || bad "tasks.log is rewritten as it grows" "$lines lines for 6002 tasks"
same "the deleted document's text is gone from it" "$(grep -c secretmarkerword "$LOG")" "0"
same "every task is still listed" "$(api "$P" GET '/tasks?limit=1' | jq_py 'print(d["total"])')" "6002"

# 100 writes of a megabyte each: past the bound of held bodies, the older ones go from the log and from memory.
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
for i in range(100):
    c.request("POST", "/indexes/big/documents", json.dumps([{"id": i, "t": ("w%03d " % i) * 200000}]), h)
    c.getresponse().read()
PY
wait_idle "$P" || bad "the 100 writes are done" "$(api "$P" GET '/tasks?statuses=enqueued,processing' | jq_py 'print(d.get("total"))') left"
# The rewrite is written behind the last task's line, on the log's own thread: waited for, not raced.
f=$(build_cost); [ "$f" -gt 10 ] && f=10
size=0; for _ in $(seq 1 $((100 * f))); do size=$(stat -c %s "$LOG"); [ "$size" -lt $((48 << 20)) ] && break; sleep 0.1; done
[ "$size" -lt $((48 << 20)) ] && ok "100 MB of writes leave the log under 48 MB ($((size >> 20)) MB)" \
    || bad "100 MB of writes leave the log under 48 MB" "$((size >> 20)) MB"

"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "after a restart the tasks are all there and the newest one finished" "$(api "$P" GET '/tasks?limit=1' | jq_py 'print(d["total"], d["results"][0]["status"])')" "6102 succeeded"
same "and the documents are found" "$(api "$P" GET /indexes/d/stats | jq_py 'print(d["numberOfDocuments"])') $(api "$P" GET /indexes/big/stats | jq_py 'print(d["numberOfDocuments"])')" "6000 100"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
