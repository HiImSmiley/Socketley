#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: documents sent to an index are written to the disk once, not once in tasks.log and again in the
# index's journal.
#
# A task's line in tasks.log holds what it was sent, synced before the task runs.  The journal then held the same
# documents a second time, written out of their trees on the loop and synced again (audits search-a O3, search-b H7).
# With --fsync always and no on_index script the journal's record now names the tasks, and a start makes the batch
# again from their lines.  The tasks it names keep what they were sent until a segment file holds the documents.
#
#   * once     the journal growing by the size of what was sent
#   * again    documents not there after a kill -9, when only the journal's names and tasks.log hold them
#   * rewrite  tasks.log rewritten without what a named task was sent, so a start after it has nothing to make
#              the batch from
#   * deleted  a task deleted (DELETE /tasks) while the journal still names it, and its documents gone at the next start
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_journal_names
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1989))
trap daemon_stop EXIT

echo "=== Integration: documents are written once, the journal naming their tasks ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --fsync always -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
worker() { ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1; }
killed() {
    local pid; pid=$(worker)
    [ -n "$pid" ] && kill -9 "$pid"
    for _ in $(seq 1 50); do [ -z "$(worker)" ] && break; sleep 0.1; done
}
again() { "$BIN" start s >/dev/null 2>&1; wait_health "$P"; wait_idle "$P"; }
journal_bytes() { local n=0 f; for f in "$T/s/indexes/$1"/journal.*; do [ -e "$f" ] && n=$((n + $(stat -c %s "$f"))); done; echo "$n"; }
text_of() { api "$P" GET "/indexes/$1/documents/$2" | jq_py 'print(d.get("n"), len(d.get("text", "")))'; }

# ---- once ----
python3 -c 'import json; print(json.dumps([{"id": i, "n": i, "text": ("word%d " % i) * 80} for i in range(4000)]))' > "$T/big"
sent=$(stat -c %s "$T/big")
before=$(journal_bytes big)
same "four thousand documents are indexed" "$(wait_task "$P" "$(api "$P" POST '/indexes/big/documents?primaryKey=id' --data-binary @"$T/big" | task_of)") $(wait_docs "$P" big 4000)" "succeeded 4000"
grew=$(( $(journal_bytes big) - before ))
[ "$grew" -gt 0 ] && [ "$grew" -lt $((sent / 10)) ] && ok "once: the journal grew by $grew bytes for $sent sent" \
    || bad "once" "the journal grew by $grew bytes for the $sent bytes sent: the documents are in it a second time (or nothing was journaled)"

# ---- again ----
killed; again
same "again: every document is there after a kill -9" "$(wait_docs "$P" big 4000) $(text_of big 3999)" "4000 3999 720"

# ---- rewrite: enough tasks that tasks.log is written anew, while the journal still names the first ----
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=120)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
last = None
for i in range(2300):
    c.request("POST", "/indexes/small/documents?primaryKey=id", json.dumps([{"id": i, "n": i, "text": "small %d" % i}]), h)
    last = json.loads(c.getresponse().read())["taskUid"]
for _ in range(1200):
    c.request("GET", "/tasks/%d" % last, headers=h)
    if json.loads(c.getresponse().read()).get("status") in ("succeeded", "failed"):
        break
    time.sleep(0.05)
PY
same "many small tasks are done" "$(wait_docs "$P" small 2300 300)" "2300"
same "tasks.log was written anew meanwhile" "$(head -c 9 "$T/s/tasks.log")" '{"floor":'
killed; again
same "rewrite: after it and a kill -9, the documents the journal names are there" "$(wait_docs "$P" big 4000) $(wait_docs "$P" small 2300) $(text_of small 2299 | cut -d' ' -f1)" "4000 2300 2299"

# ---- deleted ----
t=$(api "$P" DELETE '/tasks?statuses=succeeded' | task_of)
same "the finished tasks are deleted" "$(wait_task "$P" "$t")" "succeeded"
left=$(api "$P" GET '/tasks?limit=1&types=documentAdditionOrUpdate' | jq_py 'print(d.get("total"))')
same "none of them is listed" "$left" "0"
killed; again
same "deleted: their documents are there after a kill -9" "$(wait_docs "$P" big 4000) $(wait_docs "$P" small 2300) $(text_of big 17 | cut -d' ' -f1)" "4000 2300 17"
wait_task "$P" "$(api "$P" POST '/indexes/big/documents?primaryKey=id' --data '[{"id":4000,"n":4000,"text":"after"}]' | task_of)" >/dev/null
killed; again
same "and a write after it survives one too" "$(wait_docs "$P" big 4001)" "4001"

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
