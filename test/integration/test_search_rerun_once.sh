#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a worker killed at the worst moment leaves behind, each state made by hand as the crash
# leaves it (the worker killed with -9, then the task's last line taken out of tasks.log, as when the kill came after
# the work and before the line) -- a task whose work the disk holds is not done a second time, a line torn in the
# middle loses no task after it, and a task a client was told of is there after the kill.  And a dump that does not
# hold an index's documents in memory.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * swap-indexes run again at the start after its directories were exchanged: the indexes back where they were
#   * a rename by swap-indexes whose index is not found under either name after the kill
#   * documents/edit run again over documents it already edited (a counter raised twice)
#   * a task line appended to the rest of a torn one, so the task is gone at the next start
#   * 202 with a task uid sent before the task's line is written (--fsync always): the documents never indexed
#   * a dump built as one string of every document of an index
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_rerun_once
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1987))
trap daemon_stop EXIT

echo "=== Integration: a task is done once, whenever its worker is killed ==="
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
# unfinish <uid>: the task as tasks.log holds it when the worker died after its work and before its last line.
unfinish() {
    python3 - "$T/s/tasks.log" "$1" <<'PY'
import json, sys
path, uid = sys.argv[1], int(sys.argv[2])
keep = []
for line in open(path, encoding="utf-8"):
    try:
        t = json.loads(line).get("task", {})
    except Exception:
        keep.append(line); continue
    if t.get("uid") == uid and t.get("status") in ("succeeded", "failed"):
        continue
    keep.append(line)
open(path, "w", encoding="utf-8").write("".join(keep))
PY
}
add() { wait_task "$P" "$(api "$P" POST "/indexes/$1/documents?primaryKey=id" --data "$2" | task_of)" >/dev/null; }
from() { api "$P" GET "/indexes/$1/documents/1" | jq_py 'print(d.get("from"))'; }
status() { api "$P" GET "/tasks/$1" | jq_py 'print(d.get("status"))'; }

# ---- swap-indexes ----
add a '[{"id":1,"from":"a"}]'; add b '[{"id":1,"from":"b"}]'; add c '[{"id":1,"from":"c"}]'
cp "$T/s/indexes.json" "$T/indexes.before"
t=$(api "$P" POST /swap-indexes --data '[{"indexes":["a","b"]},{"indexes":["c","d"],"rename":true}]' | task_of)
same "a swap and a rename succeed" "$(wait_task "$P" "$t") $(from a) $(from b) $(from d)" "succeeded b a c"
killed; unfinish "$t"; cp "$T/indexes.before" "$T/s/indexes.json"; again
same "killed before the swap's last line, the indexes are exchanged once" "$(from a) $(from b)" "b a"
same "the renamed index is found under its new name, not its old" "$(from d) $(api "$P" GET /indexes/c -o /dev/null -w '%{http_code}')" "c 404"
same "and the swap's task is done" "$(status "$t")" "succeeded"
t2=$(api "$P" POST /swap-indexes --data '[{"indexes":["a","b"]}]' | task_of)
same "a later swap exchanges them again" "$(wait_task "$P" "$t2") $(from a) $(from b)" "succeeded a b"

# ---- documents/edit ----
api "$P" PATCH /experimental-features --data '{"editDocumentsByFunction":true}' >/dev/null
add n '[{"id":1,"count":1},{"id":2,"count":10}]'
t=$(api "$P" POST /indexes/n/documents/edit --data '{"function":"doc.count = doc.count + 1"}' | task_of)
counts() { api "$P" POST /indexes/n/documents/fetch --data '{}' | jq_py 'print(sorted(x["count"] for x in d["results"]))'; }
same "an edition raises each counter" "$(wait_task "$P" "$t") $(counts)" "succeeded [2, 11]"
killed; unfinish "$t"; again
same "killed before the edition's last line, each counter was raised once" "$(counts)" "[2, 11]"
same "and the edition's task is done" "$(status "$t")" "succeeded"

# ---- a line torn in the middle, and a task a client was told of ----
killed
printf '{"task":{"uid":99999,"indexUid":"torn","status":"enq' >> "$T/s/tasks.log"
again
python3 -c 'import json; print(json.dumps([{"id": i, "pad": "x" * (1 << 20)} for i in range(24)]))' > "$T/big"
t=$(api "$P" POST '/indexes/told/documents?primaryKey=id' --data-binary @"$T/big" | task_of)
killed
again
same "a task whose uid a client was told is there after a kill -9, behind a torn line too" "$([ -n "$t" ] && echo told) $(status "$t")" "told succeeded"
same "with its documents" "$(wait_docs "$P" told 24)" "24"

# ---- a dump ----
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
last = None
for b in range(12):
    c.request("POST", "/indexes/big/documents?primaryKey=id", json.dumps([{"id": b * 8 + i, "pad": "y" * (1 << 20)} for i in range(8)]), h)
    last = json.loads(c.getresponse().read())["taskUid"]
for _ in range(900):
    c.request("GET", "/tasks/%d" % last, headers=h)
    if json.loads(c.getresponse().read()).get("status") in ("succeeded", "failed"):
        break
    time.sleep(0.1)
PY
same "an index of 96 MiB of documents" "$(wait_docs "$P" big 96)" "96"
# Its RAM segments written out and the worker started anew, so what the dump reads comes from the files.
wait_task "$P" "$(api "$P" POST /indexes/big/compact | task_of)" >/dev/null
"$BIN" stop s >/dev/null 2>&1; again
pid=$(worker)
kb() { awk -v k="$1:" '$1 == k { print $2 }' "/proc/$pid/status"; }
echo 5 > "/proc/$pid/clear_refs" 2>/dev/null
before=$(kb VmRSS)
t=$(api "$P" POST /dumps | task_of)
same "a dump is made" "$(wait_task "$P" "$t")" "succeeded"
grew=$(( ($(kb VmHWM) - before) / 1024 ))
[ "$grew" -lt 48 ] && ok "the worker grew by $grew MiB making it, not by the index" || bad "a dump of 96 MiB of documents" "the worker grew by $grew MiB"
same "and holds every document of every index" "$(cat "$T"/s/dumps/*/indexes/big/documents.jsonl | wc -l) $(cat "$T"/s/dumps/*/indexes/n/documents.jsonl | wc -l)" "96 2"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
