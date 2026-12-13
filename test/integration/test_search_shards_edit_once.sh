#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: documents/edit on an index in partitions (--shards) is done once, whenever its workers are killed.
#
# With one shard an edition's journal record names its task.  In partitions there is no journal: each partition takes
# its share of the changes on its own shard and makes it durable on its own, so a run after a crash ran the function
# again over documents some partitions had already edited.  Now the changes the function made are kept whole beside
# the index (edition.todo) before any partition takes them, and the task is named there (applied-task) once all have.
# Each state is made by hand as the crash leaves it: the workers killed with -9, the task's last line taken out of
# tasks.log, and for the earlier state the files beside the index put back as they were then.
#
#   * named    killed after every partition took the changes and before the task's last line: a counter raised twice
#   * kept     killed while partitions were taking them: the function run again over what it had already edited,
#              where the changes it made the first time are what the other partitions are owed
#   * gone     edition.todo left beside the index after its task ended
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_shards_edit_once
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1987))
trap daemon_stop EXIT

echo "=== Integration: an edition of an index in partitions is done once ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'n private partitions=2\nm private partitions=2\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --shards 2 --fsync always -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
workers() { ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | sort -u; }
killed() {
    local pid
    for pid in $(workers); do kill -9 "$pid" 2>/dev/null; done
    for _ in $(seq 1 50); do [ -z "$(workers)" ] && break; sleep 0.1; done
}
again() { "$BIN" start s >/dev/null 2>&1; wait_health "$P"; wait_idle "$P"; }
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
status() { api "$P" GET "/tasks/$1" | jq_py 'print(d.get("status"))'; }
# The changes are let go once the partitions said they hold them, which may come a little after the task's status.
gone_of() { for _ in $(seq 1 100); do [ -e "$T/s/indexes/$1/edition.todo" ] || return 0; sleep 0.1; done; }
# wait_task gives up after ten seconds, which thirty thousand documents may pass.
wait_long() { local s="" i; for i in 1 2 3 4 5 6 7 8 9; do s=$(wait_task "$P" "$1"); [ "$s" = succeeded ] || [ "$s" = failed ] || [ "$s" = canceled ] && break; done; echo "$s"; }
api "$P" PATCH /experimental-features --data '{"editDocumentsByFunction":true}' >/dev/null

# ---- named: every partition took the changes, the task's last line was not written ----
wait_task "$P" "$(api "$P" POST '/indexes/n/documents?primaryKey=id' --data "$(python3 -c 'import json; print(json.dumps([{"id": i, "count": i * 10} for i in range(1, 41)]))')" | task_of)" >/dev/null
sum() { api "$P" POST "/indexes/$1/documents/fetch" --data '{"limit":100000,"fields":["count"]}' | jq_py 'print(len(d["results"]), sum(x["count"] for x in d["results"]))'; }
same "forty documents over the partitions" "$(sum n)" "40 8200"
t=$(api "$P" POST /indexes/n/documents/edit --data '{"function":"doc.count = doc.count + 1"}' | task_of)
same "an edition raises each counter" "$(wait_task "$P" "$t") $(sum n)" "succeeded 40 8240"
killed; unfinish "$t"; again
same "named: killed before the edition's last line, each counter was raised once" "$(sum n)" "40 8240"
same "and the edition's task is done" "$(status "$t")" "succeeded"
gone_of n
[ ! -e "$T/s/indexes/n/edition.todo" ] && ok "gone: no changes are kept beside the index after its edition" || bad "gone" "edition.todo is still beside the index"

# ---- kept: the changes were made and kept, partitions were taking them ----
python3 -c 'import json; print(json.dumps([{"id": i, "count": 1, "pad": "x" * 200} for i in range(1, 30001)]))' > "$T/many"
wait_long "$(api "$P" POST '/indexes/m/documents?primaryKey=id' --data-binary @"$T/many" | task_of)" >/dev/null
same "thirty thousand documents" "$(sum m)" "30000 30000"
cp "$T/s/indexes/m/applied-task" "$T/applied.before" 2>/dev/null || : > "$T/applied.before"
# The changes as they lie beside the index while the partitions take them, held by a second name before they go.
python3 - "$T/s/indexes/m/edition.todo" "$T/todo.copy" <<'PY' &
import os, sys, time
end = time.time() + 60
while time.time() < end:
    try:
        os.link(sys.argv[1], sys.argv[2]); break
    except FileNotFoundError:
        pass
    except FileExistsError:
        break
PY
CAP=$!
t=$(api "$P" POST /indexes/m/documents/edit --data '{"function":"doc.count = doc.count + 1"}' | task_of)
same "the edition of them all succeeds" "$(wait_long "$t") $(sum m)" "succeeded 30000 60000"
kill "$CAP" 2>/dev/null; wait "$CAP" 2>/dev/null
if [ -s "$T/todo.copy" ]; then
    ok "kept: the changes lay beside the index while the partitions took them"
    killed; unfinish "$t"
    cp "$T/todo.copy" "$T/s/indexes/m/edition.todo"
    if [ -s "$T/applied.before" ]; then cp "$T/applied.before" "$T/s/indexes/m/applied-task"; else rm -f "$T/s/indexes/m/applied-task"; fi
    again
    same "kept: killed while partitions took the changes, each counter was raised once" "$(sum m)" "30000 60000"
    same "and the edition's task is done" "$(status "$t")" "succeeded"
    gone_of m
    [ ! -e "$T/s/indexes/m/edition.todo" ] && ok "gone: and the kept changes are let go" || bad "gone" "edition.todo is still beside the index"
    t2=$(api "$P" POST /indexes/m/documents/edit --data '{"function":"doc.count = doc.count + 1"}' | task_of)
    same "a later edition edits again" "$(wait_long "$t2") $(sum m)" "succeeded 30000 90000"
else
    bad "kept" "no edition.todo lay beside the index while the edition ran: a crash then leaves no record of its changes"
fi

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
