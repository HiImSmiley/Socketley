#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a write the journal could not read back is refused before it is journaled, so no write takes an
# index away at the next start -- a primaryKey past 511 bytes is refused at the door, a document past 64 MiB fails
# its task, a write whose documents are refused leaves no record a start applies, and the index is served after a
# restart with what it had.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * ?primaryKey= of any length taken, journaled, and the index gone after a restart ("holds a record this build
#     cannot read"), then dropped from indexes.json by the next write
#   * a single document over the reader's 64 MiB journaled the same way
#   * a batch journaled before it is staged: the documents of a failed task there again after a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_journal_bounds
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1994))
trap daemon_stop EXIT

echo "=== Integration: no write takes an index away at the next start ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" POST '/indexes/x/documents?primaryKey=id' --data '[{"id":1,"t":"kept"}]' | task_of)" >/dev/null

long=$(head -c 5000 /dev/zero | tr '\0' a)
same "a primaryKey of 5000 bytes is refused at the door" "$(api "$P" POST "/indexes/x/documents?primaryKey=$long" --data '[{"id":2}]' | jq_py 'print(d.get("code"))')" "invalid_index_primary_key"
u=$(python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=120)
c.request("POST", "/indexes/x/documents", json.dumps([{"id": 3, "t": "b" * (65 << 20)}]),
          {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"})
print(json.loads(c.getresponse().read()).get("taskUid", ""))
PY
)
same "a document of 65 MiB fails its task" "$(wait_task "$P" "$u")" "failed"
same "a document whose id cannot be one fails" "$(wait_task "$P" "$(api "$P" POST /indexes/x/documents --data '[{"id":"not an id!"}]' | task_of)")" "failed"

"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "after a restart the index is served with what it had" "$(api "$P" GET /indexes/x | jq_py 'print(d.get("uid"))') $(api "$P" GET /indexes/x/stats | jq_py 'print(d.get("numberOfDocuments"))')" "x 1"
same "and no failed task's document came back" "$(api "$P" GET /indexes/x/documents | jq_py 'print(sorted(str(r["id"]) for r in d["results"]))')" "['1']"
wait_task "$P" "$(api "$P" POST /indexes/y/documents --data '[{"id":1}]' | task_of)" >/dev/null
same "another index's write keeps it in indexes.json" "$(python3 -c "import json,sys; print('x' in json.load(open(sys.argv[1])))" "$T/s/indexes.json")" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
