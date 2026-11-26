#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: one task's fault in a batch of document additions fails that task alone -- the others are
# indexed and end, none is left processing -- and a task of another primary key runs as a batch of its own instead
# of its documents being dropped while it is reported as succeeded. The queue is held busy by a large write first,
# so the tasks after it are batched together, as a client's import is.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the tasks of a batch beside a failed one left `processing` for ever, their documents never indexed
#   * a later write of the same index running before them, and a replica fed nothing after them
#   * documents of a task with another primaryKey never staged while the task says succeeded
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_batch_faults
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1991))
trap daemon_stop EXIT

echo "=== Integration: a fault in a batch of additions ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/v/settings --data '{"embedders":{"e":{"source":"userProvided","dimensions":3}}}' | task_of)" >/dev/null

# A large write first, then three additions of one index queued behind it; the middle one has a vector of length 2.
python3 - "$P" "$SKEY" > "$T/uids" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
def post(path, docs):
    c.request("POST", path, json.dumps(docs), h)
    return json.loads(c.getresponse().read())["taskUid"]
post("/indexes/big/documents?primaryKey=id", [{"id": i, "t": "filler text %d " % i * 20} for i in range(60000)])
u = [post("/indexes/v/documents?primaryKey=id", [{"id": n, "_vectors": {"e": vec}}])
     for n, vec in ((1, [1, 0, 0]), (2, [1, 0]), (3, [0, 1, 0]))]
# Then two additions of another index with different primary keys, batched together behind the same write.
u += [post("/indexes/p/documents?primaryKey=id", [{"id": 1, "sku": "a"}]),
      post("/indexes/p/documents?primaryKey=sku", [{"id": 2, "sku": "b"}])]
print(" ".join(map(str, u)))
PY
read -r U1 U2 U3 U4 U5 < "$T/uids"
st() { api "$P" GET "/tasks/$1" | jq_py 'print(d.get("status"))'; }
for _ in $(seq 1 300); do [ "$(api "$P" GET '/tasks?statuses=enqueued,processing' | jq_py 'print(d["total"])')" = 0 ] && break; sleep 0.1; done
same "no task is left enqueued or processing" "$(api "$P" GET '/tasks?statuses=enqueued,processing' | jq_py 'print(d["total"])')" "0"
same "the task with the wrong vector fails, the two beside it succeed" "$(st "$U1") $(st "$U2") $(st "$U3")" "succeeded failed succeeded"
same "and their documents are there" "$(api "$P" GET /indexes/v/documents | jq_py 'print(sorted(x["id"] for x in d["results"]))')" "[1, 3]"
same "the first of another primary key succeeds with its document" "$(st "$U4") $(api "$P" GET /indexes/p/documents/1 | jq_py 'print(d.get("id"))')" "succeeded 1"
s5=$(st "$U5"); n5=$(api "$P" GET /indexes/p/documents/2 | jq_py 'print(d.get("id"))')
[ "$s5" = failed ] || [ "$s5 $n5" = "succeeded 2" ] && ok "the second is failed or has its document, never succeeded without it ($s5 $n5)" \
    || bad "the second is failed or has its document" "$s5 $n5"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
