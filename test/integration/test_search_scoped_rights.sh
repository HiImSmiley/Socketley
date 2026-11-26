#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a key's index patterns hold on the task routes and a Typesense scoped key is no more than a
# search -- a key of index a cancels a's waiting writes and not b's, reads no document of b's tasks, and a scoped key
# neither exports nor outlives its expires_at, each beside the call that is allowed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * POST /tasks/cancel by one tenant's key canceling every tenant's waiting writes
#   * GET /tasks/<uid>/documents handing out what another tenant sent, or a finished task's documents
#   * a scoped key used for an export with its parent's documents.get, all tenants and no filter
#   * a scoped key searching on past its expires_at
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_scoped_rights
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2007))
trap daemon_stop EXIT

echo "=== Integration: a key's indexes on the task routes, Typesense scoped keys ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,typesense -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
api "$P" PATCH /experimental-features --data '{"getTaskDocumentsRoute":true}' >/dev/null
KA=$(api "$P" POST /keys --data '{"name":"a","actions":["tasks.*","documents.add"],"indexes":["a"],"expiresAt":null}' | jq_py 'print(d["key"])')
out=$(python3 - "$P" "$SKEY" "$KA" <<'PY'
import http.client, json, sys, time
P, M, A = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = http.client.HTTPConnection("127.0.0.1", P, timeout=120)
def call(m, p, body=None, key=M):
    c.request(m, p, json.dumps(body) if body is not None else None, {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    r = c.getresponse(); return r.status, json.loads(r.read() or b"{}")
call("POST", "/indexes/big/documents?primaryKey=id", [{"id": i, "t": "filler %d " % i * 30} for i in range(80000)])
_, ta = call("POST", "/indexes/a/documents?primaryKey=id", [{"id": 1, "t": "mine"}], A)
_, tb = call("POST", "/indexes/b/documents?primaryKey=id", [{"id": 1, "t": "secret of b"}])
docs_b = call("GET", "/tasks/%d/documents" % tb["taskUid"], key=A)[0]
docs_a = call("GET", "/tasks/%d/documents" % ta["taskUid"], key=A)[0]
call("POST", "/tasks/cancel?statuses=enqueued", key=A)
while call("GET", "/tasks?statuses=enqueued,processing")[1]["total"]:
    time.sleep(0.05)
st = lambda u: call("GET", "/tasks/%d" % u)[1]["status"]
print(docs_b, docs_a, st(ta["taskUid"]), st(tb["taskUid"]))
PY
)
read -r DB DA SA SB <<<"$out"
same "a key of index a reads no document of b's task, and those of its own" "$DB $DA" "404 200"
same "its cancel of every waiting task cancels a's and leaves b's" "$SA $SB" "canceled succeeded"

TA() { curl -s -H "X-TYPESENSE-API-KEY: $1" "http://127.0.0.1:$P$2"; }
TC() { curl -s -o /dev/null -w '%{http_code}' -H "X-TYPESENSE-API-KEY: $1" "http://127.0.0.1:$P$2"; }
wait_task "$P" "$(api "$P" POST '/indexes/c/documents?primaryKey=id' --data '[{"id":"1","t":"one","tenant":"7"},{"id":"2","t":"two","tenant":"8"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/c/settings --data '{"filterableAttributes":["tenant"]}' | task_of)" >/dev/null
mk() { curl -s -X POST -H "X-TYPESENSE-API-KEY: $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/keys" --data "{\"description\":\"x\",\"actions\":$1,\"collections\":[\"c\"]}" | jq_py 'print(d["value"])'; }
scoped() { python3 -c "import hmac,hashlib,base64,json,sys
k=sys.argv[1]; p=json.dumps(json.loads(sys.argv[2]))
d=base64.b64encode(hmac.new(k.encode(),p.encode(),hashlib.sha256).digest()).decode()
print(base64.b64encode((d+k[:4]+p).encode()).decode())" "$1" "$2"; }
WIDE=$(mk '["documents:search","documents:get","documents:export"]'); NARROW=$(mk '["documents:search"]')
SW=$(scoped "$WIDE" '{"filter_by":"tenant:=7"}')
SN=$(scoped "$NARROW" '{"filter_by":"tenant:=7"}')
SOLD=$(scoped "$NARROW" "{\"filter_by\":\"tenant:=7\",\"expires_at\":$(( $(date +%s) - 60 ))}")
SNEW=$(scoped "$NARROW" "{\"filter_by\":\"tenant:=7\",\"expires_at\":$(( $(date +%s) + 3600 ))}")
same "a scoped key of a wider parent exports nothing" "$(TC "$SW" /collections/c/documents/export)" "401"
same "nor searches" "$(TC "$SW" '/collections/c/documents/search?q=*&query_by=t')" "401"
same "a scoped key of a search-only parent searches its tenant" "$(TA "$SN" '/collections/c/documents/search?q=*&query_by=t' | jq_py 'print([h["document"]["id"] for h in d["hits"]])')" "['1']"
same "one past its expires_at is refused, one before it searches" "$(TC "$SOLD" '/collections/c/documents/search?q=*&query_by=t') $(TC "$SNEW" '/collections/c/documents/search?q=*&query_by=t')" "401 200"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
