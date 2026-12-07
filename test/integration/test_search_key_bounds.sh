#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a key that is not the master key reaches beside the search routes, and what one request may
# ask for -- each refusal beside the same call that is allowed, driven with curl as a client or an attacker drives it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * /render-template rendering a document of an index outside the key's patterns, or a field the index hides
#   * documents/edit run over documents whose `_acl` the key holds no token of, or giving itself their `_acl`
#   * POST /indexes/<uid>/fields naming the fields of an index outside the key's patterns
#   * a vector search answering past pagination.maxTotalHits
#   * /multi-search, _msearch and Typesense's multi_search taking any number of searches in one request
#   * GET / of the ES API naming the runtime and its build to no key; an ES index name with a control character
#   * GET /tasks/events telling a key held to one index of every index's tasks
#   * the 33rd task stream of one client behind the entrance (X-Forwarded-For from this machine) taken
#   * a key taken out of --keys in the second the file was last read still holding
#   * wrong X-TYPESENSE-API-KEY guesses never barred; ES Basic refused on the connections shard 0 did not take
#   * a page of GET /indexes/<i>/documents growing with `limit` past any bound
#   * a negated phrase of many words holding the worker for as long as its documents are long
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_key_bounds
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1990))
trap daemon_stop EXIT

echo "=== Integration: a key's reach beside the search routes, and a request's bounds ==="
daemon_start "$BIN"
printf 'admin %s admin\nreader readerKey0123456789\n' "$SKEY" > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,elasticsearch,typesense -s >/dev/null 2>&1 ||
    bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
B="http://127.0.0.1:$P"
mk() { api "$P" POST /keys --data "{\"name\":\"$1\",\"actions\":$2,\"indexes\":$3,\"expiresAt\":null}" | jq_py 'print(d["key"])'; }
as() { local k=$1 m=$2 p=$3; shift 3; curl -s -m 20 -X "$m" ${k:+-H "Authorization: Bearer $k"} -H 'Content-Type: application/json' "$B$p" "$@"; }
code() { local k=$1 m=$2 p=$3; shift 3; curl -s -m 20 -o /dev/null -w '%{http_code}' -X "$m" ${k:+-H "Authorization: Bearer $k"} -H 'Content-Type: application/json' "$B$p" "$@"; }
add() { wait_task "$P" "$(api "$P" POST "/indexes/$1/documents?primaryKey=id" --data "$2" | task_of)" >/dev/null; }
api "$P" PATCH /experimental-features --data '{"renderRoute":true,"editDocumentsByFunction":true}' >/dev/null

# ---- /render-template ----
add a '[{"id":1,"title":"mine"}]'
add kunden '[{"id":7,"name":"Ada","iban":"DE00 1234"}]'
KR=$(mk render '["settings.get","documents.get"]' '["a"]')
tmpl() { printf '{"template":{"kind":"inlineDocumentTemplate","inline":"%s"},"input":{"kind":"indexDocument","indexUid":"%s","id":"%s"}}' "$1" "$2" "$3"; }
same "a template on a document of the key's own index renders" "$(as "$KR" POST /render-template --data "$(tmpl '{{doc.title}}' a 1)" | jq_py 'print(d.get("rendered"))')" "mine"
same "on a document of another index it is refused" "$(code "$KR" POST /render-template --data "$(tmpl '{{doc.iban}}' kunden 7)")" "403"
same "and tells nothing of it" "$(as "$KR" POST /render-template --data "$(tmpl '{{doc.iban}}' kunden 7)" | grep -c 'DE00')" "0"
wait_task "$P" "$(api "$P" PATCH /indexes/kunden/settings --data '{"displayedAttributes":["id","name"]}' | task_of)" >/dev/null
same "the master key renders no field the index hides" "$(api "$P" POST /render-template --data "$(tmpl '{{doc.name}}:{{doc.iban}}' kunden 7)" | jq_py 'print(d.get("rendered"))')" "Ada:"

# ---- documents/edit ----
add post '[{"id":1,"body":"theirs","_acl":["k:other"]},{"id":2,"body":"mine","_acl":["k:editor"]},{"id":3,"body":"open"}]'
KE=$(mk editor '["documents.*","tasks.get"]' '["post"]')
t=$(as "$KE" POST /indexes/post/documents/edit --data '{"function":"doc._acl = [\"k:editor\"]; doc.body = `seen ${doc.body}`"}' | task_of)
same "an edit by a key that is not the master key runs" "$(wait_task "$P" "$t")" "succeeded"
same "it edited the two documents the key may see" "$(api "$P" GET "/tasks/$t" | jq_py 'print(d["details"].get("editedDocuments"))')" "2"
same "the document of another's _acl is as it was" "$(api "$P" GET /indexes/post/documents/1 | jq_py 'print(d.get("body"), d.get("_acl"))')" "theirs ['k:other']"
same "and still not there for the key" "$(code "$KE" GET /indexes/post/documents/1)" "404"
same "an open document is edited and gains no _acl" "$(api "$P" GET /indexes/post/documents/3 | jq_py 'print(d.get("body"), d.get("_acl"))')" "seen open None"
t=$(api "$P" POST /indexes/post/documents/edit --data '{"function":"doc._acl = [\"k:editor\"]"}' | task_of)
wait_task "$P" "$t" >/dev/null
same "the master key's edit sets _acl" "$(code "$KE" GET /indexes/post/documents/1)" "200"

# ---- /fields ----
add gehalt '[{"id":1,"brutto":1,"netto":2}]'
KF=$(mk fields '["fields.post"]' '["a*"]')
same "a key's own index lists its fields" "$(as "$KF" POST /indexes/a/fields --data '{}' | jq_py 'print(sorted(x["name"] for x in d["results"]))')" "['id', 'title']"
same "another index's fields are refused" "$(code "$KF" POST /indexes/gehalt/fields --data '{}')" "403"

# ---- a vector search and maxTotalHits ----
wait_task "$P" "$(api "$P" PATCH /indexes/v/settings --data '{"embedders":{"e":{"source":"userProvided","dimensions":2}},"pagination":{"maxTotalHits":10}}' | task_of)" >/dev/null
python3 -c 'import json; print(json.dumps([{"id": i, "_vectors": {"e": [1.0, i / 40.0]}} for i in range(30)]))' > "$T/vdocs"
wait_task "$P" "$(api "$P" POST /indexes/v/documents --data-binary @"$T/vdocs" | task_of)" >/dev/null
same "a vector search answers no further than maxTotalHits" \
    "$(api "$P" POST /indexes/v/search --data '{"vector":[1,0],"hybrid":{"embedder":"e","semanticRatio":1},"limit":30}' | jq_py 'print(len(d["hits"]))')" "10"
same "and a page within it whole" \
    "$(api "$P" POST /indexes/v/search --data '{"vector":[1,0],"hybrid":{"embedder":"e","semanticRatio":1},"limit":4}' | jq_py 'print(len(d["hits"]))')" "4"

# ---- the searches of one request ----
many() { python3 -c 'import json,sys; n=int(sys.argv[1]); print(json.dumps({"queries": [{"indexUid": "a", "q": "x"}] * n}))' "$1"; }
same "/multi-search takes 100 searches" "$(code "$SKEY" POST /multi-search --data "$(many 100)")" "200"
same "and refuses 101" "$(code "$SKEY" POST /multi-search --data "$(many 101)")" "400"
nd() { python3 -c 'import sys; print("{}\n{\"query\":{\"match_all\":{}}}\n" * int(sys.argv[1]), end="")' "$1"; }
nd 100 > "$T/m100"; nd 101 > "$T/m101"
same "_msearch takes 100" "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/x-ndjson' "$B/a/_msearch" --data-binary @"$T/m100")" "200"
same "and refuses 101" "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/x-ndjson' "$B/a/_msearch" --data-binary @"$T/m101")" "400"
ts() { python3 -c 'import json,sys; print(json.dumps({"searches": [{"collection": "a", "q": "*", "query_by": "title"}] * int(sys.argv[1])}))' "$1"; }
same "Typesense's multi_search takes 50" "$(curl -s -o /dev/null -w '%{http_code}' -H "X-TYPESENSE-API-KEY: $SKEY" -H 'Content-Type: application/json' "$B/multi_search" --data "$(ts 50)")" "200"
same "and refuses 51" "$(curl -s -o /dev/null -w '%{http_code}' -H "X-TYPESENSE-API-KEY: $SKEY" -H 'Content-Type: application/json' "$B/multi_search" --data "$(ts 51)")" "400"

# ---- the ES API's node and names ----
same "GET / of the ES API asks a key" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: application/vnd.elasticsearch+json; compatible-with=8' "$B/")" "401"
same "and names the runtime to one" "$(curl -s -H "Authorization: ApiKey $SKEY" -H 'Accept: application/vnd.elasticsearch+json; compatible-with=8' "$B/" | jq_py 'print(d.get("name"))')" "s"
same "an ES index name with a line feed is refused" "$(code "$SKEY" PUT '/a%0asearches')" "400"

# ---- a task stream of a key held to an index ----
KT=$(mk tasks '["tasks.get"]' '["a"]')
# The stream open before the writes, and held until a's event is in it: fixed times were short under load.
curl -s -N -D "$T/stream.h" -H "Authorization: Bearer $KT" --max-time 60 "$B/tasks/events" > "$T/stream" &
spid=$!
for _ in $(seq 1 100); do grep -q '^HTTP' "$T/stream.h" 2>/dev/null && break; sleep 0.1; done
add kunden '[{"id":8,"name":"Bo"}]'; add a '[{"id":2,"title":"two"}]'
for _ in $(seq 1 200); do grep -q '"indexUid": *"a"' "$T/stream" && break; sleep 0.1; done
sleep 0.3; kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
same "a task stream of a key held to an index tells of that index's tasks alone" \
    "$(grep '^data:' "$T/stream" | python3 -c 'import sys, json; print(sorted({json.loads(l[5:])["indexUid"] for l in sys.stdin}))')" "['a']"

# ---- task streams of one client behind the entrance ----
same "the 33rd task stream of one forwarded address is refused" "$(python3 - "$P" "$SKEY" <<'PY'
import socket, sys
port, key = int(sys.argv[1]), sys.argv[2]
held, last = [], ""
for i in range(33):
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(("GET /tasks/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n" % key).encode())
    s.settimeout(5)
    last = s.recv(64).decode(errors="replace").split("\r\n")[0]
    held.append(s)
print(last)
PY
)" "HTTP/1.1 429 Too Many Requests"

# ---- a key taken out of --keys ----
touch -d '2020-01-01 00:00:00.100' "$T/keys"; sleep 1.2
same "a key of the file holds" "$(code readerKey0123456789 GET /indexes)" "200"
printf 'admin %s admin\nwriter writerKey0123456789\n' "$SKEY" > "$T/keys"
touch -d '2020-01-01 00:00:00.900' "$T/keys"; sleep 1.2
same "taken out within the second the file was read, it holds no more" "$(code readerKey0123456789 GET /indexes)" "403"

# ---- wrong Typesense keys, and ES Basic over shards ----
for _ in $(seq 1 12); do curl -s -o /dev/null -H 'X-Forwarded-For: 203.0.113.77' -H 'X-TYPESENSE-API-KEY: wrongwrongwrongwrong' "$B/collections"; done
same "a client guessing Typesense keys waits" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 203.0.113.77' -H 'X-TYPESENSE-API-KEY: wrongwrongwrongwrong' "$B/collections")" "429"
P2=$((SL_PORT_BASE+1991))
"$BIN" create search four -p "$P2" --keys "$T/keys" --dir "$T/four" --shards 4 -s >/dev/null 2>&1 || bad "create four" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P2"
n=0; for _ in $(seq 1 24); do [ "$(curl -s -o /dev/null -w '%{http_code}' -u "admin:$SKEY" "http://127.0.0.1:$P2/_cat/indices")" = 200 ] && n=$((n+1)); done
same "ES Basic from this machine is taken on every shard's connections" "$n" "24"

# ---- a page of documents ----
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
last = None
for b in range(7):
    docs = [{"id": b * 10 + i, "blob": "x" * (1 << 20)} for i in range(10)]
    c.request("POST", "/indexes/big/documents?primaryKey=id", json.dumps(docs), h)
    last = json.loads(c.getresponse().read())["taskUid"]
for _ in range(600):
    c.request("GET", "/tasks/%d" % last, headers=h)
    if json.loads(c.getresponse().read()).get("status") in ("succeeded", "failed"):
        break
    time.sleep(0.1)
PY
same "the index holds its 70 documents" "$(wait_docs "$P" big 70)" "70"
same "a page of them ends at its bound and says so" \
    "$(api "$P" GET '/indexes/big/documents?limit=1000' | jq_py 'n=len(d["results"]); print(n < 70, d["limit"] == n, d["total"])')" "True True 70"
same "and the next offset reads on" \
    "$(api "$P" GET '/indexes/big/documents?limit=1000&offset=64&fields=id' | jq_py 'print(len(d["results"]))')" "6"

# ---- a negated phrase ----
# Every document holds the phrase's two words many times and all but one never as the phrase: each start of the
# first word is followed a long way before it fails.
python3 -c '
import json
docs = [{"id": i, "t": "error " * 100 + "fine " + "error " * 400} for i in range(300)]
docs.append({"id": 900, "t": "error fine error"})
docs.append({"id": 901, "t": "error " * 200 + "fine"})
print(json.dumps(docs))' > "$T/ndocs"
wait_task "$P" "$(api "$P" POST /indexes/logs/documents --data-binary @"$T/ndocs" | task_of)" >/dev/null
q=$(python3 -c 'import json; print(json.dumps({"q": "-\"" + "error " * 200 + "fine\"", "limit": 400, "attributesToRetrieve": ["id"]}))')
t0=$(date +%s%N)
got=$(as "$SKEY" POST /indexes/logs/search --data "$q" | jq_py 'ids = [h["id"] for h in d["hits"]]; print(len(ids), 900 in ids, 901 in ids)')
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
same "a negated phrase of 201 words takes out the one document that holds it" "$got" "301 True False"
[ "$ms" -lt 3000 ] && ok "and is answered in $ms ms" || bad "a negated phrase of 201 words" "took $ms ms"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
