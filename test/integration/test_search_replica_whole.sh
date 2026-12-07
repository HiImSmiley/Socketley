#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a copy (--replicate) holds what its source holds, by every way the source can change -- what no
# task carries (ES aliases and templates, dynamic search rules, the experimental features, live values), the writes
# made while it was away and the source's task log was rewritten, and a copy that is the source at one moment; and it
# takes no write of its own, whatever a document is called.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write on the copy let through because its path ends in a word a read ends in (POST /<i>/_doc/search)
#   * a read refused on the copy (the route table too narrow)
#   * an ES alias, an index template, a dynamic search rule, an experimental feature or a live value only on the source
#   * a copy behind a rewritten task log sent tasks without their documents after the source's restart
#   * the copy of an index taken after a swap that ended while the copy was sent, then swapped back by the task
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_replica_whole
T="$SOCKETLEY_TMPD"
A=$((SL_PORT_BASE+1984)); B=$((SL_PORT_BASE+1985)); C=$((SL_PORT_BASE+1986)); D=$((SL_PORT_BASE+1987))
trap daemon_stop EXIT

echo "=== Integration: a copy holds what its source holds ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf '%s\n' "$SKEY" > "$T/replica-key"
printf 'people private pk=id search=name live=online\n' > "$T/schema"
"$BIN" create search src -p "$A" --keys "$T/keys" --dir "$T/src" --schema "$T/schema" -s >/dev/null 2>&1 || bad "create source" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$A"
add() { wait_task "$A" "$(api "$A" POST "/indexes/$1/documents?primaryKey=id" --data "$2" | task_of)" >/dev/null; }
add logs-1 '[{"id":1,"msg":"first line"},{"id":2,"msg":"second line"}]'
add products '[{"id":1,"title":"phone"},{"id":2,"title":"red phone"},{"id":3,"title":"blue phone"}]'
add people '[{"id":"u1","name":"ann","online":false},{"id":"u2","name":"bob","online":false}]'
"$BIN" create search rep -p "$B" --keys "$T/keys" --dir "$T/rep" --schema "$T/schema" --replicate "http://127.0.0.1:$A" --replicate-key "$T/replica-key" -s >/dev/null 2>&1 ||
    bad "create replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$B"
same "the copy holds the source's documents" "$(wait_docs "$B" logs-1 2) $(wait_docs "$B" products 3) $(wait_docs "$B" people 2)" "2 3 2"
on() { local port=$1 m=$2 p=$3; shift 3; curl -s -m 10 -o /dev/null -w '%{http_code}' -X "$m" -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$port$p" "$@"; }

# ---- the copy takes no write, whatever its document is called ----
same "an ES write to a document called search, fetch or scroll is refused on the copy" \
    "$(on "$B" POST /logs-1/_doc/search --data '{"msg":"x"}') $(on "$B" POST /logs-1/_update/fetch --data '{"doc":{"msg":"x"}}') $(on "$B" DELETE /logs-1/_doc/scroll) $(on "$B" POST /logs-1/_doc/_search --data '{"msg":"x"}')" \
    "403 403 403 403"
same "and none of them is there" "$(wait_docs "$B" logs-1 2 5)" "2"
same "the reads are answered there" \
    "$(on "$B" POST /logs-1/_search --data '{}') $(on "$B" POST /_msearch -H 'Content-Type: application/x-ndjson' --data-binary $'{"index":"logs-1"}\n{}\n') $(on "$B" POST /indexes/products/search --data '{}') $(on "$B" POST /indexes/products/documents/fetch --data '{}') $(on "$B" POST /multi-search --data '{"queries":[{"indexUid":"products"}]}') $(on "$B" POST /logs-1/_count --data '{}')" \
    "200 200 200 200 200 200"

# ---- what no task carries ----
same "an alias and a template are made on the source" \
    "$(on "$A" POST /_aliases --data '{"actions":[{"add":{"index":"logs-1","alias":"logs"}}]}') $(on "$A" PUT /_index_template/tpl --data '{"index_patterns":["metrics-*"],"template":{"mappings":{"properties":{"host":{"type":"keyword"}}}}}')" "200 200"
got=""; for _ in $(seq 1 60); do got=$(on "$B" POST /logs/_search --data '{}'); [ "$got" = 200 ] && break; sleep 0.1; done
same "the alias is searched on the copy" "$got $(curl -s -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$B/logs/_search" --data '{}' | jq_py 'print(d["hits"]["total"]["value"])')" "200 2"
same "the template is read on the copy" "$(on "$B" GET /_index_template/tpl)" "200"
api "$A" PATCH /experimental-features --data '{"dynamicSearchRules":true}' >/dev/null
wait_task "$A" "$(api "$A" PATCH /dynamic-search-rules/pin3 --data '{"conditions":{"query":{"contains":"phone"}},"actions":{"pin":[{"indexUid":"products","id":"3","position":0}]}}' | task_of)" >/dev/null
first() { api "$1" POST /indexes/products/search --data '{"q":"phone"}' | jq_py 'print(d["hits"][0]["id"])'; }
got=""; for _ in $(seq 1 60); do got=$(first "$B"); [ "$got" = 3 ] && break; sleep 0.1; done
same "a rule pins on the copy as on the source" "$(first "$A") $got" "3 3"
count() { api "$1" POST /indexes/people/search --data '{"q":"","filter":"online = true","limit":0}' | jq_py 'print(d.get("estimatedTotalHits"))'; }
api "$A" PATCH /indexes/people/x-socketley-live --data '[{"id":"u2","online":true}]' >/dev/null
got=""; for _ in $(seq 1 60); do got=$(count "$B"); [ "$got" = 1 ] && break; sleep 0.1; done
same "a live value set on the source is the copy's" "$(count "$A") $got" "1 1"

# ---- the live values as they stand reach a copy that connects after they were set ----
"$BIN" stop rep >/dev/null 2>&1
api "$A" PATCH /indexes/people/x-socketley-live --data '[{"id":"u1","online":true}]' >/dev/null
"$BIN" start rep >/dev/null 2>&1; wait_health "$B"
got=""; for _ in $(seq 1 60); do got=$(count "$B"); [ "$got" = 2 ] && break; sleep 0.1; done
same "a copy back after live values were set holds them" "$(count "$A") $got" "2 2"
"$BIN" create search late -p "$D" --keys "$T/keys" --dir "$T/late" --schema "$T/schema" --replicate "http://127.0.0.1:$A" --replicate-key "$T/replica-key" -s >/dev/null 2>&1 ||
    bad "create a later replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$D"
same "a copy made later holds the source's documents" "$(wait_docs "$D" people 2)" "2"
got=""; for _ in $(seq 1 60); do got=$(count "$D"); [ "$got" = 2 ] && break; sleep 0.1; done
same "and the live values the source holds, before any of them changes again" "$got" "2"
api "$A" PATCH /indexes/people/x-socketley-live --data '[{"id":"u1","online":false}]' >/dev/null
got=""; for _ in $(seq 1 60); do got="$(count "$B") $(count "$D")"; [ "$got" = "1 1" ] && break; sleep 0.1; done
same "a change after it reaches both copies" "$got" "1 1"
"$BIN" stop late >/dev/null 2>&1

# ---- away while the source's task log is rewritten and the source starts again ----
"$BIN" stop rep >/dev/null 2>&1
for i in 11 12 13 14 15 16 17 18 19 20; do add logs-1 "[{\"id\":$i,\"msg\":\"while away $i\"}]"; done
wait_task "$A" "$(api "$A" POST /indexes/logs-1/compact | task_of)" >/dev/null
"$BIN" stop src >/dev/null 2>&1; "$BIN" start src >/dev/null 2>&1; wait_health "$A"
"$BIN" start rep >/dev/null 2>&1; wait_health "$B"
same "the copy has every document written while it was away" "$(wait_docs "$B" logs-1 12 200)" "12"
same "each with what it holds" "$(api "$B" GET /indexes/logs-1/documents/17 | jq_py 'print(d.get("msg"))')" "while away 17"

# ---- a copy is the source at one moment ----
"$BIN" create search two -p "$C" --keys "$T/keys" --dir "$T/two" -s >/dev/null 2>&1 || bad "create two" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$C"
wait_task "$C" "$(api "$C" POST '/indexes/a/documents?primaryKey=id' --data '[{"id":1,"from":"a"}]' | task_of)" >/dev/null
wait_task "$C" "$(api "$C" POST '/indexes/b/documents?primaryKey=id' --data '[{"id":1,"from":"b"}]' | task_of)" >/dev/null
python3 - "$C" "$SKEY" <<'PY'
import http.client, json, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
last = None
for b in range(8):
    c.request("POST", "/indexes/zz/documents?primaryKey=id", json.dumps([{"id": b * 8 + i, "pad": "x" * (1 << 20)} for i in range(8)]), h)
    last = json.loads(c.getresponse().read())["taskUid"]
for _ in range(600):
    c.request("GET", "/tasks/%d" % last, headers=h)
    if json.loads(c.getresponse().read()).get("status") in ("succeeded", "failed"):
        break
    time.sleep(0.1)
PY
same "the copy's source holds its three indexes" "$(wait_docs "$C" zz 64)" "64"
# A reader of /~replicate that stops reading after the stream's first bytes: the source can send no further than its
# window, so `a` and `b`, sent after `zz`, are still to come when the swap ends.
same "a swap that ends while a copy is sent is in the copy once: not in its indexes and after them both" "$(python3 - "$C" "$SKEY" <<'PY'
import http.client, json, socket, sys, time
port, key = int(sys.argv[1]), sys.argv[2]
s = socket.create_connection(("127.0.0.1", port))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
s.sendall(("GET /~replicate?since=0 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n" % key).encode())
buf = s.recv(4096)
time.sleep(0.5)
c = http.client.HTTPConnection("127.0.0.1", port)
h = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
c.request("POST", "/swap-indexes", json.dumps([{"indexes": ["a", "b"]}]), h)
t = json.loads(c.getresponse().read())["taskUid"]
for _ in range(200):
    c.request("GET", "/tasks/%d" % t, headers=h)
    if json.loads(c.getresponse().read()).get("status") in ("succeeded", "failed"):
        break
    time.sleep(0.05)
# The 64 MiB of zz first, read beside other tests' load: up to two minutes, each chunk looked at once, not the whole.
s.settimeout(30)
buf = bytearray(buf)
swapped, synced, deadline = False, False, time.time() + 120
try:
    while time.time() < deadline and not (synced and swapped):
        d = s.recv(1 << 20)
        if not d:
            break
        seen = bytes(buf[-64:]) + d
        buf += d
        swapped = swapped or b'"type":"indexSwap"' in seen
        synced = synced or b"event: synced" in seen
except socket.timeout:
    pass
swaps = bytes(buf).count(b'"type":"indexSwap"')
text = bytes(buf).decode(errors="replace")
held = {}
for ev in text.split("\n\n"):
    lines = dict(l.split(": ", 1) for l in ev.split("\n") if ": " in l)
    if lines.get("event") == "docs":
        try:
            d = json.loads(lines["data"])
        except ValueError:
            continue  # the last event, cut where the read stopped
        if d["uid"] in ("a", "b"):
            held[d["uid"]] = d["docs"][0]["from"]
# As it stood before the swap, with the swap's task after: the replica ends as the source is.
print(held.get("a"), held.get("b"), swaps)
PY
)" "a b 1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
