#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: distinctAttribute keeps the best hit of each value and counts the rest out, documents without the
# field each their own; and on 300,000 documents a narrow search with it costs what
# its candidates cost, not a table over the whole index each time.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a variant of a product shown twice, or the total counting the dropped ones
#   * "7" and 7 kept apart where the index holds them as one value, or documents without the field dropped as one
#   * a table of every document's values built for every search: 20 narrow searches 537 ms where they take 29
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_distinct
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2001))
trap daemon_stop EXIT

echo "=== Integration: distinct ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/v/settings --data '{"filterableAttributes":["product"],"distinctAttribute":"product"}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST '/indexes/v/documents?primaryKey=id' --data '[{"id":1,"t":"shirt red","product":"p1"},{"id":2,"t":"shirt blue","product":"p1"},{"id":3,"t":"shirt green","product":"p2"},{"id":4,"t":"shirt seven","product":7},{"id":5,"t":"shirt seven text","product":"7"},{"id":6,"t":"shirt loose"},{"id":7,"t":"shirt loose too"}]' | task_of)" >/dev/null
r=$(api "$P" POST /indexes/v/search --data '{"q":"shirt","limit":20}')
same "one hit per product, 7 and \"7\" one value, those without it each kept" "$(echo "$r" | jq_py 'print(len(d["hits"]), sorted(str(h.get("product")) for h in d["hits"]))')" "5 ['7', 'None', 'None', 'p1', 'p2']"
same "and the total counts the kept ones" "$(echo "$r" | jq_py 'print(d["estimatedTotalHits"])')" "5"

wait_task "$P" "$(api "$P" PATCH /indexes/big/settings --data '{"distinctAttribute":"product"}' | task_of)" >/dev/null
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=300)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
docs = [{"id": i, "t": "item %d" % i + (" rarezebra" if i % 25000 == 0 else ""), "product": "p%d" % (i // 3)} for i in range(300000)]
c.request("POST", "/indexes/big/documents?primaryKey=id", json.dumps(docs), h)
c.getresponse().read()
PY
wait_idle "$P"
api "$P" POST /indexes/big/search --data '{"q":"rarezebra"}' >/dev/null
t0=$(date +%s%N)
n=$(python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=300)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
for _ in range(20):
    c.request("POST", "/indexes/big/search", json.dumps({"q": "rarezebra"}), h)
    d = json.loads(c.getresponse().read())
print(len(d["hits"]))
PY
)
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
same "a narrow search finds its 12 hits" "$n" "12"
[ "$ms" -lt 300 ] && ok "20 of them on 300,000 documents take $ms ms" || bad "20 narrow searches with distinct within 300 ms" "$ms ms"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
