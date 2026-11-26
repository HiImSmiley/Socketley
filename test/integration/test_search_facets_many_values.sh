#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a facet over many distinct values is ordered and cut in time linear in them -- 150,000 skus, each
# its own value, answer a placeholder search with their facet in seconds -- and a string spelled as a number is still
# one value with that number.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the facet's values merged by a pass over every value before them: 10^10 comparisons, a minute on one search key
#   * the count order folding each string twice per comparison
#   * the merge that makes "5" one value with 5 lost to the faster pass
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_facets_many
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1999))
trap daemon_stop EXIT

echo "=== Integration: a facet of 150,000 values ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/p/settings --data '{"filterableAttributes":["sku","n"],"faceting":{"maxValuesPerFacet":10}}' | task_of)" >/dev/null
python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=120)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
docs = [{"id": i, "sku": "sku-%06d" % i} for i in range(150000)]
docs += [{"id": 200000, "n": 5}, {"id": 200001, "n": "5"}, {"id": 200002, "n": "five"}]
c.request("POST", "/indexes/p/documents?primaryKey=id", json.dumps(docs), h)
c.getresponse().read()
PY
wait_idle "$P"
for mode in alpha count; do
    wait_task "$P" "$(api "$P" PATCH /indexes/p/settings --data "{\"faceting\":{\"sortFacetValuesBy\":{\"*\":\"$mode\"},\"maxValuesPerFacet\":10}}" | task_of)" >/dev/null
    t0=$(date +%s%N)
    got=$(curl -s -m 120 -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' \
        "http://127.0.0.1:$P/indexes/p/search" --data '{"q":"","limit":0,"facets":["sku"]}' | jq_py 'print(len(d["facetDistribution"]["sku"]))')
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    same "the $mode facet of 150,000 skus is cut to 10" "$got" "10"
    [ "$ms" -lt 5000 ] && ok "and answers in $ms ms" || bad "the $mode facet answers within 5 s" "$ms ms"
done
same "a string spelled as a number is one value with it" "$(api "$P" POST /indexes/p/search --data '{"q":"","limit":0,"facets":["n"]}' | jq_py 'print(sorted(d["facetDistribution"]["n"].items()))')" "[('5', 1), ('five', 1)]"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
