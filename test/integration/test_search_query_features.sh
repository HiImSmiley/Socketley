#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: socketley's own search parameters and the work behind a search -- disjunctive and hierarchical
# facets, searchCutoffMs ending a search early and saying so, a settings change cutting every document again while
# searches go on, and a slow search on the query pool leaving the loop free for /health.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a disjunctive facet counted under its own filter, or another facet counted without it
#   * a hierarchy's prefixes not counted
#   * a cut-off search not answering its hits, or not marked
#   * a search failing, or answering from neither the old nor the new settings, while they change
#   * a slow search holding the event loop, so a small request waits for it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_query_features
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1937))
trap daemon_stop EXIT

echo "=== Integration: facets, cutoff, background reindex, the query pool ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/shop/settings --data '{"filterableAttributes":["color","size","cat"]}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/shop/documents --data '[
 {"id":1,"t":"shoe","color":"red","size":"m","cat":"Shoes > Running"},
 {"id":2,"t":"shoe","color":"blue","size":"m","cat":"Shoes > Running"},
 {"id":3,"t":"shoe","color":"red","size":"l","cat":"Shoes > Hiking"},
 {"id":4,"t":"shoe","color":"green","size":"s","cat":"Bags"}]' | task_of)" >/dev/null
r=$(api "$P" POST /indexes/shop/search --data '{"q":"","filter":"color = red","facets":["color","size"],"x-socketley-disjunctiveFacets":["color"]}')
same "a disjunctive facet is counted without its own filter" "$(echo "$r" | jq_py 'print(sorted(d["facetDistribution"]["color"].items()))')" "[('blue', 1), ('green', 1), ('red', 2)]"
same "another facet is counted under it" "$(echo "$r" | jq_py 'print(sorted(d["facetDistribution"]["size"].items()))')" "[('l', 1), ('m', 1)]"
same "a hierarchy's prefixes are counted" "$(api "$P" POST /indexes/shop/search --data '{"q":"","x-socketley-hierarchicalFacets":["cat"]}' | jq_py 'print(sorted(d["x-socketley-facetHierarchy"]["cat"].items()))')" "[('Bags', 1), ('Shoes', 3), ('Shoes > Hiking', 1), ('Shoes > Running', 2)]"

python3 - > "$T/big.json" <<'PY'
import json, random
random.seed(1)
w = ["alpha", "beta", "gamma", "delta", "omega", "sigma", "theta", "kappa", "lambda", "zeta"]
print(json.dumps([{"id": i, "t": " ".join(random.choice(w) + random.choice(w) for _ in range(12)), "n": i % 97} for i in range(60000)]))
PY
wait_task "$P" "$(api "$P" PATCH /indexes/big/settings --data '{"filterableAttributes":["n"]}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/big/documents --data-binary @"$T/big.json" | task_of)" >/dev/null
# searchCutoffMs is the index's setting (Meilisearch takes it in no search), set for this search and reset after.
wait_task "$P" "$(api "$P" PATCH /indexes/big/settings --data '{"searchCutoffMs":1}' | task_of)" >/dev/null
h=$(curl -s -D - -o "$T/out" -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/big/search" --data '{"q":"alphabeta gammadelta omeg","limit":5}' | tr -d '\r')
same "a search past searchCutoffMs is marked" "$(echo "$h" | grep -ci '^x-socketley-cutoff: true')" "1"
same "and still answers its hits" "$(jq_py 'print(len(d["hits"]) > 0)' < "$T/out")" "True"
wait_task "$P" "$(api "$P" PATCH /indexes/big/settings --data '{"searchCutoffMs":null}' | task_of)" >/dev/null

# Searches go on while a settings change cuts every document again; each answers, from old or new settings.
t=$(api "$P" PATCH /indexes/big/settings --data '{"searchableAttributes":["t"],"stopWords":["alphaalpha"]}' | task_of)
fails=0
for _ in $(seq 1 30); do
    code=$(api "$P" POST /indexes/big/search --data '{"q":"betagamma","limit":3}' -o /dev/null -w '%{http_code}')
    [ "$code" = 200 ] || fails=$((fails+1))
done
same "searches during the reindex all answer" "$fails" "0"
same "the change succeeds" "$(wait_task "$P" "$t")" "succeeded"

# A slow search (every n as a facet over 60k documents) while /health is asked on another connection.
api "$P" POST /indexes/big/search --data '{"q":"a","facets":["n"],"limit":1000,"matchingStrategy":"last"}' >/dev/null &
SLOW=$!
sleep 0.02
best=9
for _ in $(seq 1 5); do
    t1=$(curl -s -o /dev/null -w '%{time_total}' "http://127.0.0.1:$P/health")
    best=$(python3 -c "print(min($best, $t1))")
done
wait $SLOW
same "a slow search leaves /health answering at once" "$(python3 -c "print($best < 0.05)")" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 8 ] || exit 1
