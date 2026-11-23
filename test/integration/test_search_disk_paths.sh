#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: every kind of search answers the same of an index written to its files (read in pages, on the
# query pool) as of the same index in memory -- Meilisearch's search, multi-search (plain and federated), facet
# search and /similar, Elasticsearch's _search, _count, _msearch and a scroll, Typesense's search and multi_search.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a search kind answered from the pool with other hits, counts, facets or order than from the loop
#   * a second pass of a pooled handler taking another search's result, or none (each query of a multi-search held
#     to a single search of it)
#   * a scroll whose hits lost their index once made on the pool
#   * a vector search of an index on disk not finding the document's neighbours
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_disk_paths
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1995))
B="http://127.0.0.1:$P"
trap daemon_stop EXIT

echo "=== Integration: every search kind, of an index in memory and of the same on disk ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,elasticsearch,typesense -s \
    >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
E() { local m=$1 p=$2; shift 2; curl -s -X "$m" -H "Authorization: ApiKey $SKEY" -H 'Content-Type: application/json' "$B$p" "$@"; }
TS() { local m=$1 p=$2; shift 2; curl -s -X "$m" -H "X-TYPESENSE-API-KEY: $SKEY" -H 'Content-Type: application/json' "$B$p" "$@"; }

t=$(api "$P" PATCH /indexes/books/settings --data '{"filterableAttributes":["genre","year"],"sortableAttributes":["year"],"embedders":{"e":{"source":"userProvided","dimensions":3}}}' | task_of)
wait_task "$P" "$t" >/dev/null
python3 - "$T/docs.json" <<'PY'
import json, random, sys
random.seed(7)
words = "river stone night garden mirror winter letter silver forest harbor".split()
genres = ["novel", "poem", "essay"]
docs = []
for i in range(600):
    title = " ".join(random.choice(words) for _ in range(3))
    v = [random.uniform(-1, 1) for _ in range(3)]
    docs.append({"id": i, "title": title, "genre": genres[i % 3], "year": 1900 + i % 120, "_vectors": {"e": v}})
json.dump(docs, open(sys.argv[1], "w"))
PY
t=$(api "$P" POST /indexes/books/documents --data-binary @"$T/docs.json" | task_of)
wait_task "$P" "$t" >/dev/null

# Each question, its answer stripped of what differs from one asking to the next (times, uids).
ask_all() {
    {
        echo "search $(api "$P" POST /indexes/books/search --data '{"q":"silver river","facets":["genre"],"filter":"year > 1950","sort":["year:desc"],"limit":7}')"
        echo "multi $(api "$P" POST /multi-search --data '{"queries":[{"indexUid":"books","q":"night"},{"indexUid":"books","q":"forest","filter":"genre = poem","limit":3}]}')"
        echo "federated $(api "$P" POST /multi-search --data '{"federation":{"limit":6},"queries":[{"indexUid":"books","q":"mirror"},{"indexUid":"books","q":"harbor"}]}')"
        echo "facet $(api "$P" POST /indexes/books/facet-search --data '{"facetName":"genre","facetQuery":"po","q":"winter"}')"
        echo "similar $(api "$P" POST /indexes/books/similar --data '{"id":5,"embedder":"e","limit":5}')"
        echo "es $(E POST /books/_search --data '{"query":{"match":{"title":"stone garden"}},"size":5,"aggs":{"g":{"terms":{"field":"genre"}}}}')"
        echo "count $(E POST /books/_count --data '{"query":{"match":{"title":"letter"}}}')"
        echo "msearch $(printf '{"index":"books"}\n{"query":{"match":{"title":"winter"}},"size":2}\n{}\n{"query":{"term":{"genre":"essay"}},"size":2}\n' |
            curl -s -X POST -H "Authorization: ApiKey $SKEY" -H 'Content-Type: application/x-ndjson' "$B/_msearch" --data-binary @-)"
        echo "ts $(TS GET '/collections/books/documents/search?q=silver&query_by=title&per_page=4')"
        echo "tsmulti $(TS POST /multi_search --data '{"searches":[{"collection":"books","q":"night","query_by":"title","per_page":3}]}')"
    } | python3 -c '
import json, re, sys
for line in sys.stdin:
    kind, _, body = line.partition(" ")
    try:
        d = json.loads(body)
    except ValueError:
        print(kind, "NOT JSON", body[:200]); continue
    def clean(x):
        if isinstance(x, dict):
            return {k: clean(v) for k, v in x.items() if k not in ("processingTimeMs", "took", "requestUid", "search_time_ms", "search_cutoff", "_scroll_id")}
        if isinstance(x, list):
            return [clean(v) for v in x]
        return x
    print(kind, json.dumps(clean(d), sort_keys=True))
'
}

before=$(ask_all)
same "every search kind answers in memory" "$(echo "$before" | grep -c -v 'NOT JSON\|"message"\|"code"')" "10"
scroll_first=$(E POST '/books/_search?scroll=1m' --data '{"query":{"match":{"title":"river"}},"size":3}' | jq_py 'print(d["hits"]["hits"][0]["_index"], len(d["hits"]["hits"]))')

# Left alone for 30 s the index writes its RAM segment out: from then on its pages are read from the files.
for _ in $(seq 1 90); do
    [ -n "$(find "$T/s" -name 'seg-*' ! -name '*.v' ! -name '*.d' 2>/dev/null)" ] && break
    sleep 1
done
same "the index is written to its files" "$([ -n "$(find "$T/s" -name 'seg-*.v')" ] && echo yes)" "yes"
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"

after=$(ask_all)
while read -r kind rest; do
    same "$kind answers of the index on disk as in memory" "$rest" "$(echo "$before" | grep "^$kind " | cut -d' ' -f2-)"
done <<<"$after"
same "a scroll made on the pool names its index" \
    "$(E POST '/books/_search?scroll=1m' --data '{"query":{"match":{"title":"river"}},"size":3}' | jq_py 'print(d["hits"]["hits"][0]["_index"], len(d["hits"]["hits"]))')" "$scroll_first"
id=$(E POST '/books/_search?scroll=1m' --data '{"query":{"match":{"title":"river"}},"size":2}' | jq_py 'print(d["_scroll_id"])')
same "and its next page too" "$(E POST /_search/scroll --data "{\"scroll\":\"1m\",\"scroll_id\":\"$id\"}" | jq_py 'print(d["hits"]["hits"][0]["_index"])')" "books"
# Each query of a multi-search answered with its own result, as a single search of it is.
ids() { jq_py 'print(",".join(str(h["id"]) for h in d["hits"]))'; }
one_night=$(api "$P" POST /indexes/books/search --data '{"q":"night"}' | ids)
one_forest=$(api "$P" POST /indexes/books/search --data '{"q":"forest","filter":"genre = poem","limit":3}' | ids)
same "each query of a multi-search gets its own result" \
    "$(api "$P" POST /multi-search --data '{"queries":[{"indexUid":"books","q":"night"},{"indexUid":"books","q":"forest","filter":"genre = poem","limit":3}]}' |
        jq_py 'print("|".join(",".join(str(h["id"]) for h in r["hits"]) for r in d["results"]))')" "$one_night|$one_forest"
ts_ids() { jq_py 'print(",".join(str(h["document"]["id"]) for h in d["hits"]))'; }
ts_a=$(TS GET '/collections/books/documents/search?q=night&query_by=title&per_page=3' | ts_ids)
ts_b=$(TS GET '/collections/books/documents/search?q=garden&query_by=title&per_page=3' | ts_ids)
same "and each search of a Typesense multi_search" \
    "$(TS POST /multi_search --data '{"searches":[{"collection":"books","q":"night","query_by":"title","per_page":3},{"collection":"books","q":"garden","query_by":"title","per_page":3}]}' |
        jq_py 'print("|".join(",".join(str(h["document"]["id"]) for h in r["hits"]) for r in d["results"]))')" "$ts_a|$ts_b"
same "their pages were read from the files" "$([ "$(stat_of s cache_misses)" -gt 0 ] 2>/dev/null && echo yes)" "yes"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || exit 1
