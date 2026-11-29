#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the Elasticsearch subset on the search runtime's port -- node and health, indexes with mappings,
# _bulk, the Query DSL, highlighting, aggregations, collapse and suggest, _count/_msearch/_mget/scroll, documents
# with updates, conflicts and versions, geo and knn, RRF, _analyze, _reindex, and --keep dropping an old day index.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a client refused at the handshake (product header, version, health)
#   * a mapping not kept, a bad index name or an existing index taken
#   * a bulk create of an existing id not 409, or one bad item failing the others; a malformed action line leaving
#     an index made by the lines before it
#   * a query of the DSL answered with the wrong documents or order (match, operator, phrase, bool, range on dates
#     and numbers, fuzziness, query_string (* alone every document, a trailing NOT refused, groups nested past 20 refused), ?q=, index patterns, ids)
#   * a fuzzy match that holds a word to one edit fewer where its first letter differs (Meilisearch's rule, not
#     Lucene's), so a swap of the first two letters finds nothing
#   * highlights, terms/date_histogram/stats/cardinality, collapse or suggest answered wrongly
#   * a hit without the fields and docvalue_fields asked for (VectorDBBench reads its ids from them)
#   * _count, _msearch, _mget, a scroll's second page wrong
#   * an update, a stale if_seq_no, an external version below the current one taken wrongly
#   * geo_distance, geo_bounding_box, knn, knn beside a query, or RRF answered wrongly
#   * a sort by _geo_distance refused, out of order, or its sort value not the distance in the unit asked for
#   * a decay over a geo_point (function_score gauss from an origin, a scale in km) refused or scored otherwise
#   * _nodes/stats without the JVM section Rally and Metricbeat read (Rally's race stops with KeyError 'jvm')
#   * _refresh or _forcemerge over _all, a comma list or a pattern refused (Rally's force-merge, OpenSearch
#     Benchmark's refresh), or a bare DELETE /_all taken as every index
#   * a force-merge with wait_for_completion=false answered without its task, or the task not found done
#     (VectorDBBench's optimize, Rally's wait for merges)
#   * a day index past --keep kept, or one in the future dropped
#   * a wrong Basic password answered as anything but 401 security_exception
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_es_api
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1987))
trap daemon_stop EXIT

echo "=== Integration: the Elasticsearch subset ==="
daemon_start "$BIN"
printf 'elastic s3cretkey0123456789 admin\n' > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --keep 1h -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
B="http://127.0.0.1:$P"
E() { local m=$1 p=$2; shift 2; curl -s -X "$m" -u elastic:s3cretkey0123456789 -H 'Content-Type: application/json' "$B$p" "$@"; }
ids() { jq_py 'print(",".join(h["_id"] for h in d["hits"]["hits"]))'; }

h=$(curl -s -D - -u elastic:s3cretkey0123456789 -H 'Accept: application/vnd.elasticsearch+json; compatible-with=9' "$B/" | tr -d '\r')
same "the node says it is Elasticsearch" "$(echo "$h" | awk -F': ' 'tolower($1)=="x-elastic-product" {print $2}')" "Elasticsearch"
same "health" "$(E GET /_cluster/health | jq_py 'print(d["status"], d["number_of_nodes"])')" "green 1"
same "_nodes/stats as Rally's JVM summary reads it" "$(E GET /_nodes/stats/jvm | jq_py 'n=list(d["nodes"].values())[0]; print(sorted(n["jvm"]["gc"]["collectors"]), sorted(n["jvm"]["mem"]["pools"]), n["jvm"]["mem"]["heap_used_in_bytes"] > 0)')" "['old', 'young'] ['old', 'survivor', 'young'] True"
same "an index made with its mapping" "$(E PUT /logs-a --data '{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"text"},"level":{"type":"keyword"},"n":{"type":"long"}}}}' | jq_py 'print(d["acknowledged"])')" "True"
same "an existing index and a bad name refused" "$(E PUT /logs-a --data '{}' | jq_py 'print(d["error"]["type"])') $(E PUT /Bad --data '{}' | jq_py 'print(d["error"]["type"])')" "resource_already_exists_exception invalid_index_name_exception"
printf '%s\n' \
 '{"index":{"_index":"logs-a","_id":"1"}}' '{"@timestamp":"2026-11-20T10:00:00Z","msg":"disk full on node seven","level":"ERROR","n":3}' \
 '{"index":{"_index":"logs-a","_id":"2"}}' '{"@timestamp":"2026-11-20T11:30:00Z","msg":"user logged in","level":"INFO","n":5}' \
 '{"index":{"_index":"logs-a","_id":"a/b c"}}' '{"@timestamp":"2026-11-21T09:15:00Z","msg":"disk almost full","level":"WARN","n":8}' \
 '{"create":{"_index":"logs-a","_id":"1"}}' '{"msg":"dup"}' \
 '{"index":{"_index":"logs-b","_id":"b1"}}' '{"@timestamp":"2026-11-22T01:00:00Z","msg":"other index disk","level":"INFO","n":1}' \
 > "$T/bulk"
same "a bulk: each item its status, a create of an existing id 409" "$(E POST '/_bulk?refresh=true' -H 'Content-Type: application/x-ndjson' --data-binary @"$T/bulk" | jq_py 'print(d["errors"], [list(i.values())[0].get("status") for i in d["items"]])')" "True [201, 201, 201, 409, 201]"
printf '{"index":{"_index":"made-by-bulk","_id":"1"}}\n{"a":1}\n{"upsert":{"_id":"2"}}\n{}\n' > "$T/badbulk"
same "a bulk with a malformed action line is refused whole, nothing of it applied, as ES reads every line first" \
    "$(E POST '/_bulk' -H 'Content-Type: application/x-ndjson' --data-binary @"$T/badbulk" | jq_py 'print(d["status"], d["error"]["type"])') $(E HEAD /made-by-bulk -o /dev/null -w '%{http_code}')" \
    "400 illegal_argument_exception 404"

S() { E POST "/logs-a/_search" --data "$1"; }
same "match, scored" "$(S '{"query":{"match":{"msg":"disk full"}}}' | jq_py 'print(d["hits"]["total"]["value"], [(h["_id"], round(h["_score"],3)) for h in d["hits"]["hits"]])')" "2 [('a/b c', 1.016), ('1', 0.818)]"
same "match with operator and" "$(S '{"query":{"match":{"msg":{"query":"disk full","operator":"and"}}}}' | ids)" "a/b c,1"
same "match_phrase" "$(S '{"query":{"match_phrase":{"msg":"almost full"}}}' | ids)" "a/b c"
same "bool with a term filter" "$(S '{"query":{"bool":{"must":[{"match":{"msg":"disk"}}],"filter":[{"term":{"level":"ERROR"}}]}}}' | ids)" "1"
same "a date range, sorted" "$(S '{"query":{"range":{"@timestamp":{"gte":"2026-11-20T11:00:00Z","lt":"2026-11-22"}}},"sort":[{"@timestamp":"asc"}]}' | jq_py 'print([(h["_id"], h["sort"]) for h in d["hits"]["hits"]])')" "[('2', [1795174200000]), ('a/b c', [1795252500000])]"
same "a number range, _source filtered" "$(S '{"query":{"range":{"n":{"gt":3}}},"sort":[{"n":{"order":"desc"}}],"_source":["n"]}' | jq_py 'print([(h["_id"], h["_source"]) for h in d["hits"]["hits"]])')" "[('a/b c', {'n': 8}), ('2', {'n': 5})]"
same "fuzziness AUTO" "$(S '{"query":{"match":{"msg":{"query":"dsik","fuzziness":"AUTO"}}}}' | ids)" "a/b c,1"
same "fuzziness counts an edit of the first letter as any other, as Lucene does: suer finds user" \
    "$(S '{"query":{"match":{"msg":{"query":"suer","fuzziness":"AUTO"}}}}' | ids)" "2"
same "query_string" "$(S '{"query":{"query_string":{"query":"msg:disk AND NOT level:WARN"}}}' | ids)" "1"
same "a query_string ending in NOT is refused, as Elasticsearch refuses it" \
    "$(S '{"query":{"query_string":{"query":"msg:disk NOT"}}}' | jq_py 'print(d["status"], d["error"]["type"])')" "400 query_shard_exception"
same "a query_string's groups nested" "$(S '{"query":{"query_string":{"query":"(((msg:disk AND NOT level:WARN)))"}}}' | ids)" "1"
# Groups nest as bool queries do, at most 20 deep: 20,000 of them refused with 400, and the worker answers on (its
# parser recursed once a group and overflowed the stack: fuzz_search_es_dsl).
deep=$(python3 -c 'print("{\"query\":{\"query_string\":{\"query\":\"" + "(" * 20000 + "msg:disk" + ")" * 20000 + "\"}}}")')
same "a query_string nested past the bound is refused, and the runtime answers on" \
    "$(S "$deep" | jq_py 'print(d["status"], "nested depth" in d["error"]["reason"])') $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "400 True 200"
same "?q=" "$(E GET '/logs-a/_search?q=user' | ids)" "2"
same "a window past 10,000 or a negative size is refused, a negative slop read as none" "$(S '{"query":{"match_all":{}},"from":9995,"size":10}' | jq_py 'print(d["status"])') $(S '{"query":{"match_all":{}},"size":-1}' | jq_py 'print(d["status"])') $(S '{"query":{"match_phrase":{"msg":{"query":"almost full","slop":-1}}}}' | ids)" "400 400 a/b c"
same "query_string * and *:* are every document, as Grafana sends them" "$(S '{"query":{"query_string":{"query":"*","analyze_wildcard":true}}}' | jq_py 'print(d["hits"]["total"]["value"])') $(S '{"query":{"query_string":{"query":"*:*"}}}' | jq_py 'print(d["hits"]["total"]["value"])')" "$(S '{"query":{"match_all":{}}}' | jq_py 'print(d["hits"]["total"]["value"])') $(S '{"query":{"match_all":{}}}' | jq_py 'print(d["hits"]["total"]["value"])')"
same "an index pattern" "$(E POST '/logs-*/_search' --data '{"query":{"match":{"msg":"disk"}},"size":5}' | jq_py 'print(sorted((h["_index"],h["_id"]) for h in d["hits"]["hits"]))')" "[('logs-a', '1'), ('logs-a', 'a/b c'), ('logs-b', 'b1')]"
same "refresh and force-merge over an index expression, as Rally and OpenSearch Benchmark send them" \
    "$(E POST /_all/_refresh -o /dev/null -w '%{http_code}') $(E POST '/logs-a,logs-b/_forcemerge?max_num_segments=1' -o /dev/null -w '%{http_code}') $(E POST '/logs-*/_refresh' -o /dev/null -w '%{http_code}') $(E POST /logs-a,nope/_refresh | jq_py 'print(d["status"])')" \
    "200 200 200 404"
tid=$(E POST '/logs-a/_forcemerge?max_num_segments=1&wait_for_completion=false' | jq_py 'print(d["task"])')
same "a force-merge told not to wait answers its task, which _tasks reports done, and lists none running" \
    "$(E GET "/_tasks/$tid" | jq_py 'print(d["completed"], d["task"]["action"], "_shards" in d["response"])') $(E GET '/_tasks?actions=*forcemerge*' | jq_py 'print(d["nodes"])')" \
    "True indices:admin/forcemerge True {}"
same "a bare /_all names no index: DELETE /_all refused, every index kept" \
    "$(E DELETE /_all | jq_py 'print(d["status"])') $(E HEAD /logs-a -o /dev/null -w '%{http_code}') $(E HEAD /logs-b -o /dev/null -w '%{http_code}')" "400 200 200"
same "highlight" "$(S '{"query":{"match":{"msg":"disk"}},"highlight":{"fields":{"msg":{}}}}' | jq_py 'print([h.get("highlight") for h in d["hits"]["hits"]][:2])')" "[{'msg': ['<em>disk</em> almost full']}, {'msg': ['<em>disk</em> full on node seven']}]"
same "ids" "$(S '{"query":{"ids":{"values":["a/b c"]}}}' | ids)" "a/b c"
same "docvalue_fields and fields in each hit, _source off, as VectorDBBench reads its ids" \
    "$(S '{"query":{"match":{"msg":"disk"}},"_source":false,"docvalue_fields":["n"],"fields":[{"field":"level"}],"stored_fields":"_none_"}' | jq_py 'print(sorted((h["_id"], h.get("fields"), "_source" in h) for h in d["hits"]["hits"]))')" \
    "[('1', {'level': ['ERROR'], 'n': [3]}, False), ('a/b c', {'level': ['WARN'], 'n': [8]}, False)]"
a=$(S '{"size":0,"aggs":{"lv":{"terms":{"field":"level"}},"per_day":{"date_histogram":{"field":"@timestamp","calendar_interval":"day"}},"st":{"stats":{"field":"n"}},"c":{"cardinality":{"field":"level"}}}}')
same "terms" "$(echo "$a" | jq_py 'print([(b["key"],b["doc_count"]) for b in d["aggregations"]["lv"]["buckets"]])')" "[('ERROR', 1), ('INFO', 1), ('WARN', 1)]"
same "date_histogram" "$(echo "$a" | jq_py 'print([(b["key_as_string"],b["doc_count"]) for b in d["aggregations"]["per_day"]["buckets"]])')" "[('2026-11-20T00:00:00.000Z', 2), ('2026-11-21T00:00:00.000Z', 1)]"
same "stats and cardinality" "$(echo "$a" | jq_py 'a=d["aggregations"]; print(a["st"]["count"], a["st"]["min"], a["st"]["max"], a["st"]["sum"], a["c"]["value"])')" "3 3.0 8.0 16.0 3"
same "collapse" "$(S '{"collapse":{"field":"level"},"sort":[{"n":"asc"}],"query":{"match_all":{}}}' | jq_py 'print([(h["_id"], h.get("fields")["level"][0]) for h in d["hits"]["hits"]])')" "[('1', 'ERROR'), ('2', 'INFO'), ('a/b c', 'WARN')]"
same "suggest" "$(S '{"size":0,"suggest":{"s":{"text":"dsik ful","term":{"field":"msg"}}}}' | jq_py 'print([(e["text"], [o["text"] for o in e["options"]]) for e in d["suggest"]["s"]])')" "[('dsik', ['disk']), ('ful', ['full'])]"
same "_count" "$(E POST /logs-a/_count --data '{"query":{"match":{"msg":"disk"}}}' | jq_py 'print(d["count"])')" "2"
printf '%s\n' '{"index":"logs-a"}' '{"query":{"match":{"msg":"user"}}}' '{"index":"logs-b"}' '{"query":{"match_all":{}}}' > "$T/ms"
same "_msearch" "$(E POST /_msearch -H 'Content-Type: application/x-ndjson' --data-binary @"$T/ms" | jq_py 'print([r["hits"]["total"]["value"] for r in d["responses"]])')" "[1, 1]"
same "_mget" "$(E POST /_mget --data '{"docs":[{"_index":"logs-a","_id":"2"},{"_index":"logs-a","_id":"zz"}]}' | jq_py 'print([x.get("found") for x in d["docs"]])')" "[True, False]"
sid=$(E POST '/logs-a/_search?scroll=1m' --data '{"size":2,"sort":["_doc"]}' | jq_py 'print(d["_scroll_id"])')
same "a scroll's second page" "$(E POST /_search/scroll --data "{\"scroll\":\"1m\",\"scroll_id\":\"$sid\"}" | ids)" "a/b c"
same "a document by an id with a slash and a space" "$(E GET /logs-a/_doc/a%2Fb%20c | jq_py 'print(d["found"], d["_source"]["level"])')" "True WARN"
E POST '/logs-a/_update/2?refresh=true' --data '{"doc":{"level":"DEBUG"}}' >/dev/null
same "a partial update keeps the other fields" "$(E GET /logs-a/_source/2 | jq_py 'print(d["level"], d["msg"])')" "DEBUG user logged in"
same "_create of an existing id" "$(E PUT '/logs-a/_create/1' --data '{"msg":"x"}' | jq_py 'print(d["status"], d["error"]["type"])')" "409 version_conflict_engine_exception"
same "_delete_by_query" "$(E POST '/logs-a/_delete_by_query?refresh=true' --data '{"query":{"term":{"level":"WARN"}}}' | jq_py 'print(d["deleted"])') $(E POST /logs-a/_count --data '{}' | jq_py 'print(d["count"])')" "1 2"
same "a dynamic mapping" "$(E GET /logs-b/_mapping | jq_py 'print(sorted((k,v["type"]) for k,v in d["logs-b"]["mappings"]["properties"].items()))')" "[('@timestamp', 'date'), ('level', 'text'), ('msg', 'text'), ('n', 'long')]"
same "a wrong password" "$(curl -s -u elastic:wrong "$B/_cluster/health" | jq_py 'print(d["status"], d["error"]["type"])')" "401 security_exception"

E PUT /places --data '{"mappings":{"properties":{"name":{"type":"text"},"loc":{"type":"geo_point"},"emb":{"type":"dense_vector","dims":3}}}}' >/dev/null
printf '%s\n' \
 '{"index":{"_index":"places","_id":"berlin"}}' '{"name":"Berlin Mitte","loc":{"lat":52.52,"lon":13.405},"emb":[1,0,0]}' \
 '{"index":{"_index":"places","_id":"potsdam"}}' '{"name":"Potsdam Zentrum","loc":"52.39,13.06","emb":[0.9,0.1,0]}' \
 '{"index":{"_index":"places","_id":"munich"}}' '{"name":"Muenchen Altstadt","loc":[11.576,48.137],"emb":[0,0,1]}' > "$T/places"
E POST '/_bulk?refresh=true' -H 'Content-Type: application/x-ndjson' --data-binary @"$T/places" >/dev/null
PS() { E POST /places/_search --data "$1"; }
same "geo_distance over the three point forms" "$(PS '{"query":{"geo_distance":{"distance":"40km","loc":{"lat":52.5,"lon":13.4}}}}' | jq_py 'print(sorted(h["_id"] for h in d["hits"]["hits"]))')" "['berlin', 'potsdam']"
same "geo_bounding_box" "$(PS '{"query":{"geo_bounding_box":{"loc":{"top_left":{"lat":53,"lon":11},"bottom_right":{"lat":48,"lon":14}}}}}' | jq_py 'print(sorted(h["_id"] for h in d["hits"]["hits"]))')" "['berlin', 'munich', 'potsdam']"
same "sorted by _geo_distance from Munich, in km" "$(PS '{"query":{"match_all":{}},"sort":[{"_geo_distance":{"loc":{"lat":48.137,"lon":11.576},"order":"asc","unit":"km"}}]}' | jq_py 'print(",".join(h["_id"] for h in d["hits"]["hits"]), [round(h["sort"][0]) for h in d["hits"]["hits"]])')" "munich,potsdam,berlin [0, 485, 504]"
same "and descending from a [lon, lat] point" "$(PS '{"sort":[{"_geo_distance":{"loc":[11.576,48.137],"order":"desc"}}]}' | ids)" "berlin,potsdam,munich"
same "a gauss decay over a geo_point's distance, as Rally's geonames asks it" \
    "$(PS '{"query":{"function_score":{"query":{"match_all":{}},"gauss":{"loc":{"origin":"48.137, 11.576","scale":"500km","offset":"0km","decay":0.1}}}}}' | jq_py 'print([(h["_id"], round(h["_score"], 2)) for h in d["hits"]["hits"]])')" \
    "[('munich', 1.0), ('potsdam', 0.12), ('berlin', 0.1)]"
same "knn" "$(PS '{"knn":{"field":"emb","query_vector":[1,0,0],"k":2,"num_candidates":10}}' | ids)" "berlin,potsdam"
same "knn beside a query" "$(PS '{"query":{"match":{"name":"altstadt"}},"knn":{"field":"emb","query_vector":[1,0,0],"k":1,"num_candidates":10}}' | ids)" "berlin,munich"
same "RRF of a query and knn" "$(PS '{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match":{"name":"altstadt"}}}},{"knn":{"field":"emb","query_vector":[1,0,0],"k":2,"num_candidates":10}}],"rank_window_size":5}}}' | jq_py 'print([(h["_id"], round(h["_score"],4)) for h in d["hits"]["hits"]])')" "[('berlin', 0.0164), ('munich', 0.0164), ('potsdam', 0.0161)]"
same "_analyze cuts as the index does" "$(E POST /_analyze --data '{"text":"Grüße aus Köln, 2026!"}' | jq_py 'print([t["token"] for t in d["tokens"]])')" "['gruße', 'aus', 'koln', '2026']"
same "_reindex with a query" "$(E POST /_reindex --data '{"source":{"index":"places","query":{"match":{"name":"berlin"}}},"dest":{"index":"copy"}}' | jq_py 'print(d["created"])') $(E POST /copy/_count --data '{}' | jq_py 'print(d["count"])')" "1 1"
seq=$(E PUT '/v/_doc/1?refresh=true' --data '{"a":1}' | jq_py 'print(d["_seq_no"])')
same "if_seq_no current: written" "$(E PUT "/v/_doc/1?refresh=true&if_seq_no=$seq&if_primary_term=1" --data '{"a":2}' | jq_py 'print(d["_version"], d["result"])')" "2 updated"
same "if_seq_no stale: 409" "$(E PUT "/v/_doc/1?if_seq_no=$seq&if_primary_term=1" --data '{"a":3}' | jq_py 'print(d["status"])')" "409"
same "an external version, and a lower one refused" "$(E PUT '/v/_doc/2?version=10&version_type=external&refresh=true' --data '{"a":1}' | jq_py 'print(d["_version"])') $(E PUT '/v/_doc/2?version=5&version_type=external' --data '{"a":1}' | jq_py 'print(d["status"])')" "10 409"

E PUT /logs-2020.01.01 --data '{}' >/dev/null
E PUT /logs-2099.01.01 --data '{}' >/dev/null
for _ in $(seq 1 40); do [ "$(E HEAD /logs-2020.01.01 -o /dev/null -w '%{http_code}')" = 404 ] && break; sleep 0.5; done
same "--keep drops a past day index and keeps a future one" "$(E HEAD /logs-2020.01.01 -o /dev/null -w '%{http_code}') $(E HEAD /logs-2099.01.01 -o /dev/null -w '%{http_code}')" "404 200"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 58 ] || exit 1
