#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: documents' _acl tokens and an index's displayedAttributes on the Elasticsearch and Typesense APIs
# of a search runtime, as on its Meilisearch API (test_search_acl.sh) -- a document is found, counted, aggregated,
# suggested from, read and exported only by an asker holding one of its tokens, each beside its positive counterpart
# (the document's owner, or the master key); /similar of a document the asker may not see is not found.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * another key's document in an ES _search, _msearch, _count, a terms aggregation, a global aggregation or suggest
#   * an ES _doc, _source or _mget read of it answered
#   * a Typesense document read or export showing it
#   * a field displayedAttributes leaves out shown by ES or Typesense
#   * /similar answering about a document the asker may not read (its neighbours, its existence)
#   * an ES hit of a document written by the Meilisearch API without its _id
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_acl_apis
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1952))
trap daemon_stop EXIT

echo "=== Integration: _acl and displayedAttributes on the ES and Typesense APIs ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,elasticsearch,typesense -s >/dev/null 2>&1 \
    || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/d/settings --data '{"filterableAttributes":["owner"],"displayedAttributes":["id","t","owner","_acl"],"embedders":{"e":{"source":"userProvided","dimensions":2}}}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":1,"t":"doc open zebra","owner":"none","secret":"s1","_vectors":{"e":[1,0]}},{"id":2,"t":"doc alice unicornword","owner":"alice","secret":"s2","_acl":["k:alice"],"_vectors":{"e":[0.9,0.1]}},{"id":3,"t":"doc bob","owner":"bob","_acl":["k:bob"],"_vectors":{"e":[0.8,0.2]}}]' | task_of)" >/dev/null
key() { api "$P" POST /keys --data "{\"name\":\"$1\",\"actions\":[\"search\",\"documents.get\"],\"indexes\":[\"d\"],\"expiresAt\":null}" | jq_py 'print(d["key"])'; }
KA=$(key alice); KB=$(key bob)
as() { local k=$1 m=$2 p=$3; shift 3; curl -s -X "$m" -H "Authorization: Bearer $k" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
ts() { curl -s -H "X-TYPESENSE-API-KEY: $1" "http://127.0.0.1:$P$2"; }
es_ids() { jq_py 'print(",".join(sorted(h["_source"]["id"].__str__() for h in d["hits"]["hits"])))'; }

same "ES _search: a key finds its own and the open documents" "$(as "$KB" POST /d/_search --data '{"query":{"match":{"t":"doc"}}}' | es_ids) $(as "$KA" POST /d/_search --data '{"query":{"match":{"t":"doc"}}}' | es_ids)" "1,3 1,2"
same "and its total counts only them" "$(as "$KB" POST /d/_search --data '{"query":{"match":{"t":"doc"}}}' | jq_py 'print(d["hits"]["total"]["value"])')" "2"
same "ES _count of another's word: none, its owner one" "$(as "$KB" POST /d/_count --data '{"query":{"match":{"t":"unicornword"}}}' | jq_py 'print(d["count"])') $(as "$KA" POST /d/_count --data '{"query":{"match":{"t":"unicornword"}}}' | jq_py 'print(d["count"])')" "0 1"
same "ES _msearch too" "$(printf '{"index":"d"}\n{"query":{"match":{"t":"unicornword"}}}\n' | as "$KB" POST /_msearch -H 'Content-Type: application/x-ndjson' --data-binary @- | jq_py 'print(d["responses"][0]["hits"]["total"]["value"])')" "0"
same "a terms aggregation counts no value of another's document" "$(as "$KB" POST /d/_search --data '{"size":0,"aggs":{"o":{"terms":{"field":"owner"}}}}' | jq_py 'print(sorted(b["key"] for b in d["aggregations"]["o"]["buckets"]))')" "['bob', 'none']"
same "nor a global one" "$(as "$KB" POST /d/_search --data '{"size":0,"query":{"match":{"t":"bob"}},"aggs":{"g":{"global":{},"aggs":{"o":{"terms":{"field":"owner"}}}}}}' | jq_py 'print(sorted(b["key"] for b in d["aggregations"]["g"]["o"]["buckets"]))')" "['bob', 'none']"
same "suggest offers no word only another's document holds, to its owner it does" "$(as "$KB" POST /d/_search --data '{"size":0,"suggest":{"s":{"text":"unicornwrd","term":{"field":"t"}}}}' | jq_py 'print([o["text"] for o in d["suggest"]["s"][0]["options"]])') $(as "$KA" POST /d/_search --data '{"size":0,"suggest":{"s":{"text":"unicornwrd","term":{"field":"t"}}}}' | jq_py 'print([o["text"] for o in d["suggest"]["s"][0]["options"]])')" "[] ['unicornword']"
same "ES _doc of another's document is not found, one's own is" "$(as "$KB" GET /d/_doc/2 -o /dev/null -w '%{http_code}') $(as "$KA" GET /d/_doc/2 -o /dev/null -w '%{http_code}') $(as "$KB" GET /d/_source/2 -o /dev/null -w '%{http_code}')" "404 200 404"
same "ES _mget finds only what the key may see" "$(as "$KB" POST /d/_mget --data '{"ids":["1","2","3"]}' | jq_py 'print([x["found"] for x in d["docs"]])')" "[True, False, True]"
same "ES _source leaves out what displayedAttributes does" "$(as "$KA" GET /d/_doc/2 | jq_py 'print(sorted(d["_source"]))')" "['_acl', 'id', 'owner', 't']"
same "an ES hit of a document the Meilisearch API wrote has its _id" "$(as "$KB" POST /d/_search --data '{"query":{"match":{"t":"zebra"}}}' | jq_py 'print([h["_id"] for h in d["hits"]["hits"]])')" "['1']"
same "Typesense: another's document is not found, one's own is" "$(ts "$KB" /collections/d/documents/2 | jq_py 'print("id" in d)') $(ts "$KA" /collections/d/documents/2 | jq_py 'print(d.get("id"))')" "False 2"
same "a Typesense export holds only what the key may see, as displayed" "$(ts "$KB" /collections/d/documents/export | python3 -c "import sys,json; print([sorted(json.loads(l)) for l in sys.stdin if l.strip()])")" "[['id', 'owner', 't'], ['_acl', 'id', 'owner', 't']]"
same "/similar of another's document answers as of one that is not, of one's own it answers" "$(as "$KB" POST /indexes/d/similar --data '{"id":2,"embedder":"e"}' | jq_py 'print(d["code"])') $(as "$KB" POST /indexes/d/similar --data '{"id":99,"embedder":"e"}' | jq_py 'print(d["code"])') $(as "$KA" POST /indexes/d/similar --data '{"id":2,"embedder":"e"}' | hit_ids)" "not_found_similar_id not_found_similar_id 1"
same "the master key sees every document on each API" "$(api "$P" POST /d/_count --data '{"query":{"match_all":{}}}' | jq_py 'print(d["count"])') $(curl -s -H "X-TYPESENSE-API-KEY: $SKEY" "http://127.0.0.1:$P/collections/d/documents/export" | grep -c .)" "3 3"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 15 ] || exit 1
