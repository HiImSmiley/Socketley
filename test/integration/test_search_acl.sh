#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: documents' _acl tokens -- a document is found only by an asker holding one of its tokens, on every
# path that can show it (search, totals, facets, facet search, multi-search, documents, /similar), each beside its
# positive counterpart; the master key sees all; _acl from a writer without it is dropped.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * another key's document among the hits, in the total, in a facet count or a facet search
#   * a multi-search, a document read or browse, or /similar showing what a search would not
#   * the master key held to the tokens
#   * a writer without the master key giving a document an _acl
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_acl
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1934))
trap daemon_stop EXIT

echo "=== Integration: _acl tokens on every path ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/d/settings --data '{"filterableAttributes":["owner"],"embedders":{"e":{"source":"userProvided","dimensions":2}}}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":1,"t":"doc open","owner":"none","_vectors":{"e":[1,0]}},{"id":2,"t":"doc alice","owner":"alice","_acl":["k:alice"],"_vectors":{"e":[0.9,0.1]}},{"id":3,"t":"doc bob","owner":"bob","_acl":["k:bob"],"_vectors":{"e":[0.8,0.2]}}]' | task_of)" >/dev/null
key() { api "$P" POST /keys --data "{\"name\":\"$1\",\"actions\":[\"search\",\"documents.get\"],\"indexes\":[\"d\"],\"expiresAt\":null}" | jq_py 'print(d["key"])'; }
KA=$(key alice); KB=$(key bob)
as() { local k=$1 m=$2 p=$3; shift 3; curl -s -X "$m" -H "Authorization: Bearer $k" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
ids() { jq_py 'print(",".join(sorted(str(h["id"]) for h in d.get("hits", d.get("results", [])))))'; }
same "a search shows a key its own and the open ones" "$(as "$KA" POST /indexes/d/search --data '{"q":"doc"}' | ids) $(as "$KB" POST /indexes/d/search --data '{"q":"doc"}' | ids)" "1,2 1,3"
same "the total counts only them" "$(as "$KA" POST /indexes/d/search --data '{"q":"doc"}' | jq_py 'print(d["estimatedTotalHits"])')" "2"
same "facet counts too" "$(as "$KA" POST /indexes/d/search --data '{"q":"","facets":["owner"]}' | jq_py 'print(sorted(d["facetDistribution"]["owner"].items()))')" "[('alice', 1), ('none', 1)]"
same "a facet search too" "$(as "$KA" POST /indexes/d/facet-search --data '{"facetName":"owner","facetQuery":""}' | jq_py 'print(sorted(f["value"] for f in d["facetHits"]))')" "['alice', 'none']"
same "a multi-search too" "$(as "$KB" POST /multi-search --data '{"queries":[{"indexUid":"d","q":"doc"}]}' | jq_py 'print(",".join(sorted(str(h["id"]) for h in d["results"][0]["hits"])))')" "1,3"
same "documents browsed too" "$(as "$KA" GET '/indexes/d/documents?limit=10' | ids)" "1,2"
same "another's document read is not found, one's own is" "$(as "$KA" GET /indexes/d/documents/3 -o /dev/null -w '%{http_code}') $(as "$KA" GET /indexes/d/documents/2 -o /dev/null -w '%{http_code}')" "404 200"
same "/similar too" "$(as "$KA" POST /indexes/d/similar --data '{"id":1,"embedder":"e"}' | ids)" "2"
same "the master key sees every document" "$(api "$P" POST /indexes/d/search --data '{"q":"doc"}' | ids)" "1,2,3"
KW=$(api "$P" POST /keys --data '{"name":"writer","actions":["documents.add","search"],"indexes":["d"],"expiresAt":null}' | jq_py 'print(d["key"])')
t=$(as "$KW" POST /indexes/d/documents --data '[{"id":4,"t":"doc sneaky","_acl":["k:nobody"]}]' | task_of)
wait_task "$P" "$t" >/dev/null
same "an _acl from a writer without the master key is dropped" "$(as "$KA" POST /indexes/d/search --data '{"q":"sneaky"}' | ids)" "4"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 10 ] || exit 1
