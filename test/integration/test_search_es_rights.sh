#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the ES API checks a key's indexes against every index an expression resolves to, asks a key on
# each way that reads an index's shape, and holds scrolls and points in time to the credential that opened them and to
# ES's bounds -- each refusal beside the same call that is allowed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * _delete_by_query on `pub1,secret` checked as the expression (prefix pub) and run on secret too
#   * _aliases remove_index deleting an index outside the key's pattern, on bare indexes.update
#   * GET /*/_mapping, HEAD /<index>, GET /<index>/_settings and _refresh answered with no key at all
#   * DELETE /_search/scroll/_all with no key ending every client's export; one key reading or freeing another's
#   * scroll=365d and keep_alive=2d kept for a year; the 501st scroll context taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_es_rights
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1996))
trap daemon_stop EXIT

echo "=== Integration: ES rights per index, scrolls and points in time ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
for ix in pub1 secret shop-a-x shop-b-products; do
    wait_task "$P" "$(api "$P" POST "/indexes/$ix/documents?primaryKey=id" --data '[{"id":1,"t":"one"},{"id":2,"t":"two"}]' | task_of)" >/dev/null
done
mk() { api "$P" POST /keys --data "{\"name\":\"$1\",\"actions\":$2,\"indexes\":$3,\"expiresAt\":null}" | jq_py 'print(d["key"])'; }
KD=$(mk del '["documents.delete","search"]' '["pub*"]')
KU=$(mk upd '["indexes.update","search"]' '["shop-a-*"]')
KS=$(mk s1 '["search"]' '["pub*"]')
KS2=$(mk s2 '["search"]' '["pub*"]')
es() { local k=$1 m=$2 p=$3; shift 3; curl -s -X "$m" ${k:+-H "Authorization: Bearer $k"} -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
code() {
    local k=$1 m=$2 p=$3; shift 3
    local how=(-X "$m"); [ "$m" = HEAD ] && how=(-I)
    curl -s -m 10 -o /dev/null -w '%{http_code}' "${how[@]}" ${k:+-H "Authorization: Bearer $k"} -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"
}
docs() { api "$P" GET "/indexes/$1/stats" | jq_py 'print(d.get("numberOfDocuments"))'; }

same "_delete_by_query on pub1,secret by a pub* key is refused" "$(code "$KD" POST '/pub1,secret/_delete_by_query' --data '{"query":{"match_all":{}}}')" "403"
wait_idle "$P"
same "and secret keeps its documents" "$(docs secret)" "2"
c=$(code "$KD" POST '/pub1/_delete_by_query?refresh=true' --data '{"query":{"match_all":{}}}')
for _ in $(seq 50); do [ "$(docs pub1)" = 0 ] && break; sleep 0.1; done
same "the same on pub1 alone deletes them" "$c $(docs pub1)" "200 0"
same "_aliases remove_index by a key without indexes.delete is refused" "$(code "$KU" POST /_aliases --data '{"actions":[{"remove_index":{"index":"shop-b-products"}}]}')" "401"
KX=$(mk upd2 '["indexes.update","indexes.delete","search"]' '["shop-a-*"]')
same "and by one with it, of another pattern's index" "$(code "$KX" POST /_aliases --data '{"actions":[{"remove_index":{"index":"shop-b-products"}}]}')" "403"
wait_idle "$P"
same "and that index is still there" "$(api "$P" GET /indexes/shop-b-products | jq_py 'print(d.get("uid"))')" "shop-b-products"
same "an alias of its own index is taken" "$(code "$KU" POST /_aliases --data '{"actions":[{"add":{"index":"shop-a-x","alias":"shop-a-all"}}]}')" "200"
same "an alias over another's index is not" "$(code "$KU" POST /_aliases --data '{"actions":[{"add":{"index":"shop-b-products","alias":"shop-a-b"}}]}')" "403"
same "without a key: GET /*/_mapping, HEAD /secret, GET /secret/_settings, POST /_refresh, /secret/_refresh" \
    "$(code "" GET '/*/_mapping') $(code "" HEAD /secret) $(code "" GET /secret/_settings) $(code "" POST /_refresh) $(code "" POST /secret/_refresh)" "401 401 401 401 401"
same "with the master key they answer" "$(code "$SKEY" GET '/*/_mapping') $(code "$SKEY" HEAD /secret) $(code "$SKEY" GET /secret/_settings)" "200 200 200"

sid=$(es "$KS" POST '/pub*/_search?scroll=1m' --data '{"size":1,"query":{"match_all":{}}}' | jq_py 'print(d["_scroll_id"])')
wait_task "$P" "$(api "$P" POST "/indexes/pub2/documents?primaryKey=id" --data '[{"id":1},{"id":2},{"id":3}]' | task_of)" >/dev/null
sid=$(es "$KS" POST '/pub2/_search?scroll=1m' --data '{"size":1,"query":{"match_all":{}}}' | jq_py 'print(d["_scroll_id"])')
same "DELETE /_search/scroll/_all without a key is refused" "$(code "" DELETE /_search/scroll/_all)" "401"
same "another key reads none of a scroll" "$(code "$KS2" POST /_search/scroll --data "{\"scroll\":\"1m\",\"scroll_id\":\"$sid\"}")" "404"
same "and frees none of it with _all" "$(es "$KS2" DELETE /_search/scroll/_all | jq_py 'print(d["num_freed"])')" "0"
same "its own key reads on" "$(es "$KS" POST /_search/scroll --data "{\"scroll\":\"1m\",\"scroll_id\":\"$sid\"}" | jq_py 'print(len(d["hits"]["hits"]))')" "1"
same "scroll=365d is refused" "$(code "$KS" POST '/pub2/_search?scroll=365d' --data '{"query":{"match_all":{}}}')" "400"
pit=$(es "$KS" POST '/pub2/_pit?keep_alive=1m' | jq_py 'print(d["id"])')
same "a point in time of 2d is refused" "$(code "$KS" POST '/pub2/_pit?keep_alive=2d')" "400"
same "another key searches no point in time of this one" "$(code "$KS2" POST /_search --data "{\"pit\":{\"id\":\"$pit\"}}")" "404"
same "nor closes it" "$(es "$KS2" DELETE /_pit --data "{\"id\":\"$pit\"}" | jq_py 'print(d["num_freed"])')" "0"
same "its own key searches it" "$(code "$KS" POST /_search --data "{\"pit\":{\"id\":\"$pit\"}}")" "200"
same "the 501st scroll is refused" "$(python3 - "$P" "$KS" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
last = 0
for i in range(501):
    c.request("POST", "/pub2/_search?scroll=1m", json.dumps({"size": 1}), h)
    r = c.getresponse(); r.read(); last = r.status
print(last)
PY
)" "429"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
