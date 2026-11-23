#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: fields indexed and not stored -- x-socketley-storedAttributes and an Elasticsearch mapping's
# _source: a search still finds and counts by them, a GET and a hit do not show them, the documents' file is that much
# smaller, and a change that would cut the documents again is refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a field left unstored kept in the stored document, or the primary key dropped with the others
#   * an unstored field no longer found by a search, or no longer counted in a facet
#   * the documents' file as large as when every field is stored
#   * a reindex taken on an index that cannot cut again what it did not store
#   * an Elasticsearch mapping's _source ignored
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_stored
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1997))
trap daemon_stop EXIT

echo "=== Integration: fields indexed and not stored ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
python3 - "$T/docs.json" <<'PY'
import json, random, sys
random.seed(5)
words = "harbor lantern meadow copper violet ember quarry saddle thistle orchard".split()
docs = [{"id": i, "title": "book %d" % i, "genre": ["novel", "poem"][i % 2],
         "body": " ".join(random.choice(words) for _ in range(300))} for i in range(300)]
docs[7]["body"] += " zanzibarite"
json.dump(docs, open(sys.argv[1], "w"))
PY
for ix in some every; do
    s='{"filterableAttributes":["genre"]}'
    [ "$ix" = some ] && s='{"filterableAttributes":["genre"],"x-socketley-storedAttributes":["title"]}'
    wait_task "$P" "$(api "$P" PATCH /indexes/$ix/settings --data "$s" | task_of)" >/dev/null
    wait_task "$P" "$(api "$P" POST /indexes/$ix/documents --data-binary @"$T/docs.json" | task_of)" >/dev/null
done

same "a GET shows the stored fields and the key alone" "$(api "$P" GET /indexes/some/documents/7 | jq_py 'print(sorted(d))')" "['id', 'title']"
same "a search finds a document by a field not stored" "$(api "$P" POST /indexes/some/search --data '{"q":"zanzibarite"}' | hit_ids)" "7"
same "and its hit does not show that field" "$(api "$P" POST /indexes/some/search --data '{"q":"zanzibarite"}' | jq_py 'print(sorted(d["hits"][0]))')" "['id', 'title']"
same "a facet counts by a field not stored" "$(api "$P" POST /indexes/some/search --data '{"q":"","facets":["genre"],"filter":"genre = poem","limit":0}' | jq_py 'print(d["facetDistribution"]["genre"])')" "{'poem': 150}"

# Left alone 30 s each index writes its documents out: the file of the one storing a field of four against the one
# storing all.
size_of() { find "$T/s" -path "*$1*" -name 'seg-*.d' -printf '%s\n' | awk '{n += $1} END {print n + 0}'; }
for _ in $(seq 1 90); do
    [ "$(size_of /some/)" -gt 0 ] && [ "$(size_of /every/)" -gt 0 ] && break
    sleep 1
done
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
some=$(size_of /some/) every=$(size_of /every/)
same "the documents' file is a tenth or less of the one storing every field" "$([ "$some" -gt 0 ] && [ $((some * 10)) -le "$every" ] && echo yes || echo "$some vs $every")" "yes"
same "after a restart a search still finds by the field not stored" "$(api "$P" POST /indexes/some/search --data '{"q":"zanzibarite"}' | hit_ids)" "7"

t=$(api "$P" PATCH /indexes/some/settings --data '{"stopWords":["harbor"]}' | task_of)
same "a change that cuts the documents again is refused" "$(wait_task "$P" "$t") $(api "$P" GET /tasks/$t | jq_py 'print(d["error"]["code"])')" "failed invalid_settings_stored_attributes"
same "and the index answers as before" "$(api "$P" POST /indexes/some/search --data '{"q":"zanzibarite"}' | hit_ids)" "7"
same "the setting takes an array of strings alone" "$(api "$P" PATCH /indexes/some/settings --data '{"x-socketley-storedAttributes":"title"}' | jq_py 'print(d.get("code"))')" "invalid_settings_stored_attributes"

# Elasticsearch: a mapping with _source off stores no field; a search still finds the document.
E() { local m=$1 p=$2; shift 2; curl -s -X "$m" -H "Authorization: ApiKey $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
E PUT /logs --data '{"mappings":{"_source":{"enabled":false},"properties":{"msg":{"type":"text"}}}}' >/dev/null
E PUT '/logs/_doc/1?refresh=wait_for' --data '{"msg":"disk quota exceeded on vault"}' >/dev/null
same "an Elasticsearch index with _source off finds by the field" "$(E POST /logs/_search --data '{"query":{"match":{"msg":"quota"}}}' | jq_py 'print(d["hits"]["total"]["value"])')" "1"
same "and keeps none of it, its hits without _source as Elasticsearch's" "$(E POST /logs/_search --data '{"query":{"match":{"msg":"quota"}}}' | jq_py 'print("_source" in d["hits"]["hits"][0])')" "False"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
