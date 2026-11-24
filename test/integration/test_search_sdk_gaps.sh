#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what the SDK suites found the runtime answering otherwise than Meilisearch 1.56.2, each as the
# suite asks it -- an NDJSON body of objects not apart by lines (meilisearch-rust), a synonym's words in the order
# given (-ruby), an empty attributesToSearchOn (-ruby), queryVector (-ruby, -rust), a federated hit's _vectors only
# where asked (-rust), a webhook's headers cleared by null (-rust), /similar's performanceDetails (-js, -python), a
# locale Meilisearch does not know (-go), /network and a huggingFace embedder answered as not built (-js, -go,
# -python, -php), a multi-search's results with their metadata (-go).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * `{...}{...}` read as one malformed line
#   * synonyms sorted where Meilisearch keeps them as given
#   * `attributesToSearchOn: []` searching every attribute
#   * a vector search with retrieveVectors that answers no queryVector
#   * a federated search that shows _vectors no query asked for
#   * `headers: null` leaving a webhook's headers
#   * /similar without its performanceDetails
#   * `locales: ["foo"]` taken
#   * /network answered otherwise than as Meilisearch with the feature off, or handed to the Elasticsearch API
#   * a huggingFace embedder taken, or refused without the hint
#   * a multi-search result without its metadata where Meili-Include-Metadata asks for it
#   * a federated search's performanceDetails empty (-java)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_sdk_gaps
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1898))
trap daemon_stop EXIT

echo "=== Integration: the SDK suites' gaps ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
code() { jq_py 'print(d.get("code"))'; }

printf '{ "id": 1, "body": "doggo" }{ "id": 2, "body": "catto" }\n{"id":3,"body":"a } in \\"a string\\" {"}' > "$T/nd"
same "NDJSON objects not apart by lines are each a document" \
    "$(wait_task "$P" "$(api "$P" POST '/indexes/nd/documents?primaryKey=id' -H 'Content-Type: application/x-ndjson' --data-binary @"$T/nd" | task_of)") $(api "$P" GET /indexes/nd/stats | jq_py 'print(d["numberOfDocuments"])')" \
    "succeeded 3"
same "and one that never closes is refused" \
    "$(api "$P" POST /indexes/nd/documents -H 'Content-Type: application/x-ndjson' --data '{"id":4,"body":"x"' | code)" "malformed_payload"

wait_task "$P" "$(api "$P" POST /indexes/m/documents --data '[{"id":1,"title":"Le Petit Prince","genre":"tale","_vectors":{"custom":[0.5,3,1]}},{"id":2,"title":"Harry Potter and the Prince","genre":"fantasy","_vectors":{"custom":[0.2,1,1]}}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/m/settings --data '{"synonyms":{"wolverine":["xmen","logan"],"logan":["wolverine","xmen"]},"embedders":{"custom":{"source":"userProvided","dimensions":3}}}' | task_of)" >/dev/null
same "a synonym's words come back in the order given" "$(api "$P" GET /indexes/m/settings/synonyms)" \
    '{"logan":["wolverine","xmen"],"wolverine":["xmen","logan"]}'
same "an empty attributesToSearchOn finds nothing, none given everything" \
    "$(api "$P" POST /indexes/m/search --data '{"q":"prince","attributesToSearchOn":[]}' | hit_ids) | $(api "$P" POST /indexes/m/search --data '{"q":"prince"}' | jq_py 'print(len(d["hits"]))')" \
    " | 2"
same "a vector search with retrieveVectors answers its queryVector, one without none" \
    "$(api "$P" POST /indexes/m/search --data '{"vector":[9,9,9],"hybrid":{"embedder":"custom","semanticRatio":1},"retrieveVectors":true}' | jq_py 'print(d.get("queryVector"))') $(api "$P" POST /indexes/m/search --data '{"vector":[9,9,9],"hybrid":{"embedder":"custom","semanticRatio":1}}' | jq_py 'print("queryVector" in d)')" \
    "[9.0, 9.0, 9.0] False"
same "a federated hit shows _vectors only where its query asked" \
    "$(api "$P" POST /multi-search --data '{"federation":{},"queries":[{"indexUid":"m","q":"prince"}]}' | jq_py 'print(any("_vectors" in h for h in d["hits"]))') $(api "$P" POST /multi-search --data '{"federation":{},"queries":[{"indexUid":"m","q":"prince","retrieveVectors":true}]}' | jq_py 'print(all("_vectors" in h for h in d["hits"]))')" \
    "False True"
same "/similar answers its performanceDetails where asked" \
    "$(api "$P" POST /indexes/m/similar --data '{"id":"1","embedder":"custom","showPerformanceDetails":true}' | jq_py 'print("performanceDetails" in d)')" "True"

hook=$(api "$P" POST /webhooks --data '{"url":"http://127.0.0.1:9/h","headers":{"authorization":"Bearer abcdefghijkl","x-a":"1"}}' | jq_py 'print(d["uuid"])')
same "a webhook's headers are cleared by null" \
    "$(api "$P" PATCH "/webhooks/$hook" --data '{"headers":null}' | jq_py 'print(d["headers"])')" "{}"
same "a locale Meilisearch does not know is refused, one it knows taken" \
    "$(api "$P" PUT /indexes/m/settings/localized-attributes --data '[{"locales":["foo"],"attributePatterns":["*_ja"]}]' | code) $(wait_task "$P" "$(api "$P" PUT /indexes/m/settings/localized-attributes --data '[{"locales":["jpn","eng"],"attributePatterns":["*_ja"]}]' | task_of)")" \
    "invalid_settings_localized_attributes succeeded"
same "/network is not built, and answers as Meilisearch with the feature off" \
    "$(api "$P" GET /network | code) $(api "$P" PATCH /network --data '{"self":"a"}' -w ' %{http_code}' | sed 's/.*}//')" \
    "feature_not_enabled  400"
same "a huggingFace embedder is refused with a hint" \
    "$(api "$P" PATCH /indexes/m/settings --data '{"embedders":{"h":{"source":"huggingFace","model":"x"}}}' | jq_py 'print(d["code"], "Text Embeddings Inference" in d["message"])')" \
    "invalid_settings_embedders True"
same "each result of a multi-search has its metadata where asked" \
    "$(api "$P" POST /multi-search -H 'Meili-Include-Metadata: true' --data '{"queries":[{"indexUid":"m","q":"x"}]}' | jq_py 'print(d["results"][0]["metadata"]["indexUid"])')" "m"
same "a federated search's performanceDetails say what it took" \
    "$(api "$P" POST /multi-search --data '{"federation":{"limit":2,"showPerformanceDetails":true},"queries":[{"indexUid":"m","q":"x"}]}' | jq_py 'print(len(d["performanceDetails"]) > 0)')" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 13 ] || exit 1
