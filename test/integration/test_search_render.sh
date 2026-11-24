#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: Meilisearch's /render-template (the experimental renderRoute): refused until the feature is on and
# to a key without the settings' and documents' rights, an inline template rendered on an inline document and on one
# of an index, an embedder's documentTemplate by its index, the template alone with no input, an inline fragment's
# strings each rendered once multimodal is on, a document not there not found.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the route answered with renderRoute off, or to a search key
#   * a template not rendered on the document given, or on the index's document by its id
#   * an embedder's template not the one rendered, or `rendered` not null without input
#   * a fragment's strings left as templates, its other values changed
#   * a document that is not there rendered
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_render
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1998))
trap daemon_stop EXIT

echo "=== Integration: /render-template ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
code() { jq_py 'print(d.get("code"))'; }
render() { api "$P" POST /render-template --data "$1"; }
inline='{"template":{"kind":"inlineDocumentTemplate","inline":"Rendered on {{doc.id}}: {{ doc.title | upcase }}"},"input":{"kind":"inlineDocument","inline":{"id":"42","title":"dune"}}}'

same "refused while renderRoute is off" "$(render "$inline" | code)" "feature_not_enabled"
api "$P" PATCH /experimental-features --data '{"renderRoute":true}' >/dev/null
same "an inline template on an inline document" "$(render "$inline" | jq_py 'print(d["template"], "|", d["rendered"])')" \
    "Rendered on {{doc.id}}: {{ doc.title | upcase }} | Rendered on 42: DUNE"
wait_task "$P" "$(api "$P" POST /indexes/movies/documents --data '[{"id":2,"title":"Carol"}]' | task_of)" >/dev/null
# The template of an embedder of an index with no documents, which then asks its server for nothing.
wait_task "$P" "$(api "$P" PATCH /indexes/films/settings --data '{"embedders":{"e":{"source":"ollama","model":"m","url":"http://127.0.0.1:1/api/embed","dimensions":2,"documentTemplate":"A film: {{doc.title}}"}}}' | task_of)" >/dev/null
same "on a document of an index, by its id" \
    "$(render '{"template":{"kind":"inlineDocumentTemplate","inline":"id {{doc.id}}"},"input":{"kind":"indexDocument","indexUid":"movies","id":"2"}}' | jq_py 'print(d["rendered"])')" "id 2"
same "an embedder's documentTemplate, the template alone without input" \
    "$(render '{"template":{"kind":"documentTemplate","indexUid":"films","embedder":"e"},"input":{"kind":"indexDocument","indexUid":"movies","id":"2"}}' | jq_py 'print(d["rendered"])') $(render '{"template":{"kind":"documentTemplate","indexUid":"films","embedder":"e"}}' | jq_py 'print(d["template"], d["rendered"])')" \
    "A film: Carol A film: {{doc.title}} None"
frag='{"template":{"kind":"inlineFragment","inline":{"any_string":"is in liquid format: {{doc.test}}","json_maps":"supported","n":3}},"input":{"kind":"inlineDocument","inline":{"test":true}}}'
same "an inline fragment waits for multimodal" "$(render "$frag" | code)" "feature_not_enabled"
api "$P" PATCH /experimental-features --data '{"multimodal":true}' >/dev/null
same "then each of its strings is rendered, the rest kept" "$(render "$frag" | jq_py 'print(d["rendered"])')" \
    "{'any_string': 'is in liquid format: true', 'json_maps': 'supported', 'n': 3}"
same "a document not there is not found" \
    "$(render '{"template":{"kind":"inlineDocumentTemplate","inline":"x"},"input":{"kind":"indexDocument","indexUid":"movies","id":"99"}}' | code)" \
    "render_document_not_found"
key=$(api "$P" POST /keys --data '{"actions":["search"],"indexes":["*"],"expiresAt":null}' | jq_py 'print(d["key"])')
same "a key that may only search is refused" \
    "$(curl -s -X POST -H "Authorization: Bearer $key" -H 'Content-Type: application/json' "http://127.0.0.1:$P/render-template" --data "$inline" | code)" \
    "invalid_api_key"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 8 ] || exit 1
