#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: POST /indexes/<uid>/documents/edit (Meilisearch's editDocumentsByFunction) with the functions the
# SDK suites send, verbatim -- a template with to_upper over a filter, a context, `doc = ()`, doc.remove, a compare of
# two types -- each document read back after its task; the task's details; a function that fails leaving every
# document as it was; the feature switch, the key's rights and a missing function refused; the same over two shards
# and after a restart.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the route answering 405 (what meilisearch-go found), or running without the experimental feature switched on
#   * a function's statement read otherwise than Rhai reads it (a template, an `if`, `%`, a method, `doc = ()`)
#   * a document outside the filter changed, or one deleted that the function kept
#   * editedDocuments / deletedDocuments that do not count what the function did
#   * a function that fails half way leaving some documents changed
#   * a partition over shards left as it was, or an edit lost when the runtime starts again
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_documents_edit
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1887)); P2=$((SL_PORT_BASE+1888))
trap daemon_stop EXIT

echo "=== Integration: documents edited by a function ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search two -p "$P2" --keys "$T/keys" --dir "$T/two" --shards 2 -s >/dev/null 2>&1 || bad "create two" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"; wait_health "$P2"
cat > "$T/docs" <<'J'
[{"id":1,"title":"Carol","genre":"drama","comment":"good"},{"id":2,"title":"Wonder Woman","genre":"action"},
 {"id":123,"title":"Pride and Prejudice","comment":"long"},{"id":456,"title":"Le Petit Prince","genre":"tale"},
 {"id":4001,"title":"Dune","genre":"sf"}]
J
for p in "$P" "$P2"; do
    wait_task "$p" "$(api "$p" POST /indexes/movies/documents --data-binary @"$T/docs" | task_of)" >/dev/null
    wait_task "$p" "$(api "$p" PATCH /indexes/movies/settings --data '{"filterableAttributes":["id"]}' | task_of)" >/dev/null
done
# edit <port> <file>: the edit's task, waited for; prints its status.
edit() { wait_task "$1" "$(api "$1" POST /indexes/movies/documents/edit --data-binary @"$2" | task_of)"; }
docs() { api "$1" POST /indexes/movies/documents/fetch --data '{"limit":100}' |
         jq_py 'print(sorted([(x["id"], x.get("title"), x.get("genre"), x.get("comment")) for x in d["results"]]))'; }
last() { api "$1" GET '/tasks?types=documentEdition&limit=1' | jq_py "r=d['results'][0]; print(r['status'], ${2:-r['details'].get('editedDocuments'), r['details'].get('deletedDocuments')})"; }

cat > "$T/go1" <<'J'
{"filter":"id > 3000","function":"doc.title = `✨ ${doc.title.to_upper()} ✨`"}
J
same "without the experimental feature the route is refused" \
    "$(api "$P" POST /indexes/movies/documents/edit --data-binary @"$T/go1" | jq_py 'print(d["code"])')" "feature_not_enabled"
for p in "$P" "$P2"; do api "$p" PATCH /experimental-features --data '{"editDocumentsByFunction":true}' >/dev/null; done
same "a template with to_upper over a filter edits the one document it leaves" "$(edit "$P" "$T/go1") $(docs "$P")" \
    "succeeded [(1, 'Carol', 'drama', 'good'), (2, 'Wonder Woman', 'action', None), (123, 'Pride and Prejudice', None, 'long'), (456, 'Le Petit Prince', 'tale', None), (4001, '✨ DUNE ✨', 'sf', None)]"
same "its task counts it, and keeps the filter and the function" \
    "$(last "$P" "r['details']['editedDocuments'], r['details']['deletedDocuments'], r['details']['originalFilter'], r['details']['function'][:9]")" \
    'succeeded 1 0 "id > 3000" doc.title'
cat > "$T/php" <<'J'
{"context":{"modulo":3},"function":"\n            if doc.id % context.modulo == 0 {\n                doc.title = `kefir would read ${doc.title}`;\n            };\n            doc.remove(\"comment\");\n            doc.remove(\"genre\");\n        "}
J
same "a context, %, and doc.remove on every document" "$(edit "$P" "$T/php") $(docs "$P") $(last "$P")" \
    "succeeded [(1, 'Carol', None, None), (2, 'Wonder Woman', None, None), (123, 'kefir would read Pride and Prejudice', None, None), (456, 'kefir would read Le Petit Prince', None, None), (4001, '✨ DUNE ✨', None, None)] succeeded 5 0"
cat > "$T/go2" <<'J'
{"context":{"idmax":1000},"function":"if doc.id >= context.idmax {\n\t\t    doc = ()\n\t\t  } else {\n\t\t\t  doc.title = `✨ ${doc.title} ✨`\n\t\t\t}"}
J
same "doc = () deletes, the else branch edits the rest" "$(edit "$P" "$T/go2") $(api "$P" POST /indexes/movies/documents/fetch --data '{}' | jq_py 'print(sorted(x["id"] for x in d["results"]), d["results"][0]["title"])') $(last "$P")" \
    "succeeded [1, 2, 123, 456] ✨ Carol ✨ succeeded 4 1"
cat > "$T/py" <<'J'
{"function":"if doc.id == \"522681\" {doc = () } else {doc.title = `* ${doc.title} *`}"}
J
same "a number and a string are never equal, so nothing is deleted" "$(edit "$P" "$T/py") $(last "$P")" "succeeded succeeded 4 0"
same "and a deleted document is not found" "$(api "$P" GET /indexes/movies/documents/4001 -o /dev/null -w '%{http_code}') $(api "$P" POST /indexes/movies/search --data '{"q":"dune"}' | hit_ids)" "404 "
before=$(docs "$P")
printf '{"function":"if doc.id == 456 { doc.title = doc.title.nope(); } else { doc.title = \\"changed\\"; }"}' > "$T/bad"
same "a function that fails on a document fails its task" "$(edit "$P" "$T/bad") $(last "$P" "r['error']['code']")" "failed failed edit_documents_by_function_error"
same "and changes no document" "$(docs "$P")" "$before"
printf '{"function":"doc.title = "}' > "$T/broken"
same "a function that does not parse fails its task" "$(edit "$P" "$T/broken")" "failed"
same "a missing function is refused" "$(api "$P" POST /indexes/movies/documents/edit --data '{"filter":"id = 1"}' | jq_py 'print(d["code"])')" "missing_document_edition_function"
search_key=$(api "$P" POST /keys --data '{"actions":["search"],"indexes":["*"],"expiresAt":null}' | jq_py 'print(d["key"])')
same "a key without documents.* is refused" \
    "$(curl -s -X POST -H "Authorization: Bearer $search_key" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/movies/documents/edit" --data '{"function":""}' | jq_py 'print(d["code"])')" "invalid_api_key"
same "over two shards every partition's documents are edited" "$(edit "$P2" "$T/php") $(docs "$P2")" \
    "succeeded [(1, 'Carol', None, None), (2, 'Wonder Woman', None, None), (123, 'kefir would read Pride and Prejudice', None, None), (456, 'kefir would read Le Petit Prince', None, None), (4001, 'Dune', None, None)]"
kept=$(docs "$P")
kept2=$(docs "$P2")
daemon_restart; wait_health "$P"; wait_health "$P2"
same "the edits are kept when the runtime starts again" "$(docs "$P") | $(docs "$P2")" "$kept | $kept2"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 14 ] || exit 1
