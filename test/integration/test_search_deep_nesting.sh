#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: how deep anything read from a request may nest (shared/util/nesting.h), held the same everywhere.
# A document nests at most json::document_depth (128, what Meilisearch's serde_json takes) whichever way it comes --
# alone, in a list, as NDJSON, by ES _bulk or _doc, made by an edit function -- and every reader of a document kept reads
# that deep: a search's hit, a fetch, ES, the journal after a restart, a replica's copy and its stream.  A template's
# tags nest at most max_nesting, refused past it instead of recursed into.  (query_string's groups: test_search_es_api.)
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a template of thousands of nested tags taken by the parser's recursion (a worker run off its stack)
#   * a template's loops multiplied without a budget (nested fors over two items: 2^n steps, the worker held)
#   * a document refused at a depth in one form and taken at it in another (a list's wrapper counted, or ES's 64)
#   * a document taken deeper than a reader of it reads: a hit rendered from a document read at 64 (empty), a journal
#     read at 128 refusing the index at the restart, a replica's copy read at 64 skipping it
#   * an edit function run again and again on its own result nesting a document past what is read back (its index
#     gone after a restart)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_deep_nesting
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1945)); R=$((SL_PORT_BASE+1946))
trap daemon_stop EXIT

echo "=== Integration: how deep a request may nest, the same for every reader ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf '%s\n' "$SKEY" > "$T/replica-key"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
api "$P" PATCH /experimental-features --data '{"editDocumentsByFunction":true,"renderRoute":true}' >/dev/null
up() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$1/health"; }
# nested <id> <k> [word]: a document k deep as a reader counts it (json::nesting_depth): `a` nesting k-1 objects, the last
# holding the word `w` at depth k.
nested() { python3 -c "import json,sys; d={'id':sys.argv[1]}; x=d
for i in range(int(sys.argv[2]) - 1): x['a']={}; x=x['a']
x['w']=sys.argv[3] if len(sys.argv) > 3 else 'deep'
print(json.dumps(d))" "$@"; }
body() { api "$P" POST "$1" --data-binary @"$T/body" "${@:2}"; }
status_of() { wait_task "$P" "$(task_of)"; }

# ── templates ──────────────────────────────────────────────────────────────
python3 -c 'import json; print(json.dumps({"template":{"kind":"inlineDocumentTemplate","inline":"{% if doc.ok %}"*3+"{{ doc.id }}"+"{% endif %}"*3},"input":{"kind":"inlineDocument","inline":{"id":"7","ok":True}}}))' > "$T/body"
same "a template's tags nested three deep render" "$(body /render-template | jq_py 'print(d.get("rendered"))')" "7"
python3 -c 'import json; print(json.dumps({"template":{"kind":"inlineDocumentTemplate","inline":"{% if true %}"*20000+"x"+"{% endif %}"*20000},"input":{"kind":"inlineDocument","inline":{"id":"7"}}}))' > "$T/body"
same "20,000 nested are refused, and the runtime answers on" \
    "$(body /render-template | jq_py 'print(d.get("code"), "nests deeper" in d.get("message",""))') $(up "$P")" "template_rendering_error True 200"
for _ in $(seq 1 50); do [ "$(up "$P")" = 200 ] && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done
# Loops multiply: 40 nested over a list of two would run 2^40 times, a body writing nothing -- a render has steps.
# Its steps take 10 s at most, up to six times that in a build whose work costs more (build_cost) beside a full suite.
slow=$(build_cost); [ "$slow" -gt 6 ] && slow=6
python3 -c 'import json; print(json.dumps({"template":{"kind":"inlineDocumentTemplate","inline":"{% for a in doc.l %}"*40+"{% endfor %}"*40},"input":{"kind":"inlineDocument","inline":{"l":[1,2]}}}))' > "$T/body"
same "40 nested loops over two items end within their steps, and the runtime answers on" \
    "$(body /render-template --max-time $((10 * slow)) | jq_py 'print(repr(d.get("rendered")))') $(up "$P")" "'' 200"
for _ in $(seq 1 50); do [ "$(up "$P")" = 200 ] && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done

# ── documents: 128 deep taken in every form, 129 in none ───────────────────
{ nested 1 128; } > "$T/body"
same "a document 128 deep, alone" "$(body /indexes/r/documents | status_of)" "succeeded"
{ echo "["; nested 2 128; echo "]"; } > "$T/body"
same "in a list" "$(body /indexes/r/documents | status_of)" "succeeded"
{ nested 3 128; nested 4 100 found; } > "$T/body"
same "as NDJSON" "$(body /indexes/r/documents -H 'Content-Type: application/x-ndjson' | status_of)" "succeeded"
no() { body /indexes/r/documents "$@" | jq_py 'print(d.get("code"))'; }
{ nested 5 129; } > "$T/body"; a=$(no)
{ echo "["; nested 6 129; echo "]"; } > "$T/body"; b=$(no)
{ nested 7 129; } > "$T/body"; c=$(no -H 'Content-Type: application/x-ndjson')
same "129 deep refused alone, in a list and as NDJSON" "$a $b $c" "malformed_payload malformed_payload malformed_payload"
es() { curl -s -u "elastic:$SKEY" -H 'Content-Type: application/json' "$@"; }
{ echo '{"index":{"_id":"8"}}'; nested 8 128 | python3 -c 'import json,sys; d=json.load(sys.stdin); d.pop("id"); print(json.dumps(d))'
  echo '{"index":{"_id":"9"}}'; nested 9 129 | python3 -c 'import json,sys; d=json.load(sys.stdin); d.pop("id"); print(json.dumps(d))'; } > "$T/bulk"
same "ES _bulk: 128 deep taken, 129 refused" \
    "$(curl -s -u "elastic:$SKEY" -H 'Content-Type: application/x-ndjson' "http://127.0.0.1:$P/logs/_bulk?refresh=true" --data-binary @"$T/bulk" | jq_py 'print([i["index"]["status"] for i in d["items"]])')" "[201, 400]"
nested x 128 | python3 -c 'import json,sys; d=json.load(sys.stdin); d.pop("id"); print(json.dumps(d))' > "$T/doc"
same "ES _doc: 128 deep taken" "$(es -X PUT "http://127.0.0.1:$P/logs/_doc/10?refresh=true" --data-binary @"$T/doc" | jq_py 'print(d.get("result"))')" "created"

# ── every reader reads them back ───────────────────────────────────────────
# deepest: the depth a reader counts in the document on stdin (its own 0, a member or item one more).
deepest() { python3 -c 'import json,sys
def depth(v, d=0):
    kids = list(v.values()) if isinstance(v, dict) else v if isinstance(v, list) else []
    return max([d] + [depth(k, d + 1) for k in kids])
print(depth(json.loads(sys.stdin.read())))'; }
same "a search's hit holds the whole document" "$(api "$P" POST /indexes/r/search --data '{"q":"found"}' | jq_py 'print(d["hits"][0]["id"])') $(api "$P" POST /indexes/r/search --data '{"q":"found"}' | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["hits"][0]))' | deepest)" "4 100"
same "a fetch" "$(api "$P" GET /indexes/r/documents/1 | deepest)" "128"
same "ES's _doc and _search" "$(es "http://127.0.0.1:$P/logs/_doc/10" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["_source"]))' | deepest) $(es "http://127.0.0.1:$P/logs/_search" --data '{"query":{"ids":{"values":["8"]}}}' | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["hits"]["hits"][0]["_source"]))' | deepest)" "128 128"

# ── an edit run again and again on its own result ──────────────────────────
wait_task "$P" "$(api "$P" POST /indexes/r/documents --data '[{"id":"e","a":0}]' | task_of)" >/dev/null
python3 -c 'import json; print(json.dumps({"filter":"id = e","function":"doc.a = " + "["*60 + "doc.a" + "]"*60 + ";"}))' > "$T/edit"
edit() { wait_task "$P" "$(api "$P" POST /indexes/r/documents/edit --data-binary @"$T/edit" | task_of)"; }
wait_task "$P" "$(api "$P" PATCH /indexes/r/settings --data '{"filterableAttributes":["id"]}' | task_of)" >/dev/null
e1=$(edit); e2=$(edit)
t=$(api "$P" POST /indexes/r/documents/edit --data-binary @"$T/edit" | task_of)
same "an edit nesting a document 60 deeper each run: twice taken, the third refused past 128" \
    "$e1 $e2 $(wait_task "$P" "$t") $(api "$P" GET "/tasks/$t" | jq_py 'print("deeper than 128" in str(d.get("error")))')" "succeeded succeeded failed True"

# ── after a restart: the journal read back ─────────────────────────────────
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "after a restart the index and every deep document are there" \
    "$(api "$P" GET /indexes/r/stats | jq_py 'print(d.get("numberOfDocuments"))') $(api "$P" GET /indexes/r/documents/3 | deepest) $(api "$P" GET /indexes/r/documents/e | deepest) $(es "http://127.0.0.1:$P/logs/_count" | jq_py 'print(d.get("count"))')" "5 128 121 2"

# ── a replica: its copy and its stream ─────────────────────────────────────
"$BIN" create search rep -p "$R" --keys "$T/keys" --dir "$T/rep" --replicate "http://127.0.0.1:$P" \
    --replicate-key "$T/replica-key" -s >/dev/null 2>&1 || bad "create replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$R"
{ nested 11 128 streamed; } > "$T/body"; body /indexes/r/documents | status_of >/dev/null
same "a replica's copy and its stream hold the deep documents" \
    "$(wait_docs "$R" r 6 300) $(api "$R" GET /indexes/r/documents/1 | deepest) $(api "$R" GET /indexes/r/documents/11 | deepest)" "6 128 128"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 15 ] || exit 1
