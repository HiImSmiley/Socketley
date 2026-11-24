#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: embedders over HTTP (ollama, openAi, rest as TEI) against fake_embedder.py -- the settings
# refused where Meilisearch refuses them, the key redacted, documents embedded in the background from their template,
# hybrid searches, words alone when the service is slow, a changed document or template embedded again, a 429 waited
# out, a composite's two embedders and a rest embedder's fragments, and a cloud's metadata address never asked.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a huggingFace embedder taken, a rest request without {{text}}, a field of another source, a template naming
#     neither doc nor fields
#   * the apiKey shown back, or not sent to the service
#   * the documents not embedded, or each one asked for alone rather than in one request
#   * a hybrid search ignoring the vectors, or failing (rather than words alone) when the service is slow
#   * an unchanged document embedded again, or a template change not embedding everything again
#   * a 429 dropping the document rather than asking again later
#   * an embedder URL at 169.254.169.254 asked
#   * the apiKey written to a log
#   * a composite taken with its feature off, its documents or its queries sent to the other embedder
#   * fragments with a request holding {{text}}, a fragment sent as text or unrendered, a query not in its fragment
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_embedders
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1985)); FP=$((SL_PORT_BASE+1986))
MODE="$T/mode"; LOG="$T/embed.log"; echo ok > "$MODE"; : > "$LOG"
python3 "$HERE/fake_embedder.py" "$FP" "$MODE" "$LOG" 2>/dev/null & FAKE=$!
trap 'kill $FAKE 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: embedders over HTTP ==="
daemon_start "$BIN"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$FP/" && break; sleep 0.1; done
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
setting() { api "$P" PATCH "/indexes/$1/settings" --data "$2" | jq_py 'print(d.get("code"))'; }
same "huggingFace is refused" "$(setting e '{"embedders":{"h":{"source":"huggingFace","model":"x"}}}')" "invalid_settings_embedders"
same "a rest request without {{text}} is refused" "$(setting e '{"embedders":{"r":{"source":"rest","url":"http://127.0.0.1:1/x","request":{"a":1},"response":["{{embedding}}"]}}}')" "invalid_settings_embedders"
same "a field of another source is refused" "$(setting e '{"embedders":{"o":{"source":"ollama","model":"m","request":{}}}}')" "invalid_settings_embedders"
same "a template naming neither doc nor fields is refused" "$(setting e '{"embedders":{"o":{"source":"ollama","model":"m","documentTemplate":"{{ title }}"}}}')" "invalid_settings_embedders"

pending() { api "$P" GET "/indexes/$1/stats" | jq_py 'print(sum((d.get("x-socketley-pendingEmbeddings") or {}).values()), d.get("numberOfEmbeddedDocuments"))'; }
embedded() { local p=""; for _ in $(seq 1 ${2:-100}); do p=$(pending "$1"); [ "${p%% *}" = 0 ] && break; sleep 0.1; done; echo "$p"; }
wait_task "$P" "$(api "$P" POST /indexes/e/documents --data '[{"id":1,"title":"Red Apple"},{"id":2,"title":"Green Apple"},{"id":3,"title":"Blue Sky"},{"id":4,"title":"zzz zzz"}]' | task_of)" >/dev/null
t=$(api "$P" PATCH /indexes/e/settings --data "{\"embedders\":{\"o\":{\"source\":\"ollama\",\"model\":\"m\",\"url\":\"http://127.0.0.1:$FP/api/embed\",\"apiKey\":\"sk-secretsecretsecret123\",\"documentTemplate\":\"{{ doc.title | downcase }}\"}}}" | task_of)
wait_task "$P" "$t" >/dev/null
same "the key is redacted in the task and the settings" "$(api "$P" GET "/tasks/$t" | grep -o '"apiKey":"[^"]*"') $(api "$P" GET /indexes/e/settings/embedders | grep -o '"apiKey":"[^"]*"')" '"apiKey":"sk-XXXXX..." "apiKey":"sk-XXXXX..."'
same "every document is embedded" "$(embedded e)" "0 4"
same "in one request, with the key and the template" "$(wc -l < "$LOG") $(head -1 "$LOG" | jq_py 'print(d["auth"], d["body"]["input"])')" "1 Bearer sk-secretsecretsecret123 ['red apple', 'green apple', 'blue sky', 'zzz zzz']"
h() { api "$P" POST /indexes/e/search --data "$1"; }
same "a semantic search by the query's vector" "$(h '{"q":"apple","hybrid":{"embedder":"o","semanticRatio":1}}' | jq_py 'print(d["hits"][0]["id"], d["semanticHitCount"])')" "1 4"
same "a hybrid search ranks the vectors' best first" "$(h '{"q":"sky blue","hybrid":{"embedder":"o","semanticRatio":0.5}}' | hit_ids)" "3,1,2,4"
echo slow > "$MODE"
hd=$(curl -s -D - -o "$T/out" -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/e/search" --data '{"q":"apple pie unseen","hybrid":{"embedder":"o","semanticRatio":0.5}}' | tr -d '\r')
same "a slow service: words alone, and said" "$(hit_ids < "$T/out") $(echo "$hd" | awk -F': ' 'tolower($1)=="x-socketley-semantic" {print $2}')" "1,2 unavailable"
echo ok > "$MODE"
n0=$(wc -l < "$LOG")
wait_task "$P" "$(api "$P" PUT /indexes/e/documents --data '[{"id":3,"title":"Blue Ocean"}]' | task_of)" >/dev/null
embedded e >/dev/null
same "a changed document is embedded again, alone" "$(( $(wc -l < "$LOG") - n0 )) $(tail -1 "$LOG" | jq_py 'print(d["body"]["input"])')" "1 ['blue ocean']"
wait_task "$P" "$(api "$P" PATCH /indexes/e/settings --data '{"embedders":{"o":{"documentTemplate":"{{ doc.title | upcase }}"}}}' | task_of)" >/dev/null
embedded e >/dev/null
same "a changed template embeds everything again" "$(tail -1 "$LOG" | jq_py 'print(sorted(d["body"]["input"]))')" "['BLUE OCEAN', 'GREEN APPLE', 'RED APPLE', 'ZZZ ZZZ']"
echo 429 > "$MODE"
wait_task "$P" "$(api "$P" POST /indexes/e/documents --data '[{"id":5,"title":"yellow sun"}]' | task_of)" >/dev/null
sleep 1.5
same "a 429 leaves the document waiting" "$(pending e)" "1 4"
echo ok > "$MODE"
same "and it is embedded once the service takes it" "$(embedded e 100)" "0 5"

wait_task "$P" "$(api "$P" POST /indexes/f/documents --data '[{"id":1,"title":"red apple","body":"fruit"},{"id":2,"title":"blue sky","body":"weather"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/f/settings --data "{\"embedders\":{\"a\":{\"source\":\"openAi\",\"model\":\"text-embedding-3-small\",\"dimensions\":8,\"url\":\"http://127.0.0.1:$FP/v1/embeddings\",\"apiKey\":\"sk-abcdefabcdefabcdef\"},\"t\":{\"source\":\"rest\",\"url\":\"http://127.0.0.1:$FP/embed\",\"request\":{\"inputs\":[\"{{text}}\",\"{{..}}\"]},\"response\":[\"{{embedding}}\",\"{{..}}\"]}}}" | task_of)" >/dev/null
same "openAi and rest embedders both embed" "$(embedded f)" "0 2"
same "a rest (TEI) embedder searches" "$(api "$P" POST /indexes/f/search --data '{"q":"apple","hybrid":{"embedder":"t","semanticRatio":1}}' | jq_py 'print(d["hits"][0]["id"])') $(grep -c '"/embed"' "$LOG")" "1 2"
same "the default template is every field" "$(grep '"/embed"' "$LOG" | head -1 | jq_py 'print(repr(d["body"]["inputs"][0]))')" "'id: 1\ntitle: red apple\nbody: fruit\n'"

# A composite: the documents by one embedder (rest), the queries by another (ollama).
tei="\"source\":\"rest\",\"url\":\"http://127.0.0.1:$FP/embed\",\"response\":[\"{{embedding}}\",\"{{..}}\"]"
comp="{\"embedders\":{\"c\":{\"source\":\"composite\",\"indexingEmbedder\":{$tei,\"request\":{\"inputs\":[\"{{text}}\",\"{{..}}\"]},\"documentTemplate\":\"{{doc.title}}\"},\"searchEmbedder\":{\"source\":\"ollama\",\"model\":\"m\",\"url\":\"http://127.0.0.1:$FP/api/embed\"}}}}"
same "a composite waits for compositeEmbedders" "$(setting c "$comp")" "feature_not_enabled"
api "$P" PATCH /experimental-features --data '{"compositeEmbedders":true,"multimodal":true}' >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/c/documents --data '[{"id":1,"title":"red apple"},{"id":2,"title":"blue sky"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/c/settings --data "$comp" | task_of)" >/dev/null
same "a composite embeds the documents with its indexing embedder" \
    "$(embedded c) $(grep '"/embed"' "$LOG" | tail -1 | jq_py 'print(d["body"]["inputs"])')" "0 2 ['red apple', 'blue sky']"
same "and the queries with its search embedder" \
    "$(api "$P" POST /indexes/c/search --data '{"q":"apple","hybrid":{"embedder":"c","semanticRatio":1}}' | jq_py 'print(d["semanticHitCount"])') $(tail -1 "$LOG" | jq_py 'print(d["path"], d["body"]["input"])')" \
    "2 /api/embed ['apple']"
# Fragments: the first indexing one rendered on each document, the first search one on the query, as JSON.
frag="{\"embedders\":{\"f\":{$tei,\"request\":{\"inputs\":[\"{{fragment}}\",\"{{..}}\"]},\"indexingFragments\":{\"text\":{\"value\":{\"content\":[{\"type\":\"text\",\"text\":\"A film titled {{doc.title}}\"}]}}},\"searchFragments\":{\"text\":{\"value\":{\"content\":[{\"type\":\"text\",\"text\":\"{{q}}\"}]}}}}}}"
same "fragments with a request holding {{text}} are refused" "$(setting m "$(printf '%s' "$frag" | sed 's/{{fragment}}/{{text}}/')")" "invalid_settings_embedders"
wait_task "$P" "$(api "$P" POST /indexes/m/documents --data '[{"id":1,"title":"red apple"},{"id":2,"title":"blue sky"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/m/settings --data "$frag" | task_of)" >/dev/null
same "each document's indexing fragment is sent as JSON" \
    "$(embedded m) $(grep '"/embed"' "$LOG" | tail -1 | jq_py 'print(d["body"]["inputs"][0])')" \
    "0 2 {'content': [{'type': 'text', 'text': 'A film titled red apple'}]}"
same "and the query's search fragment" \
    "$(api "$P" POST /indexes/m/search --data '{"q":"apple","hybrid":{"embedder":"f","semanticRatio":1}}' | jq_py 'print(d["semanticHitCount"])') $(tail -1 "$LOG" | jq_py 'print(d["body"]["inputs"])')" \
    "2 [{'content': [{'type': 'text', 'text': 'apple'}]}]"

n0=$(wc -l < "$LOG")
wait_task "$P" "$(api "$P" POST /indexes/g/documents --data '[{"id":1,"title":"x"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/g/settings --data '{"embedders":{"m":{"source":"ollama","model":"m","url":"http://169.254.169.254/api/embed"}}}' | task_of)" >/dev/null
sleep 1
same "a metadata address is never asked" "$(pending g) $(( $(wc -l < "$LOG") - n0 ))" "1 0 0"
same "the key is in no log" "$(grep -rl 'sk-secretsecret' "$T" 2>/dev/null | grep -v -e "$LOG" -e "/s/" | head -1)" ""

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 25 ] || exit 1
