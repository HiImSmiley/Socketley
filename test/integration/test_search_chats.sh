#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the chat workspaces of the chatCompletions feature (/chats) and an index's chat setting, as the
# SDK suites call them and as Meilisearch 1.56.2 answers -- refused while the feature is off; a workspace made by its
# settings, listed, read with its apiKey hidden, patched, reset and deleted; a completion answered by a stream that
# says no model answers here; the index's chat setting read, patched, checked and reset.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the routes missing (what meilisearch-go found), or answering while the feature is off
#   * an apiKey shown as it was given
#   * a patch that replaces the prompts instead of laying its fields over them, or a reset that keeps them
#   * a completion that hangs, answers JSON, or names no reason, where an SSE client waits for an event and [DONE]
#   * the chat setting shown in an index's settings while the feature is off, or taking an unknown search parameter
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_chats
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1889))
trap daemon_stop EXIT

echo "=== Integration: chat workspaces ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
code() { jq_py 'print(d.get("code"))'; }
same "while the feature is off the workspaces are refused" "$(api "$P" GET /chats | code) $(api "$P" PATCH /chats/ws/settings --data '{}' | code)" \
    "feature_not_enabled feature_not_enabled"
api "$P" PATCH /experimental-features --data '{"chatCompletions":true}' >/dev/null
same "none at first, and an unknown one is not found" "$(api "$P" GET /chats) $(api "$P" GET /chats/ws | code) $(api "$P" GET /chats/ws/settings | code)" \
    '{"results":[],"offset":0,"limit":20,"total":0} chat_not_found chat_not_found'
made=$(api "$P" PATCH /chats/ws/settings --data '{"source":"openAi","apiKey":"test-api-key","prompts":{"system":"foobar"}}')
same "settings make the workspace, its apiKey hidden, the other prompts at their defaults" \
    "$(echo "$made" | jq_py 'print(d["source"], d["apiKey"], d["orgId"], d["prompts"]["system"], d["prompts"]["searchQParam"][:28])')" \
    "openAi teXXXX... None foobar The search query string used"
same "and read back as they were answered" "$(api "$P" GET /chats/ws/settings)" "$made"
api "$P" PATCH /chats/ws2/settings --data '{"source":"mistral","orgId":"o","baseUrl":"https://api.mistral.ai"}' >/dev/null
same "the workspaces are listed, a page at a time" "$(api "$P" GET /chats | jq_py 'print([x["uid"] for x in d["results"]], d["total"])') $(api "$P" GET '/chats?limit=1&offset=1')" \
    "['ws', 'ws2'] 2 {\"results\":[{\"uid\":\"ws2\"}],\"offset\":1,\"limit\":1,\"total\":2}"
same "a patch lays its fields over the workspace's, null puts one back" \
    "$(api "$P" PATCH /chats/ws/settings --data '{"orgId":"org","prompts":{"searchQParam":"q"}}' >/dev/null; api "$P" PATCH /chats/ws/settings --data '{"orgId":null}' | jq_py 'print(d["orgId"], d["apiKey"], d["prompts"]["system"], d["prompts"]["searchQParam"])')" \
    "None teXXXX... foobar q"
same "a source or a field Meilisearch does not know is refused" \
    "$(api "$P" PATCH /chats/ws/settings --data '{"source":"nope"}' | jq_py 'print(d["code"], d["message"])') | $(api "$P" PATCH /chats/ws/settings --data '{"model":"x"}' | jq_py 'print(d["message"][:24])')" \
    'bad_request Unknown value `nope` at `.source`: expected one of `openAi`, `mistral`, `azureOpenAi`, `vLlm` | Unknown field `model`: e'
same "a reset puts every setting back" "$(api "$P" DELETE /chats/ws/settings | jq_py 'print(d["source"], d["apiKey"], d["prompts"]["system"][:31])')" \
    "openAi None You are a highly capable resear"
cat > "$T/chat" <<'J'
{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello, how are you?"}],"stream":true}
J
stream=$(api "$P" POST /chats/ws/chat/completions --data-binary @"$T/chat" -D "$T/head" -m 10)
same "a completion is a stream of one error event, then [DONE]" \
    "$(grep -ci '^content-type: text/event-stream' "$T/head") $(echo "$stream" | grep -c '^data: ') $(echo "$stream" | sed -n 's/^data: //p' | head -1 | jq_py 'print(d["type"], d["error"]["type"], "no LLM backend" in d["error"]["message"])') $(echo "$stream" | grep -c '^data: \[DONE\]$')" \
    "1 2 error invalid_request_error True 1"
same "one not streamed is not done, one of no workspace not found" \
    "$(api "$P" POST /chats/ws/chat/completions --data '{"model":"m","messages":[],"stream":false}' -o /dev/null -w '%{http_code}') $(api "$P" POST /chats/none/chat/completions --data-binary @"$T/chat" | code)" \
    "501 chat_not_found"
search_key=$(api "$P" POST /keys --data '{"actions":["search"],"indexes":["*"],"expiresAt":null}' | jq_py 'print(d["key"])')
same "a key without the chats' rights is refused" \
    "$(curl -s -H "Authorization: Bearer $search_key" "http://127.0.0.1:$P/chats" | code)" "invalid_api_key"
same "a deleted workspace is gone" "$(api "$P" DELETE /chats/ws -o /dev/null -w '%{http_code}') $(api "$P" GET /chats/ws | code) $(api "$P" GET /chats | jq_py 'print(d["total"])')" \
    "204 chat_not_found 1"

# An index's chat setting: what a workspace's search of it would be told.
wait_task "$P" "$(api "$P" POST /indexes --data '{"uid":"movies"}' | task_of)" >/dev/null
same "an index's chat setting stands at Meilisearch's defaults" "$(api "$P" GET /indexes/movies/settings/chat)" \
    '{"description":"","documentTemplate":"{% for field in fields %}{% if field.is_searchable and field.value != nil %}{{ field.name }}: {{ field.value }}\n{% endif %}{% endfor %}","documentTemplateMaxBytes":400,"searchParameters":{}}'
same "a patch of it is taken and read back" \
    "$(wait_task "$P" "$(api "$P" PATCH /indexes/movies/settings/chat --data '{"description":"New description","documentTemplate":"New document template","documentTemplateMaxBytes":500,"searchParameters":{"limit":10}}' | task_of)") $(api "$P" GET /indexes/movies/settings/chat)" \
    'succeeded {"description":"New description","documentTemplate":"New document template","documentTemplateMaxBytes":500,"searchParameters":{"limit":10}}'
same "an unknown search parameter or a wrong type is refused" \
    "$(api "$P" PATCH /indexes/movies/settings/chat --data '{"searchParameters":{"nope":1}}' | code) $(api "$P" PATCH /indexes/movies/settings/chat --data '{"documentTemplateMaxBytes":"x"}' | code)" \
    "invalid_settings_index_chat invalid_settings_index_chat"
same "the whole settings show it with the feature on, not with it off" \
    "$(api "$P" GET /indexes/movies/settings | jq_py 'print("chat" in d, list(d)[-1])') $(api "$P" PATCH /experimental-features --data '{"chatCompletions":false}' >/dev/null; api "$P" GET /indexes/movies/settings | jq_py 'print("chat" in d)')" \
    "True chat False"
same "and with it off a patch of it is refused" "$(api "$P" PATCH /indexes/movies/settings/chat --data '{"description":"x"}' | code)" "feature_not_enabled"
same "a reset puts it back" \
    "$(wait_task "$P" "$(api "$P" DELETE /indexes/movies/settings/chat | task_of)") $(api "$P" GET /indexes/movies/settings/chat | jq_py 'print(d["description"] == "", d["documentTemplateMaxBytes"])')" \
    "succeeded True 400"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 18 ] || exit 1
