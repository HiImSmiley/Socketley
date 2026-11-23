#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's Lua callbacks -- on_index dropping and changing documents, on_search adding a
# filter (multi-search and facet search too), on_results adding a field, on_task seeing each task, a raise failing
# the task, and the script read again when it changes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * on_index's answer ignored (a dropped document indexed, a change not kept)
#   * on_search's query not the one searched, in a search, a multi-search or a facet search
#   * on_results' change not in the answer
#   * on_task not called with the task's status
#   * a raise in on_index leaving the task succeeded
#   * a changed script not read again, or a removed function still called
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_callbacks
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1943))
trap daemon_stop EXIT

echo "=== Integration: the search runtime's Lua callbacks ==="
daemon_start "$BIN"
search_keys "$T/keys"
cat > "$T/s.lua" <<'LUA'
function on_index(i, d)
  if d.secret then return nil end
  if d.boom then error("boom") end
  d.title = string.upper(d.title or "")
  return d
end
function on_search(i, q, who)
  if i == "docs" then q.filter = "lang = de" end
  return q
end
function on_results(i, q, r)
  r.extra = 1
  return r
end
function on_task(t)
  socketley.log("on_task " .. t.status .. " " .. t.type)
end
LUA
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --lua "$T/s.lua" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/docs/settings --data '{"filterableAttributes":["lang"]}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/docs/documents --data '[{"id":1,"title":"haus","lang":"de"},{"id":2,"title":"house","lang":"en"},{"id":3,"title":"hidden","secret":true,"lang":"de"}]' | task_of)" >/dev/null
same "on_index drops a document" "$(api "$P" GET /indexes/docs/stats | jq_py 'print(d["numberOfDocuments"])')" "2"
same "and changes one" "$(api "$P" GET /indexes/docs/documents/1 | jq_py 'print(d["title"])')" "HAUS"
same "on_search adds its filter" "$(api "$P" POST /indexes/docs/search --data '{"q":""}' | hit_ids)" "1"
same "on_results adds a field" "$(api "$P" POST /indexes/docs/search --data '{"q":""}' | jq_py 'print(d.get("extra"))')" "1"
same "a multi-search passes through on_search" "$(api "$P" POST /multi-search --data '{"queries":[{"indexUid":"docs","q":""}]}' | jq_py 'print(",".join(str(h["id"]) for h in d["results"][0]["hits"]))')" "1"
same "a facet search passes through on_search" "$(api "$P" POST /indexes/docs/facet-search --data '{"facetName":"lang","facetQuery":""}' | jq_py 'print([(f["value"],f["count"]) for f in d["facetHits"]])')" "[('de', 1)]"
for _ in $(seq 1 30); do grep -q "on_task succeeded documentAdditionOrUpdate" "$SOCKETLEY_DLOG" && break; sleep 0.1; done
same "on_task sees each task" "$(grep -c "on_task succeeded documentAdditionOrUpdate" "$SOCKETLEY_DLOG")" "1"
t=$(api "$P" POST /indexes/docs/documents --data '[{"id":9,"title":"x","boom":true}]' | task_of)
same "a raise in on_index fails the task" "$(wait_task "$P" "$t") $(api "$P" GET "/tasks/$t" | jq_py 'print(d["error"]["code"])')" "failed internal"

cat > "$T/s.lua" <<'LUA'
function on_index(i, d)
  d.title = string.lower(d.title or "") .. "!"
  return d
end
LUA
"$BIN" reload-lua s >/dev/null 2>&1
wait_task "$P" "$(api "$P" POST /indexes/docs/documents --data '[{"id":4,"title":"Neu","lang":"de"}]' | task_of)" >/dev/null
same "a changed script is read again" "$(api "$P" GET /indexes/docs/documents/4 | jq_py 'print(d["title"])')" "neu!"
same "and a removed function is no longer called" "$(api "$P" POST /indexes/docs/search --data '{"q":""}' | jq_py 'print(d.get("extra"), d["estimatedTotalHits"])')" "None 3"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 10 ] || exit 1
