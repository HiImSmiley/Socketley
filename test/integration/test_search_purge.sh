#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a deleted document's bytes are gone from disk after `search repair` (plan 9.1, the erasure a
# GDPR request asks for) -- from the segments, the journal and the task log alike -- while the documents kept answer
# as before, also after the daemon starts again; and before the repair the deletion already hides it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a repair that merges nothing, so a deleted document stays in a segment file
#   * a journal generation kept after the flush that took it into a segment
#   * a task log that keeps every document ever written in its tasks' bodies
#   * a repair that loses or damages what it kept (a search, a read, a start after it)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_purge
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1954))
trap daemon_stop EXIT

echo "=== Integration: a deleted document erased by search repair ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
# Three batches, so the index holds several segments; the second holds the document to erase.
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":1,"t":"kept alpha"},{"id":2,"t":"kept beta"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":3,"t":"erase xqzvorgwhisper"},{"id":4,"t":"kept gamma"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":5,"t":"kept delta"}]' | task_of)" >/dev/null
on_disk() { grep -rl --binary-files=text 'xqzvorgwhisper' "$T/s" 2>/dev/null | sed "s#$T/s/##" | sort | tr '\n' ' '; }
same "the word is on disk while the document is there" "$([ -n "$(on_disk)" ] && echo yes)" "yes"
wait_task "$P" "$(api "$P" DELETE /indexes/d/documents/3 | task_of)" >/dev/null
same "a deleted document is not found at once" "$(api "$P" POST /indexes/d/search --data '{"q":"xqzvorgwhisper"}' | hit_ids)" ""
"$BIN" search-repair s d >/dev/null 2>&1 || bad "search-repair" "$(tail -3 "$SOCKETLEY_DLOG")"
same "after search repair no file of the runtime holds it" "$(on_disk)" ""
same "what was kept answers" "$(api "$P" POST /indexes/d/search --data '{"q":"kept"}' | jq_py 'print(",".join(sorted(str(h["id"]) for h in d["hits"])))')" "1,2,4,5"
same "and reads" "$(api "$P" GET /indexes/d/documents/4 | jq_py 'print(d["t"])')" "kept gamma"
same "the repair task says what it did" "$(api "$P" GET '/tasks?types=indexCompaction' | jq_py 'print(d["results"][0]["status"])')" "succeeded"
daemon_restart; wait_health "$P"
same "after a start the kept documents are all there" "$(api "$P" GET /indexes/d/stats | jq_py 'print(d["numberOfDocuments"])') $(api "$P" POST /indexes/d/search --data '{"q":"gamma"}' | hit_ids)" "4 4"
same "and the erased one stays gone" "$(api "$P" GET /indexes/d/documents/3 -o /dev/null -w '%{http_code}') $(on_disk)" "404 "
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":6,"t":"written after"}]' | task_of)" >/dev/null
same "and takes writes after it" "$(api "$P" POST /indexes/d/search --data '{"q":"after"}' | hit_ids)" "6"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
