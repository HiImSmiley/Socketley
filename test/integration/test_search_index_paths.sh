#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index name that decodes to a path (`..%2F`, `%2e%2e`) makes, opens, renames and deletes nothing
# outside <dir>/indexes, on each way that makes or deletes an index: ES PUT /<index>/_doc, POST /indexes/<uid>/compact,
# swap-indexes with rename, ES DELETE /<index> and Typesense's collections; a plain name still works on each.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a document write through ES making an index directory outside --dir (MANIFEST, journal) under a name with ../
#   * a compaction task making the index it names, wherever the name points
#   * a swap with rename moving an index's directory to any path
#   * an ES DELETE of `..` taking the runtime's own data directory (keys, tasks.log) with it
#   * a fix that refuses good names too: each way is tried with a plain one after
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_index_paths
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1985))
trap daemon_stop EXIT

echo "=== Integration: index names are no paths ==="
daemon_start "$BIN"
search_keys "$T/keys"
mkdir -p "$T/victim/keep"; echo precious > "$T/victim/keep/file"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,elasticsearch,typesense -s >/dev/null 2>&1 \
    || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
# A /keys key with every action, as the Default Admin API Key is: not the master key.
K=$(api "$P" POST /keys --data '{"name":"all","actions":["*"],"indexes":["*"],"expiresAt":null}' | jq_py 'print(d["key"])')
as() { local m=$1 p=$2; shift 2; curl -s -X "$m" -H "Authorization: Bearer $K" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
code() { local m=$1 p=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' -X "$m" -H "Authorization: Bearer $K" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
outside() { find "$T" -path "$T/s/indexes" -prune -o \( -name MANIFEST -o -name 'journal.*' \) -print | grep -v "^$T/s/indexes" | head -3; }

same "ES PUT /..%2F..%2Fvictim/_doc/1 is refused" "$(code PUT '/..%2F..%2Fvictim/_doc/1' --data '{"a":1}')" "400"
same "and makes no index outside --dir" "$(outside)" ""
same "a compaction of ..%2F..%2Fvictim is refused" "$(as POST '/indexes/..%2F..%2Fvictim/compact' | jq_py 'print(d.get("code"))')" "invalid_index_uid"
wait_idle "$P"
same "and makes nothing either" "$(outside)" ""
wait_task "$P" "$(api "$P" POST /indexes/a/documents --data '[{"id":1}]' | task_of)" >/dev/null
same "a swap renaming an index to ../../../victim/x is refused" "$(as POST /swap-indexes --data '[{"indexes":["a","../../../victim/x"],"rename":true}]' | jq_py 'print(d.get("code"))')" "invalid_index_uid"
wait_idle "$P"
same "and the index stays where it was" "$(api "$P" GET /indexes/a | jq_py 'print(d.get("uid"))') $([ -d "$T/s/indexes/a" ] && echo dir)" "a dir"
same "ES PUT /%2e%2e/_doc/1 is refused" "$(code PUT '/%2e%2e/_doc/1' --data '{"a":1}')" "400"
same "ES DELETE of %2e%2e finds no index" "$(code DELETE '/%2e%2e')" "404"
same "ES DELETE of ..%2F..%2Fvictim finds none" "$(code DELETE '/..%2F..%2Fvictim')" "404"
wait_idle "$P"
same "the runtime's own directory and another one are untouched" "$([ -f "$T/s/tasks.log" ] && echo log) $(cat "$T/victim/keep/file" 2>/dev/null)" "log precious"
same "a Typesense collection named ../x is refused" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-TYPESENSE-API-KEY: $K" -H 'Content-Type: application/json' "http://127.0.0.1:$P/collections" --data '{"name":"../x","fields":[{"name":"t","type":"string"}]}')" "400"
same "nothing made outside after every way" "$(outside)" ""

# Each way with a plain name, which must still work.
same "ES PUT /plain/_doc/1 makes its index" "$(code PUT '/plain/_doc/1?refresh=true' --data '{"a":1}')" "201"
same "a compaction of it is taken" "$(wait_task "$P" "$(as POST /indexes/plain/compact | task_of)")" "succeeded"
same "a compaction of an index that is not there fails and makes none" "$(wait_task "$P" "$(as POST /indexes/nothere/compact | task_of)") $(api "$P" GET /indexes/nothere | jq_py 'print(d.get("code"))')" "failed index_not_found"
same "a swap renaming a to b works" "$(wait_task "$P" "$(as POST /swap-indexes --data '[{"indexes":["a","b"],"rename":true}]' | task_of)") $(api "$P" GET /indexes/b | jq_py 'print(d.get("uid"))')" "succeeded b"
same "ES DELETE /plain deletes it" "$(code DELETE /plain)" "200"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
