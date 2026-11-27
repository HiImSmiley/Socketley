#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an ES _bulk of updates reads the documents it updates from their files on the query pool.
#
# Each line of a bulk asks for the version and sequence number of the document it names, which are kept in the
# stored document.  A bulk of ten thousand updates read ten thousand blocks from the files on the loop, one after
# the other, before its task was even made: no search and no /health was answered meanwhile (audit search-b M10).
# The reads are now made on the pool first, as a request that only reads has them made.
#
#   * loop     a bulk of updates of documents that lie in segment files reading them on the loop, a line at a time
#              (cache_loop_reads in the runtime's stats, the file reads made on the thread that serves requests)
#   * read     the check above passing because nothing was read at all: the bulk's documents came from the files
#   * same     the bulk's answer or its documents differing from a bulk whose documents were in memory
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_es_bulk_reads
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1988))
trap daemon_stop EXIT

echo "=== Integration: a bulk of updates reads its documents off the loop ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,elasticsearch --cache 8M -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
es() { local m=$1 p=$2; shift 2; curl -s -m 60 -X "$m" -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/x-ndjson' "http://127.0.0.1:$P$p" "$@"; }
fig() { "$BIN" stats s 2>/dev/null | sed -n "s/^$1://p"; }

# Two thousand documents, each a few kilobytes so they fill many blocks, written to segment files; the cache is
# bounded so they can be put out of it, and holds the five hundred the bulk names several times over.
python3 - > "$T/first" <<'PY'
import json
for i in range(2000):
    print(json.dumps({"index": {"_index": "logs", "_id": "d%d" % i}}))
    print(json.dumps({"n": i, "msg": "line %d " % i + "x" * 3000}))
PY
same "the documents are written" "$(es POST '/_bulk?refresh=wait_for' --data-binary @"$T/first" | jq_py 'print(d["errors"], len(d["items"]))')" "False 2000"
wait_task "$P" "$(api "$P" POST /indexes/logs/compact | task_of)" >/dev/null
# A second index of 24 MiB, read through after the restart: the cache holds 8 MiB, so none of the first index's stay in it.
python3 - > "$T/filler" <<'PY'
import json
for i in range(8000):
    print(json.dumps({"index": {"_index": "filler", "_id": "f%d" % i}}))
    print(json.dumps({"n": i, "msg": "fill %d " % i + "y" * 3000}))
PY
same "and the documents of a second index" "$(es POST '/_bulk?refresh=wait_for' --data-binary @"$T/filler" | jq_py 'print(d["errors"], len(d["items"]))')" "False 8000"
wait_task "$P" "$(api "$P" POST /indexes/filler/compact | task_of)" >/dev/null
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "they are there after a restart" "$(wait_docs "$P" logs 2000) $(wait_docs "$P" filler 8000)" "2000 8000"
for off in 0 1000 2000 3000 4000 5000 6000 7000; do api "$P" GET "/indexes/filler/documents?limit=1000&offset=$off" -o /dev/null; done

python3 - > "$T/updates" <<'PY'
import json
for i in range(0, 2000, 4):
    print(json.dumps({"update": {"_index": "logs", "_id": "d%d" % i}}))
    print(json.dumps({"doc": {"seen": True}}))
PY
loop0=$(fig cache_loop_reads); bytes0=$(fig fetch_bytes); miss0=$(fig cache_misses); pass0=$(fig cache_passed)
out=$(es POST '/_bulk?refresh=wait_for' --data-binary @"$T/updates")
loop1=$(fig cache_loop_reads); bytes1=$(fig fetch_bytes)
echo "  the bulk: $((${loop1:-0} - ${loop0:-0})) reads on the loop, $((${bytes1:-0} - ${bytes0:-0})) bytes read, $(($(fig cache_misses) - ${miss0:-0})) misses, $(($(fig cache_passed) - ${pass0:-0})) read and not kept, cache $(fig cache_bytes)"
same "same: five hundred updates are each answered updated, at version 2" \
    "$(printf '%s' "$out" | jq_py 'print(d["errors"], len(d["items"]), sorted(set((i["update"]["status"], i["update"]["result"], i["update"]["_version"]) for i in d["items"])))')" \
    "False 500 [(200, 'updated', 2)]"
[ -n "$loop0" ] && [ -n "$loop1" ] && ok "the runtime counts the file reads its loop makes" || bad "loop" "no cache_loop_reads in the stats: $("$BIN" stats s 2>&1 | grep -c .) lines"
miss1=$(fig cache_misses)
[ "$((${miss1:-0} - ${miss0:-0}))" -ge 200 ] && [ "$((${bytes1:-0} - ${bytes0:-0}))" -gt 0 ] && ok "read: the bulk's documents came from the files" \
    || bad "read" "cache_misses went from ${miss0:-?} to ${miss1:-?}, fetch_bytes from ${bytes0:-?} to ${bytes1:-?}: the documents were in memory, so the check below says nothing"
# The five hundred lie in some 250 blocks, each found through its segment's key pages: all of that was read on the loop
# (251 reads, measured).  What is left there is the write itself, which reads the lengths of the documents it replaces
# (64 pages here), as a write through any API does.
got=$((${loop1:-0} - ${loop0:-0}))
[ "$got" -lt 100 ] && ok "loop: the loop read $got times, none of them a line's document" || bad "loop" "the loop made $got reads of a file for a bulk of 500 updates: its lines' documents were read there"
same "same: an updated document holds its new field and its old ones" "$(es GET /logs/_doc/d12 | jq_py 'print(d["_version"], d["_source"]["seen"], d["_source"]["n"])')" "2 True 12"
same "same: one the bulk did not name is as it was" "$(es GET /logs/_doc/d11 | jq_py 'print(d["_version"], d["_source"].get("seen"))')" "1 None"

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
