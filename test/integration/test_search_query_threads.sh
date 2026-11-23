#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a search runtime searches on as many threads as the CPUs it may run on.  Started under
# taskset -c 0-2, its search-query pool has 3 threads once a search of an index on disk has run on it, as
# Meilisearch searches on every core it is given.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a pool of a fixed size (the 2 threads it had unless SOCKETLEY_SEARCH_THREADS was set)
#   * a pool sized by the machine's CPUs, not by the affinity the runtime was given
#   * a search of an index on disk answered without the pool, so it never starts
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

echo "=== Integration: the search threads are the CPUs of the runtime's affinity ==="
if [ "$(nproc --all)" -lt 4 ] || ! command -v taskset >/dev/null; then
    echo "  SKIP: needs taskset and at least 4 CPUs, so 3 of them differ from every CPU"
    exit 0
fi
# The size comes from the runtime itself, never from the variable.
unset SOCKETLEY_SEARCH_THREADS

daemon_isolate search_query_threads
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1939))
trap daemon_stop EXIT

# This shell on CPUs 0-2, so the daemon it starts is too.
taskset -p -c 0-2 $$ >/dev/null || { echo "  FATAL: taskset refused"; exit 2; }
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"

python3 - "$T/docs.json" <<'PY'
import json, sys
words = "river stone night garden mirror winter letter silver forest harbor".split()
json.dump([{"id": i, "t": " ".join(words[(i * k) % 10] for k in (1, 3, 7))} for i in range(300)], open(sys.argv[1], "w"))
PY
t=$(api "$P" POST /indexes/books/documents --data-binary @"$T/docs.json" | task_of)
same "the documents are written" "$(wait_task "$P" "$t")" "succeeded"
# A compaction writes the RAM segment to its files, so searches go to the pool.
t=$(api "$P" POST /indexes/books/compact | task_of)
same "the index is compacted" "$(wait_task "$P" "$t")" "succeeded"
# Left alone for 30 s the index writes it out too, should a compaction not.
for _ in $(seq 1 90); do
    [ -n "$(find "$T/s" -name 'seg-*' ! -name '*.tmp' 2>/dev/null)" ] && break
    sleep 1
done
same "and written to its files" "$([ -n "$(find "$T/s" -name 'seg-*' ! -name '*.tmp')" ] && echo yes)" "yes"

# The threads named search-query in every process of this daemon.
query_threads() {
    local p
    for p in $(daemon_pids "$SOCKETLEY_SOCKET") $(daemon_starting_pids "$SOCKETLEY_SOCKET"); do
        echo "$p"
    done | sort -u | while read -r p; do
        grep -lx 'search-query' /proc/"$p"/task/*/comm 2>/dev/null
    done | wc -l
}
same "no search-query thread before a search" "$(query_threads)" "0"
same "a search of the index on disk answers" \
    "$(api "$P" POST /indexes/books/search --data '{"q":"silver river","limit":3}' | jq_py 'print(len(d["hits"]))')" "3"
same "the pool has a thread for each of the 3 CPUs" "$(query_threads)" "3"
dpid=$(daemon_pids "$SOCKETLEY_SOCKET" | cut -d' ' -f1)
same "and the daemon stays on them" "$(taskset -pc "$dpid" 2>/dev/null | sed 's/.*list: //')" "0-2"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
