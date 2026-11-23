#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's figures in `stats` and on the daemon's /metrics -- documents, segments, a
# search that found nothing, requests by operation, API and status, task statuses.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an index's document count wrong or missing
#   * a search that found nothing not counted
#   * a request not counted by its operation, API or status (a 404 for an index that is not)
#   * the figures not reaching /metrics with the runtime's and the index's labels
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_metrics
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1944)); M=$((SL_PORT_BASE+1945))
trap daemon_stop EXIT

echo "=== Integration: the search runtime's figures ==="
# The daemon's /metrics port, read once at its start.
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$M" > "$HOME/.config/socketley/config.lua"
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search find -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" POST /indexes/movies/documents --data '[{"id":1,"t":"alpha"},{"id":2,"t":"beta"},{"id":3,"t":"gamma"}]' | task_of)" >/dev/null
api "$P" POST /indexes/movies/search --data '{"q":"alpha"}' >/dev/null
api "$P" POST /indexes/movies/search --data '{"q":"zzzzzz"}' >/dev/null
api "$P" POST /indexes/nosuch/search --data '{"q":"x"}' >/dev/null
sleep 6
same "documents of an index" "$(stat_of find documents_movies)" "3"
same "a search that found nothing" "$(stat_of find no_hits_movies)" "1"
same "requests by operation" "$([ "$(stat_of find op_search)" -ge 3 ] && echo yes)" "yes"
same "requests by API" "$([ "$(stat_of find api_meilisearch)" -ge 4 ] && echo yes)" "yes"
same "an index that is not answered 404 and counted" "$([ "$(stat_of find code_404)" -ge 1 ] && echo yes)" "yes"
same "task statuses" "$(stat_of find task_status_succeeded)" "1"
for _ in $(seq 1 60); do curl -s "http://127.0.0.1:$M/metrics" | grep -q 'socketley_search_documents' && break; sleep 0.5; done
same "the documents reach /metrics with their labels" "$(curl -s "http://127.0.0.1:$M/metrics" | grep '^socketley_search_documents{' | grep -c 'name="find".*index="movies"\|index="movies".*name="find"')" "1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
