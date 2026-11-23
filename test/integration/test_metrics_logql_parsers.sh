#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: LogQL's | logfmt and | json parsers on the metrics runtime -- extracted labels filtered by number
# and regex, grouped by in a metric query, and a line that is not JSON marked __error__.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a quoted logfmt value cut at its space, or a label compared as text rather than number
#   * a regex label filter answered wrongly
#   * sum by an extracted label not grouping by it
#   * a line | json cannot read kept without __error__
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
unset SOCKETLEY_CONFIG

daemon_isolate metrics_logql_parsers
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1967))
trap daemon_stop EXIT

echo "=== Integration: | logfmt and | json ==="
daemon_start "$BIN"
"$BIN" create metrics m -p "$P" --every 1s --logs -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
cat > "$T/s.lua" <<'LUA'
socketley.log('status=200 path=/a dur=12')
socketley.log('status=500 path="/b c" dur=40')
socketley.log('status=503 path=/c dur=7')
LUA
"$BIN" create server s -p $((P+1)) --lua "$T/s.lua" -s >/dev/null 2>&1
for _ in $(seq 1 60); do [ "$("$BIN" metrics m logs '{name="s"}' 2>/dev/null | grep -c status=)" -ge 3 ] && break; sleep 0.5; done
L() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$P/loki/api/v1/query_range" | jq_py "$2"; }
same "a number filter on an extracted label, a quoted value whole" "$(L '{name="s"} | logfmt | status >= 500' 'print(sorted({r["stream"].get("path") for r in d["data"]["result"]}))')" "['/b c', '/c']"
same "a regex filter on an extracted label" "$(L '{name="s"} | logfmt | path =~ "/b.*"' 'print([r["stream"].get("path") for r in d["data"]["result"]])')" "['/b c']"
same "sum by an extracted label" "$(L 'sum by (status) (count_over_time({name="s"} | logfmt [5m]))' 'print(sorted((r["metric"].get("status"), r["values"][-1][1]) for r in d["data"]["result"]))')" "[('200', '1'), ('500', '1'), ('503', '1')]"
same "a line | json cannot read is marked" "$(L '{name="s"} | json' 'print(sorted({r["stream"].get("__error__") for r in d["data"]["result"]}))')" "['JSONParserErr']"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
