#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the metrics runtime's log lines searched through their trigram index -- line filters |=, != and
# |~ answering as a scan of every line would, case kept, and the index narrowing what is read.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a line a filter should keep missed (an index that narrows too far)
#   * |= and != not splitting the lines between them
#   * a regex filter or a case-sensitive needle answered wrongly
#   * the trigram index never used
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
unset SOCKETLEY_CONFIG

daemon_isolate metrics_logs_index
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1966))
trap daemon_stop EXIT

echo "=== Integration: log line filters over the trigram index ==="
daemon_start "$BIN"
"$BIN" create metrics m -p "$P" --every 1s --logs -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for i in $(seq 1 5); do
    echo '-- fine' > "$T/s$i.lua"
    "$BIN" create server srv$i -p $((P+i)) --lua "$T/s$i.lua" -s >/dev/null 2>&1
    echo 'this is not lua (' > "$T/s$i.lua"
    "$BIN" stop srv$i >/dev/null 2>&1; "$BIN" start srv$i >/dev/null 2>&1
done
for _ in $(seq 1 60); do [ "$("$BIN" metrics m logs '{name="srv5"}' 2>/dev/null | wc -l)" -ge 1 ] && break; sleep 0.5; done
sleep 2
L() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$P/loki/api/v1/query_range" | jq_py 'print(sum(len(r["values"]) for r in d["data"]["result"]))'; }
lines() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$P/loki/api/v1/query_range" | jq_py 'print("\n".join(v[1] for r in d["data"]["result"] for v in r["values"]))'; }
all=$(L '{job="socketley"}'); has=$(L '{job="socketley"} |= "srv3"'); hasnt=$(L '{job="socketley"} != "srv3"')
same "|= and != split the lines" "$((has + hasnt))" "$all"
same "|= keeps exactly the lines a scan keeps" "$has" "$(lines '{job="socketley"}' | grep -c srv3)"
same "|~ keeps exactly the lines a scan keeps" "$(L '{job="socketley"} |~ "srv[24]"')" "$(lines '{job="socketley"}' | grep -cE 'srv[24]')"
same "|= keeps case" "$(L '{job="socketley"} |= "SRV3"')" "0"
sleep 3
same "the trigram index narrows what is read" "$([ "$(stat_of m log_grams_narrowed)" -ge 1 ] 2>/dev/null && echo yes)" "yes"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
