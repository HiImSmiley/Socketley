#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a metrics runtime's line filter over more days than a few, asked twice -- the second answer the
# same, and made without reading any day's trigrams again or making today's again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a line filter over many days missing lines the days hold
#   * days pushed out of memory by the ones read after them, so every query reads their trigram files again
#   * the day being written made again from all its lines on every query
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
unset SOCKETLEY_CONFIG

daemon_isolate metrics_logs_grams_days
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1972))
trap daemon_stop EXIT

echo "=== Integration: a line filter over many days, asked twice ==="
daemon_start "$BIN"
"$BIN" create metrics m -p "$P" --every 1s --logs -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
echo 'socketley.log("today holds needle-0 once")' > "$T/s.lua"
"$BIN" create server s -p $((P+1)) --lua "$T/s.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do "$BIN" metrics m logs '{name="s"}' 2>/dev/null | grep -q 'needle-0' && break; sleep 0.1; done
"$BIN" stop m >/dev/null 2>&1
logs=$(find "$T" -path '*/logs/*' -name '*.log' 2>/dev/null | head -1)
logs=${logs%/*}
[ -d "$logs" ] || bad "the log directory is found" "$(find "$T" -name '*.log' | head -3)"
# Eight days before today, 2,000 lines each, every 100th holding the needle: 160 lines.
python3 - "$logs" <<'PY'
import struct, sys, time
table = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    table.append(c)
def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c = table[(c ^ x) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF
day = 86400000
today = int(time.time() * 1000) // day * day
for d in range(1, 9):
    start, out = today - d * day, bytearray()
    for i in range(2000):
        text = f"request {d}-{i} served" + (" needle-1" if i % 100 == 0 else "")
        payload = struct.pack("<qBH", start + i * 1000, 1, 0) + text.encode()
        out += struct.pack("<II", len(payload), crc32c(payload)) + payload
    open(f"{sys.argv[1]}/{start}.log", "wb").write(out)
PY
"$BIN" start m >/dev/null 2>&1
for _ in $(seq 1 50); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/loki/api/v1/labels")" = 200 ] && break; sleep 0.1; done
now=$(date +%s)
L() {
    curl -s --data-urlencode "query=$1" --data-urlencode "start=$(( (now - 10 * 86400) * 1000000000 ))" \
        --data-urlencode "end=$(( (now + 60) * 1000000000 ))" --data-urlencode "limit=5000" \
        "http://127.0.0.1:$P/loki/api/v1/query_range" | jq_py 'print(sum(len(r["values"]) for r in d["data"]["result"]))'
}
first=$(L '{job="socketley"} |= "needle-1"')
same "the filter keeps every line of the eight days that holds the needle" "$first" "160"
loaded=$(stat_of m log_grams_loaded); built=$(stat_of m log_grams_built)
second=$(L '{job="socketley"} |= "needle-1"')
same "the second answer is the first" "$second" "$first"
same "the second query reads no day's trigrams again" "$(stat_of m log_grams_loaded)" "$loaded"
same "the second query makes no day's trigrams again" "$(stat_of m log_grams_built)" "$built"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
