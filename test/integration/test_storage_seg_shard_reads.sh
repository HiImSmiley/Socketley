#!/usr/bin/env bash
# Integration test: records read where their append put them, by their own shard and by every other, across compactions.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   places         a record is read at the place its append gave and a file of another shard's log is kept open
#                  between reads; a compaction moves the records, and every read after it, on every shard, finds
#                  the latest version whole, never an older one at a place the compaction gave to it
#
# The hot copies are off, so each read reaches the log.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
export BIN
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate stgsegsr

P=$((SL_PORT_BASE+1657))
T="$SOCKETLEY_TMPD"
D="$T/four"
PASS=0; FAIL=0

cleanup() {
    "$BIN" stop sgr >/dev/null 2>&1 || true
    sleep 0.3
    "$BIN" remove sgr >/dev/null 2>&1 || true
    daemon_stop
}
trap cleanup EXIT

up() {   # port
    for _ in $(seq 1 150); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/")" = 200 ] && return 0
        sleep 0.1
    done
    return 1
}

echo "=== Integration: records read at their place across compactions, on every shard ==="
for tool in curl python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "  FAIL: $tool is required"; exit 1; }
done

SOCKETLEY_STORAGE_HOT_BYTES=0 daemon_start "$BIN"
if ! "$BIN" create storage sgr -p "$P" --dir "$D" --anonymous --shards 4 -s >/dev/null 2>&1; then
    echo "  FAIL [create]: the runtime of four shards was not created"
    exit 1
fi
up "$P" || { echo "  FAIL [up]: the runtime never answered"; exit 1; }

out=$(SEG_RT=sgr SEG_PORT="$P" python3 "$HERE/lib_storage_seg.py" shard-compact 2>&1); rc=$?
echo "$out" | grep -E '^  (PASS|FAIL)'
PASS=$((PASS + $(echo "$out" | grep -c '^  PASS'))); FAIL=$((FAIL + $(echo "$out" | grep -c '^  FAIL')))
[ "$rc" -eq 0 ] || { FAIL=$((FAIL+1)); echo "  FAIL [lib]: exit $rc: $(echo "$out" | tail -3 | tr '\n' ' ')"; }

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || { echo "  FAILED"; exit 1; }
echo "  PASSED"
exit 0
