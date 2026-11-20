#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime whose newest log file a crash cut inside a record keeps the lines written after it starts again.
#
# What each part would catch:
#   * a start that appends behind the torn record, so the reader stops there and every later line of the day is lost
#   * a cut that takes whole records with the torn one, so lines kept before the crash are gone
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a metrics runtime's logs after a torn tail ==="
daemon_isolate metricstorn
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 470))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create metrics m -p "$P" --every 1s --logs -s >/dev/null 2>&1 && ok || bad "the metrics runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
# A runtime whose script says one line, which the store keeps under its name.
echo 'socketley.log("the line before")' > "$T/before.lua"
echo 'socketley.log("the line after")' > "$T/after.lua"
"$BIN" create server before -p $((P + 1)) --lua "$T/before.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    "$BIN" metrics m logs '{name="before"}' 2>/dev/null | grep -q 'the line before' && break
    sleep 0.1
done
"$BIN" metrics m logs '{name="before"}' 2>/dev/null | grep -q 'the line before' && ok || bad "a line about the first runtime is kept" ""
# Lines after it, so the record the cut tears is never the one checked for below.
echo 'socketley.log("a filler line")' > "$T/filler.lua"
"$BIN" create server filler -p $((P + 3)) --lua "$T/filler.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    "$BIN" metrics m logs '{name="filler"}' 2>/dev/null | grep -q 'a filler line' && break
    sleep 0.1
done
sleep 1
"$BIN" stop m >/dev/null 2>&1

day=$(find "$T" -path '*/logs/*' -name '*.log' 2>/dev/null | sort | tail -1)
[ -n "$day" ] && [ -s "$day" ] && ok || bad "the newest day file is found" "$(find "$T" -name '*.log' | head)"
# The last record cut halfway, as a crash in the middle of a write leaves it.
size=$(stat -c %s "$day")
python3 - "$day" <<'PY'
import struct, sys
p = sys.argv[1]
b = open(p, "rb").read()
at = last = 0
while at + 8 <= len(b):
    n = struct.unpack_from("<I", b, at)[0]
    if at + 8 + n > len(b):
        break
    last = at
    at += 8 + n
open(p, "wb").write(b[:last + 8 + (struct.unpack_from("<I", b, last)[0] // 2)])
PY
[ "$(stat -c %s "$day")" -lt "$size" ] && ok || bad "the file is cut" ""

"$BIN" start m >/dev/null 2>&1
"$BIN" create server after -p $((P + 2)) --lua "$T/after.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    "$BIN" metrics m logs '{name="after"}' 2>/dev/null | grep -q 'the line after' && break
    sleep 0.1
done
"$BIN" metrics m logs '{name="after"}' 2>/dev/null | grep -q 'the line after' && ok \
    || bad "a line written after the torn tail is kept and found" "$("$BIN" metrics m logs 2>&1 | tail -3)"
"$BIN" metrics m logs '{name="before"}' 2>/dev/null | grep -q 'the line before' && ok \
    || bad "the lines before the torn record are still there" ""

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
