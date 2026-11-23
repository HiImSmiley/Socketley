#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# retention.bytes holds a partition's size on the disk while it is written: 3 GiB produced into a topic that keeps
# 1 GiB (segments of 64 MiB, a segment let go deleted at once), its directory sampled throughout. A segment is let go
# the moment one rolls, so the partition never holds much more than 1 GiB and a segment.
#
# What each part would catch:
#   * size retention looked at on a timer only (every 30 s): a topic written at disk speed holds tens of GiB past its
#     retention.bytes before the next look, a client relying on it sees the topic that much too large
#   * a segment let go but its file kept (renamed and never unlinked)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: retention.bytes holds a partition's size while it is written ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamretentionbytes
T=$SOCKETLEY_TMPD
avail=$(df -B1 --output=avail "$T" | tail -1)
[ "${avail:-0}" -gt $((5 * 1024 * 1024 * 1024)) ] || { echo "  SKIP: 5 GiB free under $T are required"; exit 0; }
P=$((SL_PORT_BASE + 1645))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --shards 1 --anonymous --fsync never --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
GIB=$((1024 * 1024 * 1024)); SEG=$((64 * 1024 * 1024))
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1 || bad "the topic is made" ""
"$BIN" s topic alter t --config "retention.bytes=$GIB" --config "segment.bytes=$SEG" --config file.delete.delay.ms=0 \
    >/dev/null 2>&1 || bad "it keeps 1 GiB in segments of 64 MiB" "$("$BIN" s topic show t 2>&1 | head -5)"
dir="$T/d/t-0"

# The partition's size every half second while it is written, the largest kept.
peak_file="$T/peak"; echo 0 > "$peak_file"
( peak=0; while :; do n=$(du -sb "$dir" 2>/dev/null | cut -f1); [ "${n:-0}" -gt "$peak" ] && { peak=$n; echo "$peak" > "$peak_file"; }; sleep 0.5; done ) &
sampler=$!
tally_to_end < <(timeout 600 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
value = b"r" * (256 * 1024)
# One batch of 512 KiB built once (its CRC does not cover the base offset the broker writes) and sent again and again.
blob = k.batch([(None, value, []), (None, value, [])])
sent, errs = 0, set()
while sent < 3 * 1024 * 1024 * 1024:
    e = k.produce(c, "t", 0, blob, acks=1)[1]
    if e:
        errs.add(e)
        break
    sent += 2 * len(value)
print(("ok " if not errs else "bad ") + "3 GiB written (%d MiB)" % (sent >> 20) + ("" if not errs else " -- errors %s" % errs), flush=True)
print("end", flush=True)
PY
)
sleep 3
kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
peak=$(cat "$peak_file"); now=$(du -sb "$dir" | cut -f1)
mib() { echo $(( $1 / 1024 / 1024 )); }
[ "$peak" -le $((GIB + 3 * SEG)) ] && ok \
    || bad "while it is written the partition stays within 1 GiB and a few segments" "peak $(mib "$peak") MiB"
[ "$now" -le $((GIB + 2 * SEG)) ] && [ "$now" -ge $((GIB - SEG)) ] && ok \
    || bad "and holds about 1 GiB once written" "$(mib "$now") MiB"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
