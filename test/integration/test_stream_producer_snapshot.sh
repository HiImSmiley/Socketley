#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A start after a crash that cut the log below its newest producer snapshot (<offset>.snapshot, written at a roll,
# unsynced) takes the producers from the log as it is, as Kafka's does: a snapshot past the recovered end is dropped
# and the producers rebuilt from the last one at or below it and the batches after. Here an idempotent producer's
# last two batches are cut off as a power loss would (the newest sealed segment torn, the recovery point and the
# clean mark gone), and the producer sends them again, as it does when it never had their answers.
#
# What it would catch:
#   * the producers as the snapshot past the cut had them: the batches sent again taken as duplicates of what is no
#     longer there, answered with success and their old offsets, and lost
#   * a start that keeps the snapshot past the end on the disk, so the next start reads it again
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

echo "=== Integration: a start below the newest producer snapshot takes the producers from the log ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamprodsnap
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1811))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream psnap -p "$P" --anonymous --dir "$T/data" --fsync always -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
wait_up
# 16 KiB segments (the least a stream takes): eight 2 KB batches a segment, a snapshot at each roll.
"$BIN" psnap topic create ids --partitions 1 --config segment.bytes=16384 >/dev/null 2>&1 && ok || bad "the topic is made" ""

# 40 batches of one record each from one idempotent producer, sequences 0 to 39 at offsets 0 to 39.
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
e, pid, epoch = k.init_producer_id(c)
check("an idempotent producer's id", e == 0 and pid >= 0, (e, pid))
got = [k.produce(c, "ids", 0, k.batch([(None, b"v%d-" % i + b"x" * 2000, [])], producer_id=pid, epoch=epoch, base_seq=i), v=9)
       for i in range(40)]
check("its 40 batches taken at offsets 0 to 39", [(g[1], g[2]) for g in got] == [(0, i) for i in range(40)], got[:3])
open(sys.argv[3] + "/producer", "w").write("%d %d" % (pid, epoch))
print("end")
PY
)

dir=$(find "$T/data" -type d -name 'ids-0' | head -1)
[ -n "$dir" ] && ok || bad "the partition's directory" "$(find "$T/data" -maxdepth 3)"
# Stopped, and its clean close done: a stop answers before the worker's close has written the clean mark (its last
# step, after the recovery point), which must not land after the cut below.
"$BIN" stop psnap >/dev/null 2>&1
for _ in $(seq 1 100); do [ -e "$dir/.clean" ] && break; sleep 0.1; done
[ -e "$dir/.clean" ] && ok || bad "the stop's clean close leaves its mark" "$(ls -a "$dir")"
sleep 1
snaps=$(ls "$dir"/*.snapshot 2>/dev/null | sort)
[ -n "$snaps" ] && ok || bad "rolls wrote producer snapshots" "$(ls "$dir")"
newest=$(basename "$(tail -1 <<<"$snaps")" .snapshot); newest=$((10#$newest))

# A power loss: the newest sealed segment (the one ending at the newest snapshot) kept only part of its last two
# batches (the second-to-last half on the disk), the recovery point had not reached them, no clean mark. The snapshot,
# written at the roll, survived. The start tears the segment there and lets the later one go: its end is below the
# snapshot. (Cut at a batch's boundary instead, the segment would read whole and the next one stay: a gap, not this.)
cut=$(python3 - "$dir" "$newest" <<'PY'
import os, sys, struct
d, newest = sys.argv[1], int(sys.argv[2])
segs = sorted(int(f[:-4]) for f in os.listdir(d) if f.endswith(".log"))
seg = max(b for b in segs if b < newest)
path = os.path.join(d, "%020d.log" % seg)
data = open(path, "rb").read()
starts, pos = [], 0
while pos + 12 <= len(data):
    base, length = struct.unpack(">qi", data[pos:pos + 12])
    starts.append((pos, base))
    pos += 12 + length
pos, base = starts[-2]
os.truncate(path, pos + 20)
print(base)
PY
)
rm -f "$dir/.clean" "$dir/recovery-point-offset-checkpoint"
[ "$cut" -lt "$newest" ] && ok || bad "the log is cut below the newest snapshot" "cut $cut, snapshot $newest"

"$BIN" start psnap >/dev/null 2>&1
wait_up || bad "the stream comes back" "$(tail -3 "$SOCKETLEY_DLOG")"

# The producer sends the two batches again, as it does when their answers never came: they are the log's next.
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" "$T" "$cut" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
cut = int(sys.argv[4])
pid, epoch = map(int, open(sys.argv[3] + "/producer").read().split())
import socket
def send_again(i):
    # Each on a connection of its own, its answer awaited 15 s: none is an answer too ("no answer").
    c = k.Conn(port)
    c.s.settimeout(15)
    try:
        return k.produce(c, "ids", 0, k.batch([(None, b"v%d-" % i + b"x" * 2000, [])], producer_id=pid, epoch=epoch, base_seq=i), v=9)[1:]
    except (socket.timeout, TimeoutError):
        return "no answer"
again = [send_again(i) for i in (cut, cut + 1)]
check("the two batches sent again are taken at the end (%d, %d)" % (cut, cut + 1), again == [(0, cut), (0, cut + 1)], again)
# What reads back from the cut: the records sent again, whole, and nothing else.
c = k.Conn(port)
e, part = k.fetch(c, "ids", 0, cut, max_wait=500)
vals = [(o, v[:len(b"v%d-" % o)]) for base, last, recs in k.read_batches(part[4] if part else b"") for o, _, v, _ in recs]
check("the batches sent again read back at the cut", e == 0 and vals == [(cut, b"v%d-" % cut), (cut + 1, b"v%d-" % (cut + 1))],
      (e, vals[:4]))
print("end")
PY
)
left=$(ls "$dir"/*.snapshot 2>/dev/null | while read -r f; do b=$(basename "$f" .snapshot); [ $((10#$b)) -gt $((cut + 2)) ] && echo "$f"; done)
[ -z "$left" ] && ok || bad "no snapshot past the log's end is left on the disk" "$left"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
