#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A topic lets go of whole segments older than retention.ms or beyond retention.bytes, never the one being written,
# and moves its start past them; what it keeps reads as before.
#
# What each part would catch:
#   * a segment of old records kept for ever, or a young one let go
#   * the segment being written let go, so the log has no end to append to
#   * a start that does not move, so a consumer is handed offsets whose file is gone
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

echo "=== Integration: a topic keeps what its retention says, a segment at a time ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamretention
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1820))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream rt -p "$P" --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" rt topic create aged --keep 1d --config segment.bytes=16384 >/dev/null 2>&1 && ok || bad "aged is made" ""
"$BIN" rt topic create sized --keep forever --config segment.bytes=16384 --config retention.bytes=40000 >/dev/null 2>&1 \
    && ok || bad "sized is made" ""

tally_to_end < <(timeout 300 python3 -u - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys, time, os, glob
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); data = sys.argv[3] + "/data"
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
c = k.Conn(port, timeout=60)  # each produce waits for its sync, which a loaded disk can hold for seconds
old = int(time.time() * 1000) - 2 * 86400 * 1000
errs = []
for i in range(40):
    errs.append(k.produce(c, "aged", 0, k.batch([(b"k", b"x" * 1000, [])], base_ts=old))[1])
for i in range(5):
    errs.append(k.produce(c, "aged", 0, k.batch([(b"k", b"new%d" % i, [])]))[1])
for i in range(80):
    errs.append(k.produce(c, "sized", 0, k.batch([(b"k", b"y" * 1000, [])]))[1])
check("every batch is taken", set(errs) == {0}, sorted(set(errs)))
segs = sorted(os.path.basename(p) for p in glob.glob(data + "/**/aged-0/*.log", recursive=True))
# The aged segments are past --keep as soon as they are sealed, and retention looks each second, so the first may be gone
# already (stream-p80's 67cc82fda), and every sealed one with it inside the same second: rolled is the newest segment
# starting past offset 0, however many are left before it.
rolled = bool(segs) and int(segs[-1].split(".")[0]) > 0
check("the small segments rolled", rolled,
      (segs, k.list_offsets(c, "aged", 0, -2)[1], sorted(glob.glob(data + "/**/aged-0", recursive=True))))
deadline = time.time() + 75
start = 0
while time.time() < deadline:
    e, start, _ = k.list_offsets(c, "aged", 0, -2)
    if start > 0:
        break
    time.sleep(1)
check("the start moved past the old segments", start > 0, start)
e, end, _ = k.list_offsets(c, "aged", 0, -1)
check("the end is where it was", end == 45, end)
err, p = k.fetch(c, "aged", 0, 0)
check("a fetch below the start is OFFSET_OUT_OF_RANGE", p[1] == 1, p[:4])
err, p = k.fetch(c, "aged", 0, start)
vals = [r[2] for b in k.read_batches(p[4]) for r in b[2]]
check("what is kept reads from the start", vals and p[1] == 0, (p[:4], vals[:3]))
# The young records are in the segment being written, which is never let go.
err, p = k.fetch(c, "aged", 0, 40)
vals = [r[2] for b in k.read_batches(p[4]) for r in b[2]]
check("the young records are all there", vals[:5] == [b"new%d" % i for i in range(5)], vals[:5])
deadline = time.time() + 40
size = 1 << 30
while time.time() < deadline:
    size = sum(os.path.getsize(f) for f in glob.glob(data + "/sized-0/*.log"))
    if size < 80 * 1000:
        break
    time.sleep(1)
check("retention.bytes lets go of the oldest segments", size < 80 * 1000, size)
e, start, _ = k.list_offsets(c, "sized", 0, -2)
check("and moves the start", start > 0, start)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
