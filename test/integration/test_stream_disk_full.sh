#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream whose disk fills. Below 256 MiB free it refuses produces itself (POLICY_VIOLATION, consumers still
# served), looked at every tick; a disk filled faster than that runs out under a write, which is answered
# KAFKA_STORAGE_ERROR and takes the log offline rather than the worker. Either way nothing it answered is lost: once
# there is room again and it is started anew, every answered record is there and it takes produces again. The disk
# is a 320 MiB tmpfs in a private mount namespace (`unshare -rm`, no privilege), filled from outside by a file, under
# --fsync always, so the rooms of zeros written ahead of a busy partition meet the full disk too.
#
# What each part would catch:
#   * a disk under 256 MiB free taking produces anyway (the guard gone), or refusing them without saying why
#   * a write that runs out of room answered as written (a record acknowledged and not kept)
#   * the worker ending on a full disk (SIGBUS from a mapping, an unhandled short write)
#   * a room of zeros that cannot be written taking the stream down, or hiding the error from the produce
#   * a log that went offline coming back with records it never answered, or without those it did
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_NS:-}" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "=== Integration: a stream whose disk fills ==="
        echo "  SKIP: unshare -rm is not permitted here, so there is no private mount for the full disk"
        exit 0
    fi
    exec env SL_IN_NS=1 BIN="$BIN" unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream whose disk fills ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamdiskfull
FULL="$SOCKETLEY_TMPD/full"
cleanup() { daemon_stop; umount "$FULL" 2>/dev/null; }
trap cleanup EXIT
mkdir -p "$FULL" && mount -t tmpfs -o size=320m tmpfs "$FULL" || { echo "  FAIL: could not mount a small tmpfs"; exit 1; }
P=$((SL_PORT_BASE + 1672))
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$FULL/d" --fsync always -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1 || bad "the topic is made" ""

p0=$((PASS + FAIL))
tally_to_end < <(timeout 180 python3 -u - "$P" "$HERE" "$SOCKETLEY_TMPD/acked" "$FULL/filler" 2>&1 <<'PY'
import os, sys
P = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
c = k.Conn(P)
acked, err = 0, 0
def one(i):
    v = (b"%06d-" % i) + b"x" * (64 * 1024)
    return k.produce(c, "t", 0, k.batch([(None, v, [])]), acks=-1)[1]
for i in range(5):
    if one(i) == 0:
        acked += 1
check("with room on the disk the first five are taken", acked == 5, acked)
# The rest of the disk taken from outside at once, to the last block it gives.
with open(sys.argv[4], "wb") as f:
    try:
        while True:
            f.write(b"\0" * (1 << 20))
            f.flush()
    except OSError:
        pass
# 64 KiB a batch, a distinct value each, until one is refused or 200 (12.5 MiB) went.
for i in range(5, 205):
    try:
        e = one(i)
    except Exception as ex:
        err = "connection: %s" % ex
        break
    if e:
        err = e
        break
    acked += 1
open(sys.argv[3], "w").write(str(acked))
# Refused by the guard once its tick has looked (44, saying why), or by the full disk under the write (56).
check("a produce once the disk is full is refused: POLICY_VIOLATION (44) or KAFKA_STORAGE_ERROR (56)", err in (44, 56), (err, acked))
print("note refused with %s after %d answered" % (err, acked), flush=True)
# The guard, once its tick has seen the disk: a produce refused, saying why.
import time
time.sleep(6)
w = k.W(False)
w.string(None).i16(-1).i32(10000).count(1).string("t").count(1).i32(0).bytes_(k.batch([(None, b"late", [])]))
r = k.Conn(P).call(0, 3, w.b)
res = r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.i64(), r.i64()))))
code = res[0][1][0][1]
check("and with the disk under 256 MiB free the stream refuses produces itself (44 or, offline, 56)", code in (44, 56), code)
# The stream answers still: its metadata, on a fresh connection.
try:
    c2 = k.Conn(P)
    md = k.metadata(c2, ["t"])
    c2.close()
    alive = md is not None
except Exception as ex:
    alive = ex
check("the stream still answers after its log went offline", alive is True, alive)
print("end", flush=True)
PY
)
[ $((PASS + FAIL - p0)) -ge 4 ] || bad "the Python checks all ran" "$((PASS + FAIL - p0)) of 4"
"$BIN" ls 2>/dev/null | grep -qw s && ok || bad "the stream is still listed" "$("$BIN" ls 2>&1 | head -5)"

# Room again, a restart, and every answered record read back; nothing past the last answered one.
"$BIN" stop s >/dev/null 2>&1
rm -f "$FULL/filler"
"$BIN" start s >/dev/null 2>&1 || bad "the stream starts again" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$(cat "$SOCKETLEY_TMPD/acked" 2>/dev/null || echo 0)" 2>&1 <<'PY'
import sys, time
P, acked = int(sys.argv[1]), int(sys.argv[3]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
got, off, deadline = [], 0, time.time() + 30
while time.time() < deadline:
    try:
        c = k.Conn(P)
        _e, (idx, perr, hw, ls, recs) = k.fetch(c, "t", 0, off, max_bytes=8 << 20)
        c.close()
    except Exception:
        time.sleep(0.5)
        continue
    if perr:
        time.sleep(0.5)
        continue
    vals = [v for _b, _l, rs in k.read_batches(recs) for (_o, _k, v, _h) in rs]
    got += vals
    off += len(vals)
    if not vals or off >= hw:
        break
nums = [int(v[:6]) for v in got]
print(("ok " if nums[:acked] == list(range(acked)) else "bad ") + "every answered record is there after a restart with room"
      + ("" if nums[:acked] == list(range(acked)) else " -- %d of %d" % (len(nums), acked)), flush=True)
print(("ok " if len(nums) <= acked + 1 else "bad ") + "and none past the one the full disk refused"
      + ("" if len(nums) <= acked + 1 else " -- %d records, %d answered" % (len(nums), acked)), flush=True)
c = k.Conn(P)
e = k.produce(c, "t", 0, k.batch([(None, b"after", [])]), acks=-1)[1]
print(("ok " if e == 0 else "bad ") + "and it takes a produce again" + ("" if e == 0 else " -- %s" % e), flush=True)
print("end", flush=True)
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
