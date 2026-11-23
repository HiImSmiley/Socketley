#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A client that keeps several produce requests in flight on one connection, as librdkafka and the Java client do, has
# them taken while the first waits for its sync, their batches synced together, and every answer in the order asked.
#
# What each part would catch:
#   * one sync per request, the next request read only once the one before is answered (a connection's throughput
#     then one batch per fdatasync)
#   * an answer out of order, which the Java client takes for a broken connection
#   * a request of another kind behind waiting produce requests answered before them
#   * offsets not following each other, or an answer lost when acks=0 is mixed in
#   * large requests that straddle the reads while earlier ones wait: the bytes the waiting batches are written from
#     moved to make room for the next frame (a worker killed by SIGSEGV, or records that read back other than sent)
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

echo "=== Integration: produce requests in flight on one connection share a sync, answered in order ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streampipe
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1910))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ev -p "$P" --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create pipe --partitions 1 --config max.message.bytes=4194304 >/dev/null 2>&1 || bad "topic pipe is made" ""

tally_to_end < <(timeout 180 python3 -u - "$P" "$HERE" "$BIN" 2>&1 <<'PY'
import os, struct, subprocess, sys, time
P, BIN = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def fsyncs():
    out = subprocess.run([BIN, "stats", "ev"], capture_output=True, text=True).stdout
    return sum(int(l.split(":", 1)[1]) for l in out.splitlines() if l.startswith("fsyncs:"))
def settled(before):
    """stats is a snapshot the shard refreshes now and then: read until it holds still past `before`."""
    last = fsyncs()
    for _ in range(30):
        time.sleep(0.5)
        now = fsyncs()
        if now == last and now > before:
            return now
        last = now
    return last
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def body(acks, i):
    w = k.W(False)
    w.string(None).i16(acks).i32(10000).count(1).string("pipe").count(1).i32(0).bytes_(k.batch([(None, b"r%d" % i, [])]))
    return w.b
def answer(r):
    r.i32(); r.string(); r.i32()
    idx, e, base = r.i32(), r.i16(), r.i64()
    return e, base
def framed(api, v, body_, corr):
    cid = b"lib_kafka"
    h = struct.pack(">hhi", api, v, corr) + struct.pack(">h", len(cid)) + cid
    return struct.pack(">i", len(h) + len(body_)) + h + bytes(body_)
c = k.Conn(P)
before = settled(-1)
# Fifty produce requests in one write, before any answer is read: they arrive together, whatever the client's pace.
sent = list(range(700001, 700051))
c.s.sendall(b"".join(framed(0, 7, body(1, i), corr) for i, corr in enumerate(sent)))
got = []
for _ in sent:
    corr, r = c.recv()
    e, base = answer(r)
    got.append((corr, e, base))
check("fifty answers come back in the order asked", [g[0] for g in got] == sent, [g[0] for g in got][:12])
check("none is an error", all(g[1] == 0 for g in got), [g for g in got if g[1]][:3])
check("their offsets follow each other", [g[2] for g in got] == list(range(50)), [g[2] for g in got][:12])
synced = settled(before) - before
check("fifty requests in flight share their syncs", 0 < synced < 10, "%d fdatasyncs for 50 requests" % synced)
# A produce, a metadata request behind it, an acks=0 produce and one more produce: answered in that order, the
# acks=0 one by nothing.
a = c.send(0, 7, body(1, 50))
m = c.send(3, 1, k.W(False).count(1).string("pipe").b)
c.send(0, 7, body(0, 51))
b = c.send(0, 7, body(1, 52))
order = []
for _ in range(3):
    corr, r = c.recv()
    order.append(corr)
    if corr == b:
        e, base = answer(r)
        check("the produce after the acks=0 one is written after it", e == 0 and base == 52, (e, base))
check("a metadata request behind a waiting produce is answered after it, the acks=0 one by nothing",
      order == [a, m, b], (order, [a, m, b]))
# Twenty-four requests of 900 KB each written at once, as a batching client sends them: frames straddle the reads while
# the first ones wait for their sync, and the batches are written from the bytes the requests came in, which must not
# move meanwhile.
N = 24
vals = [os.urandom(900 * 1024) for _ in range(N)]
def big(i):
    w = k.W(False)
    w.string(None).i16(1).i32(10000).count(1).string("pipe").count(1).i32(0).bytes_(k.batch([(None, vals[i], [])]))
    return w.b
start = 53
sent = [c.send(0, 7, big(i)) for i in range(N)]
got = []
for _ in sent:
    corr, r = c.recv()
    got.append((corr,) + answer(r))
check("twenty-four 900 KB requests in flight are answered in order, without errors",
      [g[0] for g in got] == sent and all(g[1] == 0 for g in got), got[:3])
back, at = [], start
while len(back) < N:
    e, part = k.fetch(c, "pipe", 0, at, max_bytes=8 << 20)
    recs = [rec for bt in k.read_batches(part[4]) for rec in bt[2] if rec[0] >= start]
    if e or not recs:
        break
    back += [rec[2] for rec in recs]
    at = recs[-1][0] + 1
check("and every one of them reads back as it was sent", back == vals,
      (len(back), [i for i, (x, y) in enumerate(zip(back, vals)) if x != y][:5]))
# A small produce and only the head of a 1 MB one in a single write: the first waits for its sync while the second is
# a frame not yet whole, for which the buffer the first is written and answered from must not be made larger.
whole = os.urandom(1000 * 1024)
w = k.W(False)
w.string(None).i16(1).i32(10000).count(1).string("pipe").count(1).i32(0).bytes_(k.batch([(None, whole, [])]))
f1, f2 = framed(0, 7, body(1, 99), 900001), framed(0, 7, w.b, 900002)
c.s.sendall(f1 + f2[:4096])
time.sleep(0.5)
c.s.sendall(f2[4096:])
answers = []
for _ in range(2):
    corr, r = c.recv()
    r.i32()
    name = r.string()
    r.i32()
    idx, e, base = r.i32(), r.i16(), r.i64()
    answers.append((corr, name, e))
check("a produce answered after a frame that came in pieces behind it names its topic, in order",
      answers == [(900001, "pipe", 0), (900002, "pipe", 0)], answers)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
