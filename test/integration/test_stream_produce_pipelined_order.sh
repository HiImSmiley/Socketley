#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Produce requests pipelined in one write, as a producer with several requests in flight sends them, under
# --fsync always so each waits for its sync: every answer comes in the order asked, the ones answered at once (a
# partition that is not there) in their place among those that waited, none for acks=0, and a Metadata request sent
# behind them all answered last.
#
# What each part would catch:
#   * an answer sent the moment its sync ends while one asked before it still waits (answers out of order)
#   * an answer given at once while others wait sent ahead of them, or lost
#   * an acks=0 request taking the place of the one before it, whose answer is then never sent
#   * the request behind the produces read before they are answered
#   * offsets of one partition not given in the order its batches were asked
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

echo "=== Integration: pipelined produce requests answered in the order asked ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streampipeorder
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1677))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --shards 1 --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 4 >/dev/null 2>&1 || bad "a topic of four partitions is made" ""

p0=$((PASS + FAIL))
tally_to_end < <(timeout 300 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import struct, sys
sys.path.insert(0, sys.argv[2])
import lib_kafka as k
P = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)

def frame(corr, api, version, body):
    h = struct.pack(">hhi", api, version, corr) + struct.pack(">h", 1) + b"x"
    return struct.pack(">i", len(h) + len(body)) + h + body

def produce_body(part, acks, value):
    w = k.W(False)
    w.string(None).i16(acks).i32(10000).count(1).string("t").count(1).i32(part).bytes_(k.batch([(None, value, [])]))
    return w.b

c = k.Conn(P, timeout=30)
order_ok, errors_ok, offsets_ok, meta_ok = True, True, True, True
detail = []
last = {p: -1 for p in range(4)}
for rnd in range(20):
    buf, want, kinds = b"", [], {}
    corr = 1000 * (rnd + 1)
    for i in range(48):
        corr += 1
        if i % 11 == 5:
            buf += frame(corr, 0, 3, produce_body(i % 4, 0, b"zero-%d-%d" % (rnd, i)))
            continue
        part = 9 if i % 7 == 3 else i % 4
        buf += frame(corr, 0, 3, produce_body(part, -1, b"r%d-%d" % (rnd, i)))
        want.append(corr)
        kinds[corr] = part
    corr += 1
    w = k.W(False)
    w.count(1).string("t")
    buf += frame(corr, 3, 1, w.b)
    meta = corr
    c.s.sendall(buf)
    got = []
    for _ in range(len(want) + 1):
        gc, r = c.recv()
        got.append(gc)
        if gc == meta:
            continue
        parts = r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.i64(), r.i64()))))
        idx, e, base, _t = parts[0][1][0]
        if kinds.get(gc) == 9:
            errors_ok &= e != 0
        else:
            errors_ok &= e == 0
            if e == 0:
                # Each partition's offsets rise in the order asked, the acks=0 batches between them taken too.
                offsets_ok &= base > last[idx]
                last[idx] = base
    if got != want + [meta]:
        order_ok = False
        detail.append((rnd, [x for x, y in zip(got, want + [meta]) if x != y][:6]))
    meta_ok &= got[-1] == meta
check("forty-odd produces pipelined are answered in the order asked, twenty times over", order_ok, detail)
check("a produce to a partition that is not there is refused in its place, the others taken", errors_ok)
check("each partition's offsets rise in the order its produces were asked", offsets_ok, last)
check("the Metadata request behind them is answered after all of them", meta_ok)
print("end")
PY
)
[ $((PASS + FAIL - p0)) -ge 4 ] || bad "the Python checks all ran" "$((PASS + FAIL - p0)) of 4"
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
