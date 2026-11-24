#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A fetch of a hundred partitions in one request, as a consumer of a keyed topic sends it: the answer's heads and its
# partitions' records written to the socket one after another in the loop's turn, whole and in order, also when the
# socket fills partway and the rest goes once the client reads again, and with three fetches and a produce pipelined.
#
# What each part would catch:
#   * a partition's head sent and its records not, or sent twice, when the socket takes only part of a head
#   * the records of one partition under the head of another (a piece sent out of its order)
#   * an answer cut off, or another's bytes inside it, when the socket fills and the client reads again later
#   * a head held for its records (MSG_MORE) and never let go: the last answer of a burst waiting on nothing
#   * a produce pipelined behind fetches answered before them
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

echo "=== Integration: a fetch of a hundred partitions, whole and in order ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamfetchmany
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1665))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --shards 1 --anonymous --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 100 >/dev/null 2>&1 || bad "a topic of a hundred partitions is made" ""

p0=$((PASS + FAIL))
tally_to_end < <(timeout 300 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import random, socket, struct, sys, time
sys.path.insert(0, sys.argv[2])
import lib_kafka as k
P = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)

rnd = random.Random(80)
c = k.Conn(P)
want = {}
# Three batches a partition, of 1 to 3 records from a few bytes to 24 KiB, so the heads fall at every size.
for part in range(100):
    want[part] = []
    for b in range(3):
        recs = []
        for r in range(rnd.randint(1, 3)):
            v = (b"p%03d-b%d-r%d-" % (part, b, r)) + bytes(rnd.getrandbits(8) for _ in range(rnd.choice((3, 200, 4000, 24000))))
            recs.append((None, v, []))
            want[part].append(v)
        e = k.produce(c, "t", part, k.batch(recs), acks=1)[1]
        if e:
            check("partition %d takes its batches" % part, False, e)

def fetch_all():
    w = k.W(False)
    w.i32(-1).i32(0).i32(1).i32(64 << 20).i8(0)
    w.count(1).string("t").count(100)
    for part in range(100):
        w.i32(part).i64(0).i32(1 << 20)
    return w.b

def parse(r):
    r.i32()
    got = {}
    for _t in range(r.i32()):
        r.string()
        for _p in range(r.i32()):
            idx, e, hw, _lso = r.i32(), r.i16(), r.i64(), r.i64()
            r.array(lambda: (r.i64(), r.i64()))
            recs = r.bytes_() or b""
            got[idx] = (e, [v for _b, _l, rs in k.read_batches(recs) for (_o, _k, v, _h) in rs])
    return got

def same(got):
    wrong = [p for p in range(100) if got.get(p, (None, None)) != (0, want[p])]
    return not wrong, wrong[:8]

r = c.call(1, 4, fetch_all())
good, wrong = same(parse(r))
check("one fetch of a hundred partitions gives every partition's records, in order", good, wrong)

# A client whose socket holds little, which reads only after three fetches and a produce have been answered: the
# stream's socket fills partway through the first answer and the rest goes as the client reads.
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.settimeout(30)
s.connect(("127.0.0.1", P))
slow = k.Conn.__new__(k.Conn)
slow.s, slow.corr = s, 0
sent = [slow.send(1, 4, fetch_all()) for _ in range(3)]
extra = (b"late-%d" % rnd.getrandbits(32))
w = k.W(False)
w.string(None).i16(1).i32(10000).count(1).string("t").count(1).i32(7).bytes_(k.batch([(None, extra, [])]))
pcorr = slow.send(0, 3, w.b)
time.sleep(2)
answers = []
for _ in range(4):
    corr, rr = slow.recv()
    answers.append((corr, rr))
check("the four answers come in the order they were asked", [a[0] for a in answers] == sent + [pcorr],
      [a[0] for a in answers])
results = [same(parse(rr)) for _c, rr in answers[:3]]
check("each of the three fetches read through a full socket is whole", all(g for g, _ in results),
      [w for g, w in results if not g])
rr = answers[3][1]
perr = rr.array(lambda: (rr.string(), rr.array(lambda: (rr.i32(), rr.i16(), rr.i64(), rr.i64()))))[0][1][0][1]
check("the produce pipelined behind them is taken", perr == 0, perr)
want[7].append(extra)
# The last answer of a burst is not held back for more that never comes: a fetch answered at once, not after 200 ms.
c2 = k.Conn(P)
took = []
body = fetch_all()
for _ in range(5):
    # The answer's arrival timed alone; its check (a CRC in Python over megabytes) after.
    a = time.time()
    r = c2.call(1, 4, body)
    took.append(time.time() - a)
    good, wrong = same(parse(r))
took.sort()
check("and the produce after them is read back with the rest", good, wrong)
check("a fetch of a hundred partitions is answered within 150 ms (median of five)", took[2] < 0.15,
      ["%.0f ms" % (x * 1000) for x in took])
print("end")
PY
)
[ $((PASS + FAIL - p0)) -ge 6 ] || bad "the Python checks all ran" "$((PASS + FAIL - p0)) of 6"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
