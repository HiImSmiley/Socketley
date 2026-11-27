#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# What a signed-in client may make the data path hold or do, spoken in raw frames: a fetch session of very many
# partitions, producer ids nobody issued, and a batch whose header names another newest timestamp than its records.
#
# What each part would catch:
#   * a fetch session that looks each partition up among all the others (a request of n partitions costing n*n on the
#     shard's loop: two minutes of nothing else served for one request of 120 000)
#   * a session that grows with every incremental fetch, past any bound
#   * a partition that remembers every producer id a client makes up (700 bytes each, for a day)
#   * a header's max timestamp taken as the client wrote it: retention by time and ListOffsets -3 go by it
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

echo "=== Integration: bounds of a stream's data path ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamdatabounds
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1820))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1
"$BIN" s topic create ids --partitions 1 >/dev/null 2>&1
"$BIN" s topic create ts --partitions 1 >/dev/null 2>&1

tally_to_end < <(timeout 280 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import struct, sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))

# ── producer ids nobody issued ──
c = k.Conn(port, timeout=120)
blob = b"".join(k.batch([(b"k", b"v", [])], producer_id=1000000 + i, epoch=0, base_seq=0) for i in range(40000))
_, e, base = k.produce(c, "ids", 0, blob, v=7)
check("40 000 batches of as many producer ids are taken", e == 0 and base == 0, (e, base))
def producers(topic):
    w = k.W(True)
    w.count(1).string(topic).count(1).i32(0).tags().tags()
    r = c.call(61, 0, w.b, flexible=True)
    r.i32()
    def part():
        idx, err = r.i32(), r.i16()
        r.string()
        ids = r.array(lambda: (r.i64(), r.i32(), r.i32(), r.i64(), r.i32(), r.i64(), r.tags())[0])
        r.tags()
        return err, ids
    return r.array(lambda: (r.string(), r.array(part), r.tags())[1])[0][0]
err, ids = producers("ids")
check("the partition remembers at most 32 768 of them, the newest among them",
      err == 0 and 16000 <= len(ids) <= 32768 and 1039999 in ids, (err, len(ids)))

# ── a header whose newest timestamp is not its records' ──
now = int(time.time() * 1000)
def batch_with_max(max_ts):
    b = bytearray(k.batch([(b"k", b"v", [])], base_ts=now))
    struct.pack_into(">q", b, 35, max_ts)
    struct.pack_into(">I", b, 17, k.crc32c(bytes(b[21:])))
    return bytes(b)
far = now + 10 * 365 * 86400 * 1000
_, e, base = k.produce(c, "ts", 0, batch_with_max(far), v=7)
check("a batch whose header says ten years ahead, its record now, is taken", e == 0, e)
e, off, ts = k.list_offsets(c, "ts", 0, -3, v=7)
check("the log's newest timestamp is the record's, not the header's", e == 0 and abs(ts - now) < 5000, (e, ts - now))
err, part = k.fetch(c, "ts", 0, 0)
raw = part[4]
got_max = struct.unpack_from(">q", raw, 35)[0]
check("the stored batch carries its record's time in the header, its CRC whole",
      got_max == now and len(k.read_batches(raw)) == 1, got_max - now)
# ── a fetch session of very many partitions ──
def fetch(c, sid, epoch, first, count, topic="nowhere"):
    """Fetch v11 naming partitions first..first+count of `topic`: (seconds, error, session id, partitions answered)."""
    part = struct.pack(">iiqqi", 0, -1, 0, -1, 1 << 20)
    body = bytearray(struct.pack(">iiiibii", -1, 0, 1, 1 << 20, 0, sid, epoch))
    body += struct.pack(">i", 1) + struct.pack(">h", len(topic)) + topic.encode() + struct.pack(">i", count)
    body += b"".join(struct.pack(">i", first + i) + part[4:] for i in range(count))
    body += struct.pack(">i", 0) + struct.pack(">h", 0)
    began = time.time()
    r = c.call(1, 11, bytes(body))
    took = time.time() - began
    r.i32()
    err, got = r.i16(), r.i32()
    answered = 0
    for _ in range(r.i32()):
        r.string()
        answered += r.i32()
        break
    return took, err, got, answered
c.close()
c = k.Conn(port, timeout=200)
took, err, sid, n = fetch(c, 0, 0, 0, 120000)
check("a session of 120 000 partitions is opened, each answered", err == 0 and sid != 0 and n == 120000, (err, sid, n))
check("and within seconds, each partition looked up, not searched for", took < 8, "%.1f s" % took)
other = k.Conn(port, timeout=30)
took2, err2, _, _ = fetch(c, sid, 1, 120000, 100000)
check("an incremental fetch adds 100 000 more", err2 == 0 and took2 < 8, (err2, "%.1f s" % took2))
took3, err3, _, _ = fetch(c, sid, 2, 220000, 100000)
check("past 262 144 partitions a session takes no more: INVALID_REQUEST (42)", err3 == 42, (err3, "%.1f s" % took3))
e, off, _ = k.list_offsets(other, "t", 0, -1)
check("another client is served meanwhile", e == 0 and off == 0, (e, off))
c.close()

print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
