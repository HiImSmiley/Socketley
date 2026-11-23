#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Kafka's two expiries, shortened by the stream's test hooks to 5 s: producer.id.expiration.ms -- an idempotent
# producer that wrote nothing for that long is forgotten (DescribeProducers no longer names it; its next batch is
# taken and makes it known again, as Kafka takes it since KIP-360) -- and offsets.retention.minutes -- the committed offsets of a group without members
# for that long are dropped, while a group with a member keeps them however long.
#
# What each part would catch:
#   * producers kept forever (every id a client ever used, state in every partition it wrote)
#   * a forgotten producer's next batch refused (Kafka takes it since KIP-360)
#   * an empty group's offsets kept forever, or a live group's dropped
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: producer ids and empty groups' offsets expire ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streamexpiry
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1770))
trap 'daemon_stop' EXIT
export SOCKETLEY_STREAM_PRODUCER_EXPIRY_MS=5000 SOCKETLEY_STREAM_OFFSETS_RETENTION_MS=5000
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1

tally_to_end < <(timeout 200 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, threading, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
import confluent_kafka as ck
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
e, pid, ep = k.init_producer_id(c)
check("an idempotent producer is given an id", e == 0 and pid >= 0, (e, pid))
_, e, _ = k.produce(c, "t", 0, k.batch([(b"k", b"v0", [])], producer_id=pid, epoch=ep, base_seq=0), v=9)
check("its first batch is taken", e == 0, e)
def producers():
    # DescribeProducers v0 (61), spoken raw: confluent-kafka 2.16's AdminClient has no describe_producers.
    w = k.W(True); w.count(1); w.string("t"); w.count(1); w.i32(0); w.tags(); w.tags()
    r = k.Conn(port).call(61, 0, w.b, flexible=True)
    r.i32(); ids = []
    def part():
        r.i32(); r.i16(); r.string()
        ids.extend(x[0] for x in r.array(lambda: (r.i64(), r.i32(), r.i32(), r.i64(), r.i32(), r.i64(), r.tags())))
        r.tags()
    r.array(lambda: (r.string(), r.array(part), r.tags()))
    return ids
check("DescribeProducers names it", pid in producers(), producers())
# The group: offsets committed by a consumer that leaves at once, so the group is empty from then on.
gc = ck.Consumer({"bootstrap.servers": B, "group.id": "gone", "enable.auto.commit": False})
gc.commit(offsets=[ck.TopicPartition("t", 0, 1)], asynchronous=False); gc.close()
# And a group with a member that stays, polling, its offset committed.
stop = threading.Event()
live = ck.Consumer({"bootstrap.servers": B, "group.id": "live", "enable.auto.commit": False, "auto.offset.reset": "earliest"})
live.subscribe(["t"])
def keep():
    committed = False
    while not stop.is_set():
        m = live.poll(0.3)
        if m is not None and not m.error() and not committed:
            live.commit(message=m, asynchronous=False); committed = True
    live.close()
th = threading.Thread(target=keep, daemon=True); th.start()
def committed(group):
    x = ck.Consumer({"bootstrap.servers": B, "group.id": group})
    o = x.committed([ck.TopicPartition("t", 0)], timeout=10)[0].offset
    x.close()
    return o
for _ in range(40):   # the live member joins first (the group's initial delay), then commits
    if committed("live") == 1:
        break
    time.sleep(0.5)
check("both groups' offsets are there at first", committed("gone") == 1 and committed("live") == 1, (committed("gone"), committed("live")))
# 5 s of silence each; the checks run with the retention sweep, every 30 s.
end = time.time() + 90
while time.time() < end and (pid in producers() or committed("gone") >= 0):
    time.sleep(2)
check("the silent producer is forgotten within a sweep of its 5 s", pid not in producers(), producers())
_, e, _ = k.produce(c, "t", 0, k.batch([(b"k", b"v1", [])], producer_id=pid, epoch=ep, base_seq=1), v=9)
# As Kafka since KIP-360: a broker without the producer's state takes its next batch (no UNKNOWN_PRODUCER_ID), and
# knows the producer again from it.
check("its next batch is taken, as Kafka takes it", e == 0, e)
check("and DescribeProducers names it again", pid in producers(), producers())
check("the empty group's offsets are dropped", committed("gone") < 0, committed("gone"))
check("the group with a member keeps its offset past the retention", committed("live") == 1, committed("live"))
stop.set(); th.join(10)
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
