#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Fetch sessions (KIP-227): a full fetch opens one, an incremental one names only what changed, partitions are added
# and forgotten, a wrong epoch and an unknown id are refused with Kafka's codes, a session is closed and evicted past
# 1000 a shard -- spoken in raw Fetch v11 with every answer read; then librdkafka consuming over incremental fetches
# while partitions are added, on one shard and on three.
#
# What each part would catch:
#   * an incremental answer that repeats partitions with nothing new (the point of sessions), or drops one that has
#   * an epoch not advanced, or a wrong one taken (INVALID_FETCH_SESSION_EPOCH, 71), an unknown id (70) served
#   * forgotten partitions still answered, added ones not
#   * sessions without bound (more than 1000 a shard kept), or a closed one still answered
#   * a consumer losing records when its session's partitions change under it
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

echo "=== Integration: fetch sessions (KIP-227) ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamfetchsess
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1910))
P3=$((SL_PORT_BASE + 1920))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream s3 -p "$P3" --shards 3 --anonymous --dir "$T/d3" -s >/dev/null 2>&1 && ok || bad "a stream of three shards is made" ""
for q in "$P" "$P3" $((P3 + 3)); do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create t --partitions 2 >/dev/null 2>&1

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
c = k.Conn(port)
def fetch(sid, epoch, parts=(), forget=(), topic="t"):
    """Fetch v11: parts [(partition, offset)], forget [partition]; -> (error, session_id, {partition: (err, hw, n records)})"""
    w = k.W()
    w.i32(-1).i32(0).i32(1).i32(1 << 20).i8(0).i32(sid).i32(epoch)
    if parts:
        w.count(1).string(topic).count(len(parts))
        for p, off in parts:
            w.i32(p).i32(-1).i64(off).i64(-1).i32(1 << 20)
    else:
        w.count(0)
    if forget:
        w.count(1).string(topic).count(len(forget))
        for p in forget:
            w.i32(p)
    else:
        w.count(0)
    w.string("")
    r = c.call(1, 11, w.b)
    r.i32()
    err, sid = r.i16(), r.i32()
    out = {}
    for _ in range(r.i32()):
        r.string()
        for _ in range(r.i32()):
            idx, e, hw = r.i32(), r.i16(), r.i64()
            r.i64(); r.i64()
            r.array(lambda: (r.i64(), r.i64()))
            r.i32()
            recs = r.bytes_() or b""
            out[idx] = (e, hw, sum(len(b[2]) for b in k.read_batches(recs)))
    return err, sid, out
def produce(p, v):
    return k.produce(c, "t", p, k.batch([(None, v, [])]))[1]

err, sid, parts = fetch(0, -1, [(0, 0), (1, 0)])
check("a sessionless fetch (id 0, epoch -1) has session id 0", err == 0 and sid == 0 and sorted(parts) == [0, 1], (err, sid, parts))
err, sid, parts = fetch(0, 0, [(0, 0), (1, 0)])
check("a full fetch at epoch 0 opens a session, every partition answered", err == 0 and sid != 0 and sorted(parts) == [0, 1], (err, sid, parts))
S = sid
err, sid, parts = fetch(S, 1)
check("an incremental fetch with nothing new answers no partition", err == 0 and sid == S and parts == {}, (err, sid, parts))
produce(0, b"a"); produce(0, b"b")
err, sid, parts = fetch(S, 2)
check("records on partition 0: only it is answered, with them", err == 0 and sorted(parts) == [0] and parts[0][2] == 2 and parts[0][1] == 2, parts)
err, sid, parts = fetch(S, 3, [(0, 2)])
check("the offset moved past them: nothing new", err == 0 and parts == {}, parts)
err, sid, parts = fetch(S, 3)
check("the same epoch twice is INVALID_FETCH_SESSION_EPOCH (71)", err == 71, (err, parts))
err, sid, parts = fetch(S, 9)
check("an epoch ahead is 71", err == 71, err)
err, sid, parts = fetch(123456789, 1)
check("an unknown session is FETCH_SESSION_ID_NOT_FOUND (70)", err == 70, err)
produce(1, b"c")
err, sid, parts = fetch(S, 4, forget=[1])
check("a forgotten partition is not answered though it has a record", err == 0 and 1 not in parts, parts)
err, sid, parts = fetch(S, 5, [(1, 0)])
check("added again it is answered with its record", err == 0 and sorted(parts) == [1] and parts[1][2] == 1, parts)
produce(1, b"d")
err, sid, parts = fetch(S, 6)
check("a high watermark moved is answered", err == 0 and 1 in parts and parts[1][1] == 2, parts)
err, sid, parts = fetch(S, -1, [(0, 0)])
check("epoch -1 closes the session and is answered sessionless", err == 0 and sid == 0 and 0 in parts, (err, sid, parts))
err, sid, parts = fetch(S, 7)
check("the closed session is gone (70)", err == 70, err)
err, S2, parts = fetch(0, 0, [(0, 0)])
err, S3, parts = fetch(S2, 0, [(1, 0)])
check("id X at epoch 0 replaces X with a new full session", err == 0 and S3 not in (0, S2) and sorted(parts) == [1], (err, S2, S3, parts))
err, _, _ = fetch(S2, 1)
check("and X is gone", err == 70, err)
first = fetch(0, 0, [(0, 0)])[1]
ids = [fetch(0, 0, [(0, 0)])[1] for _ in range(1000)]
check("a thousand more sessions open", all(ids) and len(set(ids)) == 1000, len(set(ids)))
err, _, _ = fetch(first, 1)
check("the 1001st evicted the least recently used", err == 70, err)
err, _, _ = fetch(ids[-1], 1)
check("and the newest still answers", err == 0, err)
print("end")
PY
)

# librdkafka over sessions while partitions are added under it, on one shard and on three.
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    for rt in s s3; do
        port=$P; [ $rt = s3 ] && port=$P3
        "$BIN" $rt topic create grow --partitions 2 >/dev/null 2>&1
        tally_to_end < <(timeout 120 python3 -u - "$port" "$BIN" "$rt" 2>&1 <<'PY'
import subprocess, sys, time
import confluent_kafka as ck
port, binp, rt = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
conf = {"bootstrap.servers": "127.0.0.1:%d" % port}
p = ck.Producer(dict(conf, **{"topic.metadata.refresh.interval.ms": 500}))
c = ck.Consumer(dict(conf, **{"group.id": "g-" + rt, "auto.offset.reset": "earliest", "topic.metadata.refresh.interval.ms": 1000}))
c.subscribe(["grow"])
want, got = set(), []
for phase in range(3):
    if phase == 1:
        subprocess.run([binp, rt, "topic", "alter", "grow", "--partitions", "6"], capture_output=True)
        time.sleep(3)
    parts = 2 if phase == 0 else 6
    for i in range(300):
        v = b"%d-%d" % (phase, i)
        # Until the producer's metadata has the new partitions it refuses them; it asks again every half second.
        for _ in range(100):
            try:
                p.produce("grow", v, partition=i % parts)
                break
            except ck.KafkaException:
                p.poll(0.1)
        want.add(v)
    p.flush(30)
    deadline = time.time() + 30
    while len(set(got) & want) < len(want) and time.time() < deadline:
        m = c.poll(0.5)
        if m is not None and not m.error():
            got.append(m.value())
c.close()
check("%s: librdkafka reads every record over its sessions while partitions grow 2 -> 6" % rt,
      set(got) == want and len(got) == len(want), (len(want), len(set(got)), len(got)))
print("end")
PY
)
    done
    s=$("$BIN" stats s 2>/dev/null | awk -F: '$1=="fetch_sessions" {print $2}')
    [ -n "$s" ] && ok || bad "stats counts the fetch sessions" "$("$BIN" stats s | grep -i session)"
else
    echo "  SKIP: librdkafka over fetch sessions -- python module confluent_kafka is not installed"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
