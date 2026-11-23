#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A partition moved between a node's shards without a copy (`socketley <stream> move t/0 --to <broker>`), back and
# forth while an idempotent librdkafka producer writes to it with acks=all: every acknowledged record read back once
# and in order, the partition's directory the same one (its inode) after every move, `partitions` naming the shard
# it went to, and a consumer group's committed offset still there; a move to the shard it is on changing nothing,
# one to a broker no shard has refused.
#
# What each part would catch:
#   * a record acknowledged by the shard letting the partition go and lost, or written twice across the move
#   * a move that copies the log (another directory), or one the topics do not record
#   * a group's offsets lost when the partition (or __consumer_offsets) moves
#   * a move to nowhere taken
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

echo "=== Integration: a partition moved between shards under load ==="
{ python3 -c 'import confluent_kafka' 2>/dev/null && command -v kcat >/dev/null 2>&1; } || { echo "  SKIP: confluent_kafka and kcat are required"; exit 0; }
daemon_isolate streamshardmove
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1680))
PRODUCER=""
trap '[ -n "$PRODUCER" ] && kill "$PRODUCER" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --shards 4 --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "a stream of four shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" $((P + 1)) $((P + 2)) $((P + 3)) $((P + 4)); do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1
shard_of() { "$BIN" s partitions 2>/dev/null | awk '$1 == "t" && $2 == 0 {print $3}'; }
inode() { stat -c %i "$T/d/t-0" 2>/dev/null; }
I0=$(inode); S0=$(shard_of)
[ -n "$I0" ] && [ -n "$S0" ] && ok || bad "t/0 has a directory and a shard" "inode=$I0 shard=$S0"

# A group's offset committed before the moves.
seq 1 100 | timeout 20 kcat -P -b "127.0.0.1:$P" -t t -X acks=all 2>/dev/null
timeout 30 python3 - "$P" <<'PY' >/dev/null 2>&1
import sys, confluent_kafka as ck
c = ck.Consumer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "group.id": "g", "enable.auto.commit": False})
c.commit(offsets=[ck.TopicPartition("t", 0, 100)], asynchronous=False); c.close()
PY

# The producer: 20,000 numbered records, idempotent, acks=all, its acknowledged ones written to a file.
timeout 120 python3 - "$P" "$T/acked" <<'PY' > "$T/producer.out" 2>&1 &
import sys, time, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "enable.idempotence": True, "acks": "all",
                 "linger.ms": 5, "message.timeout.ms": 60000})
acked, errs = [], []
def done(e, m):
    (errs if e else acked).append(int(m.value()) if not e else str(e))
for i in range(20000):
    while True:
        try:
            p.produce("t", str(i).encode(), partition=0, on_delivery=done); break
        except BufferError:
            p.poll(0.05)
    if i % 100 == 0:
        p.poll(0); time.sleep(0.02)
p.flush(60)
open(sys.argv[2], "w").write("\n".join(map(str, acked)) + "\n")
print("acked", len(acked), "errors", len(errs), errs[:3])
PY
PRODUCER=$!
sleep 1
moved=0 same=1 named=1
for to in 2 0 3 1 2 0; do
    [ "$to" = "$(shard_of)" ] && continue
    out=$("$BIN" s move t/0 --to "$to" 2>&1) || { bad "move t/0 --to $to answers ok" "$out"; continue; }
    for _ in $(seq 1 100); do [ "$(shard_of)" = "$to" ] && break; sleep 0.1; done
    [ "$(shard_of)" = "$to" ] && moved=$((moved + 1)) || named=0
    [ "$(inode)" = "$I0" ] || same=0
    sleep 0.5
done
[ "$moved" -ge 5 ] && [ "$named" = 1 ] && ok || bad "t/0 moves between the shards while it is written, \`partitions\` naming each" "$moved moves; at $(shard_of)"
[ "$same" = 1 ] && ok || bad "its directory is the same one (no copy) after every move" "inode $I0, now $(inode)"
wait "$PRODUCER"; PRODUCER=""
grep -q '^acked 20000 errors 0' "$T/producer.out" && ok || bad "the idempotent producer has all 20,000 acknowledged" "$(cat "$T/producer.out")"
timeout 60 kcat -C -b "127.0.0.1:$P" -t t -p 0 -o 100 -e -q -f '%s\n' 2>/dev/null > "$T/log"
python3 - "$T/acked" "$T/log" <<'PY' && ok || bad "every acknowledged record is in the log once, in order" "$(head -c 300 "$T/log.why" 2>/dev/null)"
import sys
acked = [int(x) for x in open(sys.argv[1]).read().split()]
log = [int(x) for x in open(sys.argv[2]).read().split()]
why = []
if len(log) != len(set(log)):
    why.append("duplicates: %d" % (len(log) - len(set(log))))
if log != sorted(log):
    why.append("out of order")
missing = set(acked) - set(log)
if missing:
    why.append("missing %d, e.g. %s" % (len(missing), sorted(missing)[:5]))
open(sys.argv[2] + ".why", "w").write("; ".join(why))
sys.exit(1 if why else 0)
PY
out=$(timeout 30 python3 - "$P" <<'PY' 2>&1
import sys, confluent_kafka as ck
c = ck.Consumer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "group.id": "g"})
print(c.committed([ck.TopicPartition("t", 0)], timeout=10)[0].offset); c.close()
PY
)
[ "$out" = 100 ] && ok || bad "the group's committed offset is still 100 after the moves" "$out"
now=$(shard_of)
# A move to where it is changes nothing, as a reassignment to the replicas a partition has is a no-op in Kafka.
"$BIN" s move t/0 --to "$now" >/dev/null 2>&1
sleep 1
[ "$(shard_of)" = "$now" ] && [ "$(inode)" = "$I0" ] && ! "$BIN" s partitions 2>/dev/null | awk '$1 == "t"' | grep -q reassigning && ok \
    || bad "a move to the shard it is on leaves it there, nothing reassigning" "$("$BIN" s partitions | awk '$1 == "t"')"
out=$("$BIN" s move t/0 --to 77 2>&1); rc=$?
[ $rc != 0 ] && [ "$(shard_of)" = "$now" ] && ok || bad "a move to a broker no shard has is refused" "rc=$rc $out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
