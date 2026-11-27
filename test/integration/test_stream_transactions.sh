#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Transactions (KIP-98, KIP-447): librdkafka's transactional producer commits and aborts, read_committed consumers see
# only what was committed and only after EndTxn while read_uncommitted sees all, a zombie is fenced by a new
# InitProducerId, sendOffsetsToTransaction moves a group's offsets with the commit and not with an abort, the LSO is
# held by an open transaction, a kill -9 of the stream mid-transaction leaves nothing hanging, and kafka-transactions.sh
# lists and describes what is there -- on one shard and on three.
#
# What each part would catch:
#   * an aborted record shown to read_committed, a committed one hidden, or one shown before its marker
#   * a zombie producer's write taken after it was fenced
#   * offsets committed in an aborted transaction applied
#   * a transaction's offsets not yet marked given to read_committed as none (UNSTABLE_OFFSET_COMMIT not said)
#   * ListOffsets latest past an open transaction for read_committed (the LSO not held)
#   * a transaction coordinator that forgets a prepared transaction across a restart (hanging transactions)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's transactions ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streamtxn
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1970))
P3=$((SL_PORT_BASE + 1980))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
"$BIN" create stream s -p "$P" --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream s3 -p "$P3" --shards 3 --anonymous --dir "$T/d3" -s >/dev/null 2>&1 && ok || bad "a stream of three shards is made" ""
up "$P" "$P3" $((P3 + 1)) $((P3 + 2)) $((P3 + 3))
for rt in s s3; do
    "$BIN" $rt topic create in --partitions 3 >/dev/null 2>&1
    "$BIN" $rt topic create out --partitions 3 >/dev/null 2>&1
done

txn() {
    timeout 180 python3 - "$1" "$2" "$HERE" 2>&1 <<'PY'
import sys, time, uuid
import confluent_kafka as ck
port, tag = int(sys.argv[1]), sys.argv[2]; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + tag + ": " + name + ("" if cond else " -- " + str(detail)[:300]))
def consume(iso, topic="out", want=None, secs=8, group=None):
    c = ck.Consumer({"bootstrap.servers": B, "group.id": group or "r-" + uuid.uuid4().hex, "auto.offset.reset": "earliest",
                     "isolation.level": iso, "enable.auto.commit": False})
    c.subscribe([topic])
    got, end = [], time.time() + secs
    while time.time() < end and (want is None or len(got) < want):
        m = c.poll(0.3)
        if m is not None and not m.error():
            got.append(m.value())
    c.close()
    return got
def producer(tid):
    p = ck.Producer({"bootstrap.servers": B, "transactional.id": tid, "transaction.timeout.ms": 60000})
    p.init_transactions(30)
    return p

p = producer("tx-" + tag)
p.begin_transaction()
for i in range(10):
    p.produce("out", b"committed-%d" % i, partition=i % 3)
p.flush(10)
check("before the commit, read_committed sees none of it", consume("read_committed", secs=3) == [])
check("and read_uncommitted sees all ten", len(consume("read_uncommitted", want=10)) == 10)
p.commit_transaction(30)
got = consume("read_committed", want=10)
check("after the commit read_committed sees all ten", sorted(got) == sorted(b"committed-%d" % i for i in range(10)), got)

p.begin_transaction()
for i in range(5):
    p.produce("out", b"aborted-%d" % i, partition=i % 3)
p.flush(10)
p.abort_transaction(30)
got = consume("read_committed", want=20, secs=5)
check("an abort's records stay hidden from read_committed", not any(v.startswith(b"aborted") for v in got) and len(got) == 10, got)
check("and read_uncommitted sees them", sum(v.startswith(b"aborted") for v in consume("read_uncommitted", want=15)) == 5)

# The LSO: an open transaction holds read_committed's end where it began (asked of the shard leading out/0).
def leading(topic, part):
    for q in (port, port + 1, port + 2, port + 3):
        try:
            cc = k.Conn(q)
            if k.fetch(cc, topic, part, 0)[1][1] == 0:
                return cc
        except Exception:
            pass
    return k.Conn(port)
c = leading("out", 0)
p.begin_transaction()
p.produce("out", b"open", partition=0)
p.flush(10)
w = k.W(); w.i32(-1).i8(1).count(1).string("out").count(1).i32(0).i64(-1)
r = c.call(2, 2, w.b); r.i32(); r.i32(); r.string(); r.i32(); r.i32(); e = r.i16(); r.i64(); lso = r.i64()
w = k.W(); w.i32(-1).i8(0).count(1).string("out").count(1).i32(0).i64(-1)
r = c.call(2, 2, w.b); r.i32(); r.i32(); r.string(); r.i32(); r.i32(); e2 = r.i16(); r.i64(); hw = r.i64()
check("ListOffsets latest for read_committed stops at the open transaction (LSO < HW)", e == 0 and e2 == 0 and lso == hw - 1, (lso, hw))
p.commit_transaction(30)

# A zombie: a second producer of the same id fences the first.
z = producer("zombie-" + tag)
z.begin_transaction()
z.produce("out", b"zombie-1", partition=1)
z.flush(10)
n = producer("zombie-" + tag)
fenced = False
try:
    z.produce("out", b"zombie-2", partition=1)
    z.flush(10)
    z.commit_transaction(10)
except ck.KafkaException as ex:
    fenced = ex.args[0].code() in (ck.KafkaError._FENCED, ck.KafkaError.PRODUCER_FENCED, ck.KafkaError.INVALID_PRODUCER_EPOCH) or ex.args[0].fatal()
check("the old producer is fenced once a new one of its id initialises", fenced)
n.begin_transaction(); n.produce("out", b"after-fence", partition=1); n.commit_transaction(30)
got = consume("read_committed", want=100, secs=5)
check("the zombie's records are not committed, the new producer's are", b"zombie-1" not in got and b"zombie-2" not in got and b"after-fence" in got, got[-5:])

# consume-transform-produce: offsets committed with the transaction, and not with an abort.
pin = ck.Producer({"bootstrap.servers": B})
for i in range(6):
    pin.produce("in", b"in-%d" % i, partition=i % 3)
pin.flush(10)
g = "ctp-" + tag
cons = ck.Consumer({"bootstrap.servers": B, "group.id": g, "auto.offset.reset": "earliest", "enable.auto.commit": False,
                    "isolation.level": "read_committed"})
cons.subscribe(["in"])
msgs, end = [], time.time() + 20
while len(msgs) < 6 and time.time() < end:
    m = cons.poll(0.5)
    if m is not None and not m.error():
        msgs.append(m)
t = producer("ctp-" + tag)
t.begin_transaction()
for m in msgs[:3]:
    t.produce("out", b"T" + m.value(), partition=m.partition())
t.send_offsets_to_transaction(cons.position(cons.assignment()), cons.consumer_group_metadata())
t.abort_transaction(30)
committed = cons.committed(cons.assignment(), 10)
check("an aborted transaction's offsets are not the group's", all(tp.offset < 0 for tp in committed), [(tp.partition, tp.offset) for tp in committed])
t.begin_transaction()
for m in msgs:
    t.produce("out", b"T" + m.value(), partition=m.partition())
t.send_offsets_to_transaction(cons.position(cons.assignment()), cons.consumer_group_metadata())
# Held for the open transaction, the offsets are unstable to a read_committed client (librdkafka asks RequireStable):
# it is told so and asks again until its time is up, where an answer of no offset would have it start from the
# beginning (before, -1001 came back at once; after the EndTxn's answer, until the marker was written, as well).
peek = ck.Consumer({"bootstrap.servers": B, "group.id": g, "isolation.level": "read_committed"})
try:
    seen = [(tp.partition, tp.offset) for tp in peek.committed(cons.assignment(), 3)]
except ck.KafkaException as ex:
    seen = ex.args[0].name()
peek.close()
check("an open transaction's offsets are unstable to a read_committed client, not none", seen == "_TIMED_OUT", seen)
t.commit_transaction(30)
committed = cons.committed(cons.assignment(), 10)
check("a committed transaction's offsets are the group's", sum(max(tp.offset, 0) for tp in committed) == 6, [(tp.partition, tp.offset) for tp in committed])
cons.close()
got = consume("read_committed", want=200, secs=5)
check("each transformed record once", sorted(v for v in got if v.startswith(b"Tin")) == sorted(b"Tin-%d" % i for i in range(6)), got[-8:])

# Left open, for the restart below to find.
o = producer("left-open-" + tag)
o.begin_transaction()
o.produce("out", b"left-open", partition=2)
o.flush(10)
print("open " + tag)
PY
}
tally < <(txn "$P" one)
tally < <(txn "$P3" three)

if [ -x "$KAFKA_HOME/bin/kafka-transactions.sh" ] && command -v java >/dev/null 2>&1; then
    out=$("$KAFKA_HOME/bin/kafka-transactions.sh" --bootstrap-server "127.0.0.1:$P" list 2>&1)
    grep -q 'tx-one' <<<"$out" && grep -q 'left-open-one' <<<"$out" && ok || bad "kafka-transactions list names the ids" "$out"
    out=$("$KAFKA_HOME/bin/kafka-transactions.sh" --bootstrap-server "127.0.0.1:$P" describe --transactional-id left-open-one 2>&1)
    grep -q 'Ongoing' <<<"$out" && ok || bad "describe shows the open one Ongoing" "$out"
    out=$("$KAFKA_HOME/bin/kafka-transactions.sh" --bootstrap-server "127.0.0.1:$P" describe-producers --topic out --partition 2 2>&1)
    grep -qE '[0-9]+' <<<"$out" && ok || bad "describe-producers lists out/2's producers" "$out"
fi

# kill -9 with a transaction open: after the restart it is aborted by its timeout or by the next InitProducerId,
# nothing hangs, and read_committed reads on past it.
pids=$("$BIN" stats s 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
for p in $pids; do kill -9 "$p" 2>/dev/null; done
for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$P " || break; sleep 0.1; done
up "$P" || { "$BIN" start s >/dev/null 2>&1; up "$P"; }
tally_to_end < <(timeout 120 python3 -u - "$P" 2>&1 <<'PY'
import sys, time, uuid
import confluent_kafka as ck
B = "127.0.0.1:%s" % sys.argv[1]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
p = ck.Producer({"bootstrap.servers": B, "transactional.id": "left-open-one"})
p.init_transactions(60)
p.begin_transaction(); p.produce("out", b"after-restart", partition=2); p.commit_transaction(30)
c = ck.Consumer({"bootstrap.servers": B, "group.id": "r-" + uuid.uuid4().hex, "auto.offset.reset": "earliest", "isolation.level": "read_committed"})
c.subscribe(["out"])
got, end = [], time.time() + 15
while time.time() < end and (b"after-restart" not in got or sum(v.startswith(b"committed-") for v in got) < 10):
    m = c.poll(0.3)
    if m is not None and not m.error():
        got.append(m.value())
c.close()
check("after a kill -9 the open transaction is aborted by the next InitProducerId and read_committed reads past it",
      b"after-restart" in got and b"left-open" not in got, got[-4:])
check("the committed records are all still there", sum(v.startswith(b"committed-") for v in got) == 10, len(got))
print("end")
PY
)
if [ -x "$KAFKA_HOME/bin/kafka-transactions.sh" ] && command -v java >/dev/null 2>&1; then
    out=$("$KAFKA_HOME/bin/kafka-transactions.sh" --bootstrap-server "127.0.0.1:$P" find-hanging --broker-id 0 2>&1)
    ! grep -qE '^[a-z].*[0-9]+ +[0-9]+' <<<"$(sed 1d <<<"$out")" && ok || bad "find-hanging finds nothing hanging" "$out"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
