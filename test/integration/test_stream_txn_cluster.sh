#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: quiet -- times commits, produces and offset commits against 200 ms, which a loaded machine stretches
# Transactions in a cluster, as librdkafka runs them: three nodes (stream runtimes of this daemon on loopback, one
# shard each), twelve transactional ids, so their coordinators lie on every node, each committing to six partitions
# led across the nodes; one more transaction aborted. A read_committed consumer then reads every committed record
# and none of the aborted one.
#
# What each part would catch:
#   * FindCoordinator naming one broker and that broker taking another for the id's coordinator (NOT_COORDINATOR
#     to InitProducerId for good: two hashes of the id, seen by the Jepsen queue workload with --txn)
#   * a marker not written on a partition another node leads, so its last stable offset never moves and a
#     read_committed reader gets nothing past the transaction
#   * an aborted transaction's records given to a read_committed reader
#   * a transaction past its timeout never aborted by its coordinator
#   * an EndTxn or an offset commit answered only after the internal topic's followers' fetch max wait (a second),
#     its append not waking them; an acks=all produce answered only after the follower's next fetch came back (500
#     ms), its synced end held back for it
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

echo "=== Integration: transactions across a cluster's nodes ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python3 with confluent_kafka is required"; exit 0; }
daemon_isolate streamtxncluster
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1653))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster txnclustertestsecrettxnclustertest01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "r$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" ra nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" ra topic create t --partitions 6 >/dev/null 2>&1 || bad "a topic of six partitions" ""
# A node leads once it has caught up with the controller (its first heartbeat's answer), a second or two after start.
lead_nodes() { for n in ra rb rc; do "$BIN" "$n" partitions 2>/dev/null | awk -F'\t' '$1=="t" && $8=="leader" {print $9}'; done | sort -u | wc -l; }
for _ in $(seq 1 120); do [ "$(lead_nodes)" = 3 ] && break; sleep 0.25; done
leaders=$(lead_nodes)
[ "$leaders" = 3 ] && ok || bad "its partitions are led on all three nodes" "$leaders leaders"

p0=$((PASS + FAIL))
tally_to_end < <(timeout 330 python3 -u - "$CA,$CB,$CC" 2>&1 <<'PY'
import sys, time
from confluent_kafka import Producer, Consumer, TopicPartition
bs = ",".join("127.0.0.1:" + p for p in sys.argv[1].split(","))
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)
def producer(tid, wait):
    deadline = time.time() + wait
    while True:
        p = Producer({"bootstrap.servers": bs, "transactional.id": tid, "log_level": 3})
        try:
            p.init_transactions(20)
            return p, None
        except Exception as e:
            if time.time() > deadline:
                return None, e

committed, failures = set(), []
for i in range(12):
    tid = "tx-%d" % i
    # The first waits for __transaction_state to be made and placed; an id refused for good after that is a defect.
    p, e = producer(tid, 60 if i == 0 else 15)
    if p is None:
        failures.append((tid, "init", str(e)))
        continue
    try:
        p.begin_transaction()
        for part in range(6):
            v = b"%s-%d" % (tid.encode(), part)
            p.produce("t", value=v, partition=part)
        p.commit_transaction(30)
        committed.update(b"%s-%d" % (tid.encode(), part) for part in range(6))
    except Exception as e:
        failures.append((tid, "commit", str(e)))
check("twelve transactional ids, their coordinators on every node, each commits", not failures, failures)

# An end answered once __transaction_state's replicas have it, which they fetch at once, not after their fetch's
# max wait (a second each before): five commits of one producer, the median under half of that, which a disk the rest
# of a parallel suite syncs on leaves room for (a median of 205 ms seen there).
p, e = producer("tx-timed", 15)
took = []
if p is not None:
    for n in range(5):
        p.begin_transaction()
        p.produce("t", value=b"timed-%d" % n, partition=n % 6)
        p.flush(10)
        a = time.time()
        p.commit_transaction(30)
        took.append(time.time() - a)
        committed.add(b"timed-%d" % n)
took.sort()
check("a commit is answered within 500 ms (median of five)", len(took) == 5 and took[2] < 0.5,
      ["%.0f ms" % (x * 1000) for x in took])

# A plain acks=all produce: answered once both followers have the records on their disks (--fsync always), which
# they tell the leader as soon as they are there, not with the fetch after (its max wait, 500 ms each before).
ap = Producer({"bootstrap.servers": bs, "acks": "all", "linger.ms": 0, "log_level": 3})
ap.produce("t", b"warm", partition=1); ap.flush(10)
took = []
for n in range(5):
    a = time.time(); ap.produce("t", b"acked-%d" % n, partition=n % 6); ap.flush(10); took.append(time.time() - a)
    committed.add(b"acked-%d" % n)
committed.add(b"warm")
took.sort()
check("an acks=all produce is answered within 200 ms (median of five)", took[2] < 0.2, ["%.0f ms" % (x * 1000) for x in took])
print("  (acks=all produce: %s)" % " ".join("%.0f" % (x * 1000) for x in took), flush=True)

p, e = producer("tx-abort", 15)
aborted = set()
if p is not None:
    p.begin_transaction()
    for part in range(6):
        p.produce("t", value=b"aborted-%d" % part, partition=part)
        aborted.add(b"aborted-%d" % part)
    p.flush(30)
    p.abort_transaction(30)
check("a transaction is aborted", p is not None and aborted, e)

# A transaction left open past its timeout (1 s) is aborted by its coordinator, which looks every ten seconds as
# Kafka's does: after thirteen its commit is refused and its records are never read committed.
stale = set()
sp = Producer({"bootstrap.servers": bs, "transactional.id": "tx-stale", "transaction.timeout.ms": 1000, "log_level": 0})
try:
    sp.init_transactions(30)
    sp.begin_transaction()
    for part in range(6):
        sp.produce("t", value=b"stale-%d" % part, partition=part)
        stale.add(b"stale-%d" % part)
    sp.flush(10)
    time.sleep(13)
    sp.commit_transaction(10)
    stale_committed = True
except Exception as e:
    stale_committed = False
check("a transaction open past its timeout is aborted by its coordinator", stale and not stale_committed, "it committed")

c = Consumer({"bootstrap.servers": bs, "group.id": "g-rc", "isolation.level": "read_committed",
              "auto.offset.reset": "earliest", "enable.auto.commit": False, "log_level": 3})
c.assign([TopicPartition("t", i, 0) for i in range(6)])
got = set()
# A consumer's offset commit in a cluster, answered once __consumer_offsets' replicas have it: as quickly.
# Each beside an acks=all produce, the same syncs on the same disks: a machine whose disk the rest of its work slows
# allows twice that produce's median, the follower's max wait it guards against still well past it.
c.commit(offsets=[TopicPartition("t", 0, 1)], asynchronous=False)
took, ref = [], []
for n in range(5):
    a = time.time(); ap.produce("t", b"ref-%d" % n, partition=n % 6); ap.flush(10); ref.append(time.time() - a)
    committed.add(b"ref-%d" % n)
    a = time.time()
    c.commit(offsets=[TopicPartition("t", 0, 2 + n)], asynchronous=False)
    took.append(time.time() - a)
took.sort(); ref.sort()
check("an offset commit is answered within 200 ms, or twice an acks=all produce beside it (median of five)",
      took[2] < max(0.2, 2 * ref[2]), ["%.0f ms" % (x * 1000) for x in took] + ["produce %.0f ms" % (ref[2] * 1000)])
print("  (offset commit: %s; produce beside: %s)" % (" ".join("%.0f" % (x * 1000) for x in took),
                                                     " ".join("%.0f" % (x * 1000) for x in ref)), flush=True)
deadline = time.time() + 30
while time.time() < deadline and not committed <= got:
    m = c.poll(0.5)
    if m is not None and not m.error():
        got.add(m.value())
# A little longer, for an aborted record that would come after the last committed one.
end = time.time() + 2
while time.time() < end:
    m = c.poll(0.2)
    if m is not None and not m.error():
        got.add(m.value())
c.close()
check("read_committed reads every committed record", committed and committed <= got, sorted(committed - got)[:12])
check("and none of the aborted transaction", not (got & aborted), sorted(got & aborted))
check("nor of the one aborted past its timeout", not (got & stale), sorted(got & stale))
print("end")
PY
)
# A script killed by its timeout prints nothing more: every check it did not reach is counted as failed.
[ $((PASS + FAIL - p0)) -ge 9 ] || bad "the Python checks all ran" "$((PASS + FAIL - p0)) of 9"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
