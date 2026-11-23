#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Three nodes of one cluster (three streams with one --nodes file on loopback): every node's brokers in Metadata with
# their racks, a topic of three replicas made at any node and described alike at all, acks=all records readable from
# each node, one consumer group across nodes, distinct producer ids, the controller's leader killed and another
# leading within seconds with every acknowledged record readable and creates going on, and a node holding another key
# refused.
#
# What each part would catch:
#   * a node that does not know the others' brokers, or gives another's under its own id
#   * nodes of one cluster each giving their own cluster id (librdkafka: "connected to multiple clusters")
#   * a topic made on one node only, or with replicas on one node
#   * a record acknowledged with acks=all and missing after a node dies
#   * a group split by the node its members dialled
#   * producer ids handed out twice across nodes
#   * no new controller leader, or a cluster that refuses creates after losing one node of three
#   * a link from a node with another key taken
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
tally_to_end() {  # tally, and a FAIL when the script did not print its last line "end" (its timeout killed it)
    local ended=0 line
    while IFS= read -r line; do
        [ "$line" = end ] && { ended=1; continue; }
        tally <<<"$line"
    done
    [ "$ended" = 1 ] || bad "the script ran to its end" "it did not finish within its timeout"
}

echo "=== Integration: a stream cluster of three nodes ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streamcluster
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1700))
PA=$B PB=$((B + 10)) PC=$((B + 20))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for q in "$@"; do for _ in $(seq 1 150); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
nodes() {  # <self> [key]
    cat <<EOF
self $1
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5)) rack=r1
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 5)) rack=r2
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5)) rack=r3
voters a b c
key cluster ${2:-the-cluster-secret-0123456789}
EOF
}
for n in a b c; do
    nodes $n > "$T/$n.nodes"
    port=$PA; [ $n = b ] && port=$PB; [ $n = c ] && port=$PC
    "$BIN" create stream $n -p "$port" --anonymous --nodes "$T/$n.nodes" --replicas 3 --fsync always --dir "$T/$n" -s >/dev/null 2>&1 \
        && ok || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
up "$PA" "$PB" "$PC" $((PA + 5)) $((PB + 5)) $((PC + 5))
for _ in $(seq 1 100); do grep -q 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" && ok || bad "a node leads the controller" "$(grep -i controller "$SOCKETLEY_DLOG" | tail -3)"

tally_to_end < <(timeout 200 python3 -u - "$PA" "$PB" "$PC" "$HERE" 2>&1 <<'PY'
import sys, time, uuid
ports = [int(x) for x in sys.argv[1:4]]; sys.path.insert(0, sys.argv[4])
import lib_kafka as k
import confluent_kafka as ck, confluent_kafka.admin as cka
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
admins = {}
def admin(port):
    # Kept: a client collected before its futures are answered cancels them.
    if port not in admins:
        admins[port] = cka.AdminClient({"bootstrap.servers": "127.0.0.1:%d" % port})
    return admins[port]
md = admin(ports[0]).list_topics(timeout=10)
brokers = sorted((b.id, b.port) for b in md.brokers.values())
check("node a's Metadata names every node's broker: 0, 1000, 2000 at their ports", brokers == [(0, ports[0]), (1000, ports[1]), (2000, ports[2])], brokers)
def cluster_id(port):
    # Metadata v2, no topics: its brokers, then the cluster id.
    w = k.W(False); w.count(0)
    r = k.Conn(port).call(3, 2, w.b)
    r.array(lambda: (r.i32(), r.string(), r.i32(), r.string()))
    return r.string()
for _ in range(50):
    ids = [cluster_id(p) for p in ports]
    if len(set(ids)) == 1:
        break
    time.sleep(0.1)
check("every node answers with the one cluster id (one Kafka cluster to its clients, tier and mirrors)", len(set(ids)) == 1 and ids[0], ids)
f = admin(ports[1]).create_topics([cka.NewTopic("orders", 6, 3)])
try:
    f["orders"].result(30); made = True
except Exception as e:
    made = repr(e)
check("a topic of three replicas is made at node b", made is True, made)
time.sleep(2)
for i, port in enumerate(ports):
    t = admin(port).list_topics("orders", timeout=10).topics.get("orders")
    parts = t.partitions if t else {}
    good = len(parts) == 6 and all(sorted(p.replicas) and len({r // 1000 for r in p.replicas}) == 3 and sorted(p.isrs) == sorted(p.replicas) for p in parts.values())
    check("node %s describes orders: 6 partitions, each with a replica on every node, all in sync" % "abc"[i], good,
          {p.id: (p.leader, p.replicas, p.isrs) for p in parts.values()})
p = ck.Producer({"bootstrap.servers": "127.0.0.1:%d" % ports[2], "acks": "all", "enable.idempotence": True, "linger.ms": 5})
acked = []
for i in range(3000):
    p.produce("orders", b"r%d" % i, key=b"k%d" % (i % 50), on_delivery=lambda e, m: acked.append(m.value()) if e is None else None)
    p.poll(0)
p.flush(60)
check("3000 records are acknowledged with acks=all", len(acked) == 3000, len(acked))
def read_all(port, want, secs=40):
    c = ck.Consumer({"bootstrap.servers": "127.0.0.1:%d" % port, "group.id": "r-" + uuid.uuid4().hex, "auto.offset.reset": "earliest"})
    c.subscribe(["orders"])
    got, end = set(), time.time() + secs
    while len(got) < want and time.time() < end:
        m = c.poll(0.5)
        if m is not None and not m.error():
            got.add(m.value())
    c.close()
    return got
for i, port in enumerate(ports):
    got = read_all(port, 3000)
    check("a consumer bootstrapped at node %s reads every acknowledged record" % "abc"[i], got == set(acked), len(got))
# One group, members bootstrapped at different nodes.
cons = [ck.Consumer({"bootstrap.servers": "127.0.0.1:%d" % port, "group.id": "across", "auto.offset.reset": "earliest"}) for port in ports]
for c in cons:
    c.subscribe(["orders"])
end = time.time() + 40
while time.time() < end:
    for c in cons:
        c.poll(0.2)
    a = [sorted(tp.partition for tp in c.assignment()) for c in cons]
    if sum(len(x) for x in a) == 6 and all(a):
        break
flat = sorted(x for s in a for x in s)
check("three members dialling three nodes form one group: disjoint partitions covering all six", flat == list(range(6)) and all(a), a)
for c in cons:
    c.close()
# Producer ids from every broker, distinct.
ids, errs = [], {}
for port in ports:
    c = k.Conn(port)
    got, tries = 0, 0
    # COORDINATOR_LOAD_IN_PROGRESS (14) while a node waits for its next block of ids: asked again, as clients do.
    while got < 200 and tries < 2000:
        tries += 1
        e, pid, ep = k.init_producer_id(c)
        if e == 0:
            ids.append(pid); got += 1
        else:
            errs[e] = errs.get(e, 0) + 1
            time.sleep(0.05)
check("600 InitProducerId over three nodes give 600 distinct ids", len(ids) == 600 and len(set(ids)) == 600, (len(ids), len(set(ids)), errs))
print("end")
PY
)

# The controller's leader killed: another node leads, acknowledged records stay readable, creates go on.
leader=$(grep -o 'stream [a-c][^:]*: controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" | tail -1 | sed "s/stream \([a-c]\).*/\1/")
[ -n "$leader" ] || leader=a
pids=$("$BIN" stats "$leader" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
"$BIN" stop "$leader" >/dev/null 2>&1 &
STOPPER=$!
for p in $pids; do kill -9 "$p" 2>/dev/null; done
wait "$STOPPER"
alive=$(for n in a b c; do [ $n != "$leader" ] && echo $n; done | head -1)
aport=$PA; [ "$alive" = b ] && aport=$PB; [ "$alive" = c ] && aport=$PC
tally_to_end < <(timeout 120 python3 -u - "$aport" 2>&1 <<'PY'
import sys, time, uuid
import confluent_kafka as ck, confluent_kafka.admin as cka
port = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
a = cka.AdminClient({"bootstrap.servers": "127.0.0.1:%d" % port})
made, end = None, time.time() + 60  # a is kept for the whole loop
while time.time() < end:
    f = a.create_topics([cka.NewTopic("after-loss", 3, 2)])
    try:
        f["after-loss"].result(10); made = True; break
    except Exception as e:
        made = repr(e); time.sleep(1)
check("with the controller's leader gone, a topic is made within 60 s", made is True, made)
c = ck.Consumer({"bootstrap.servers": "127.0.0.1:%d" % port, "group.id": "r-" + uuid.uuid4().hex, "auto.offset.reset": "earliest"})
c.subscribe(["orders"])
got, end = set(), time.time() + 60
while len(got) < 3000 and time.time() < end:
    m = c.poll(0.5)
    if m is not None and not m.error():
        got.add(m.value())
c.close()
check("every acknowledged record is readable from the nodes left", got == {b"r%d" % i for i in range(3000)}, len(got))
print("end")
PY
)
echo "  (after the loss: $("$BIN" "$alive" nodes 2>&1 | tr '\n' ';'))"
for _ in $(seq 1 100); do [ "$(grep -c 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG")" -ge 2 ] && break; sleep 0.1; done
[ "$(grep -c 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG")" -ge 2 ] && ok || bad "another node leads the controller" "$(grep -i 'controller term' "$SOCKETLEY_DLOG" | tail -3)"

# The stopped node back with another key in its file: the others refuse its links and say which node it claimed to be.
sed -i 's/^key cluster .*/key cluster not-the-cluster-secret-at-all/' "$T/$leader.nodes"
"$BIN" start "$leader" >/dev/null 2>&1
for _ in $(seq 1 150); do grep -q "said it is node $leader and its greeting does not hold the cluster's key; refused" "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q "said it is node $leader and its greeting does not hold the cluster's key; refused" "$SOCKETLEY_DLOG" && ok \
    || bad "a node with another key is refused, named in the log" "$(grep -i 'greeting\|refused' "$SOCKETLEY_DLOG" | tail -3)"
grep -q 'not-the-cluster-secret' "$SOCKETLEY_DLOG" && bad "and no key is ever in the log" "it is" || ok
# Its key put right: it rejoins and reads every acknowledged record as a replica again.
"$BIN" stop "$leader" >/dev/null 2>&1
sed -i 's/^key cluster .*/key cluster the-cluster-secret-0123456789/' "$T/$leader.nodes"
"$BIN" start "$leader" >/dev/null 2>&1

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
