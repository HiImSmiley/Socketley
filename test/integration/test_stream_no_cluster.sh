#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Under --no-cluster a stream of several shards is one broker on one port: every shard answers as broker 0, passes a
# produce, a group's request or an offset question on to the shard that leads or coordinates it, and answers a fetch
# from the leading shard's own files, which it sends by sendfile.
#
# What each part would catch:
#   * a metadata that names a broker per shard, or a per-shard port bound, under --no-cluster
#   * a produce passed on to the leading shard answered a turn's wait (20 ms) later than one led where it came in
#   * a produce, fetch, ListOffsets or DeleteRecords on one connection refused NOT_LEADER for a partition another
#     shard leads, or a group's request refused NOT_COORDINATOR, so a client loops for ever
#   * a fetch waiting at the end of another shard's partition answered at its deadline though a record came
#   * a fetch after the leading shard compacted answered from the file before it, at the new file's positions
#   * ListGroups that gives one shard's groups
#   * the records of another shard's partition sent through memory rather than by sendfile
#   * kcat, kafka-python or confluent-kafka unable to produce, consume, balance a group or come back after a commit
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
. "$HERE/lib_stream.sh"

echo "=== Integration: --no-cluster makes a stream's shards one broker on one port ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamnocluster
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1850))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream nc -p "$P" --shards 4 --no-cluster --anonymous --keys "$T/keys" --fsync never --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "a stream of four shards under --no-cluster is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
ss -ltn 2>/dev/null | grep -q ":$P " && ok || bad "port $P is bound" "$(ss -ltn | grep ":$P")"
own=$(for q in $((P + 1)) $((P + 2)) $((P + 3)) $((P + 4)); do ss -ltn 2>/dev/null | grep -q ":$q " && echo "$q"; done)
[ -z "$own" ] && ok || bad "no shard binds a port of its own" "$own"
grep -q 'no-cluster: its 4 shards answer as one broker' "$SOCKETLEY_DLOG" && ok \
    || bad "the start says what --no-cluster costs" "$(grep -i cluster "$SOCKETLEY_DLOG" | tail -2)"
show=$("$BIN" show nc 2>&1)
python3 -c 'import json,sys; assert json.loads(sys.argv[1]).get("no_cluster") is True' "$show" 2>/dev/null && ok \
    || bad "show and the runtime's state keep no_cluster" "$show"
# The cleaner waits twenty seconds after a segment's newest record, so the reads before it are read before it.
"$BIN" nc topic create comp --partitions 4 --compact --config segment.bytes=16384 --config min.compaction.lag.ms=20000 >/dev/null 2>&1 \
    && ok || bad "a compacted topic of small segments is made" ""

stat_sum() { "$BIN" stats nc 2>/dev/null | awk -F: -v k="$1" '$1 ~ k"$" {s += $2} END {print s + 0}'; }

tally_to_end < <(timeout 240 python3 -u - "$P" "$HERE" "$BIN" "$T/data" 2>&1 <<'PY'
import sys, time, threading, subprocess, glob, os
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); BIN = sys.argv[3]; DATA = sys.argv[4]
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
c = k.Conn(port)
brokers, _ = k.metadata(c, None, 1)
check("the metadata names one broker, 0, at the one port", [(b[0], b[2]) for b in brokers] == [(0, port)], brokers)
res = k.create_topics(c, "spread", 8)
check("a topic of eight partitions is made", res and res[0][1] == 0, res)
leaders = {}
for _ in range(50):
    _, topics = k.metadata(c, ["spread"], 1)
    e, parts = topics.get("spread", (3, []))
    if e == 0 and len(parts) == 8:
        leaders = {p: l for p, _, l in parts}
        break
    time.sleep(0.1)
check("broker 0 leads every partition", sorted(leaders.items()) == [(p, 0) for p in range(8)], leaders)
# One connection lands on one shard, so most of the eight partitions are led by another.
got = [k.produce(c, "spread", p, k.batch([(None, b"p%d" % p, [])]))[1:] for p in range(8)]
check("one connection produces to every partition", got == [(0, 0)] * 8, got)
# A produce another shard leads costs about what one this shard leads does: its answer leaves with the turn that has it.
k.create_topics(c, "lat", 8)
for _ in range(50):
    _, topics = k.metadata(c, ["lat"], 1)
    if topics.get("lat", (3, []))[0] == 0 and len(topics["lat"][1]) == 8:
        break
    time.sleep(0.1)
# The partitions taken in turn, so the machine's other work weighs on each alike; --fsync never keeps the disk's syncs,
# 30 to 45 ms beside a dozen other files, out of a cost of the hop between shards.
ts = {p: [] for p in range(8)}
for i in range(20):
    for p in range(8):
        t0 = time.time()
        k.produce(c, "lat", p, k.batch([(None, b"t%d" % i, [])]))
        ts[p].append(time.time() - t0)
med = {p: sorted(v)[len(v) // 2] for p, v in ts.items()}
spread_ms = (max(med.values()) - min(med.values())) * 1000
bound_ms = max(5.0, min(med.values()) * 1000 / 4)
check("a produce passed on to another shard is answered within 5 ms of one this shard leads",
      spread_ms < bound_ms, {p: round(v * 1000, 2) for p, v in med.items()})
reads = []
for p in range(8):
    err, part = k.fetch(c, "spread", p, 0)
    reads.append((part[1], [r[2] for b in k.read_batches(part[4]) for r in b[2]]))
check("and reads every one back", reads == [(0, [b"p%d" % p]) for p in range(8)], reads)
ends = [k.list_offsets(c, "spread", p, -1)[:2] for p in range(8)]
check("ListOffsets answers every partition's end", ends == [(0, 1)] * 8, ends)
adm = k.Conn(port)
k.sign_in_plain(adm, "ops", "opsadminkey0123456789")
gone = [k.delete_records(adm, "spread", p, 1) for p in range(8)]
check("DeleteRecords takes every partition to offset 1", gone == [(1, 0)] * 8, gone)
outs = [k.fetch(c, "spread", p, 0)[1][1] for p in range(8)]
check("and a fetch below it is OFFSET_OUT_OF_RANGE on each", outs == [1] * 8, outs)

# Groups coordinated by every shard, joined, synced, committed and read back over the one connection.
fine = []
for i in range(8):
    g = "grp%d" % i
    e, node, host, cport = k.find_coordinator(c, g)
    e, gen, proto, leader, mid, members = k.join_group(c, g, "")
    if e == 79:
        e, gen, proto, leader, mid, members = k.join_group(c, g, mid)
    se, _ = k.sync_group(c, g, gen, mid, [(mid, b"a")]) if e == 0 else (e, None)
    he = k.heartbeat(c, g, gen, mid) if e == 0 else e
    ce = k.offset_commit(c, g, gen, mid, "spread", i % 8, 1) if e == 0 else e
    off, fe = k.offset_fetch(c, g, "spread", i % 8)
    fine.append((g, node, cport, e, gen, se, he, ce, off, fe))
check("every group is coordinated at broker 0 and joins, syncs, beats and commits over one connection",
      all(f[1:] == (0, port, 0, 1, 0, 0, 0, 1, 0) for f in fine), fine)

# A fetch waiting at the end of each partition, answered by the record that comes rather than by its deadline.
waits = {}
def wait(p):
    w = k.Conn(port)
    t0 = time.time()
    err, part = k.fetch(w, "spread", p, 1, max_wait=6000)
    waits[p] = (time.time() - t0, [r[2] for b in k.read_batches(part[4]) for r in b[2]])
ts = [threading.Thread(target=wait, args=(p,)) for p in range(8)]
for t in ts:
    t.start()
time.sleep(0.8)
for p in range(8):
    k.produce(c, "spread", p, k.batch([(None, b"late%d" % p, [])]))
for t in ts:
    t.join()
check("a waiting fetch of each partition is answered when its record comes, well before its wait runs out",
      all(waits[p][1] == [b"late%d" % p] and waits[p][0] < 4 for p in range(8)), waits)

# A compacted topic read through other shards before and after their cleaner rewrote the segments under one name.
newest = {}
for p in range(4):
    for rnd in range(30):
        # Nine keys of its own and one written every round, so a sealed segment keeps most of each batch, packed again
        # at other positions in a file of the same name.
        recs = [(b"u%d-%d" % (rnd, i), b"p%d-v%d-%d-" % (p, i, rnd) + b"x" * 100, []) for i in range(9)]
        recs.append((b"k", b"p%d-k-%d-" % (p, rnd) + b"x" * 100, []))
        _, e, base = k.produce(c, "comp", p, k.batch(recs))
        for i, (key, val, _) in enumerate(recs):
            newest[(p, key)] = (base + i, val)
def read_all(p):
    got, off = [], 0
    while True:
        err, part = k.fetch(c, "comp", p, off)
        batches = k.read_batches(part[4])
        if not batches:
            return got
        for b in batches:
            got += b[2]
            off = b[1] + 1
before = [len(read_all(p)) for p in range(4)]
check("each compacted partition reads whole before the cleaner", before == [300] * 4, before)
def runs():
    out = subprocess.run([BIN, "stats", "nc"], capture_output=True, text=True).stdout
    return sum(int(l.split(":")[1]) for l in out.splitlines() if l.split(":")[0].endswith("compaction_runs"))
# Each partition's own cleaner pass, not a sum of runs that one shard's two passes can make.
deadline = time.time() + 120
while time.time() < deadline and (runs() < 4 or any(len(read_all(p)) >= 300 for p in range(4))):
    time.sleep(1)
def why_not():
    st = subprocess.run([BIN, "stats", "nc"], capture_output=True, text=True).stdout
    parts = subprocess.run([BIN, "nc", "partitions"], capture_output=True, text=True).stdout
    segs = {p: sorted(os.path.basename(f) for f in glob.glob(DATA + "/**/comp-%d/*.log" % p, recursive=True)) for p in range(4)}
    return (runs(), [l for l in st.splitlines() if "compaction" in l or "dirty" in l],
            [l for l in parts.splitlines() if l.startswith("comp")], segs)
check("the cleaner ran on every shard", runs() >= 4, why_not())
try:
    after = {p: read_all(p) for p in range(4)}
    ok_after = all(len(after[p]) < 300 for p in range(4)) and all(
        {key: (o, val) for o, key, val, _ in after[p]}.get(key) == want
        for (p, key), want in newest.items())
    detail = {p: len(after[p]) for p in range(4)}
except Exception as ex:
    ok_after, detail = False, repr(ex)
check("after it, each partition reads the compacted file, the newest record of every key at its offset",
      ok_after, detail)
print("end")
PY
)

stream_settled nc
rel=$(stat_sum relayed_requests)
[ "$rel" -gt 0 ] && ok || bad "the shards count what they relayed" "$("$BIN" stats nc 2>&1 | grep relayed)"
[ "$(stat_sum relayed_bytes)" -gt 0 ] && ok || bad "and the record bytes that went across" "$("$BIN" stats nc 2>&1 | grep relayed)"
[ "$(stat_sum copied_bytes)" = 0 ] && [ "$(stat_sum zero_copy_bytes)" -gt 0 ] && ok \
    || bad "every fetched byte, another shard's too, went by sendfile" "$("$BIN" stats nc 2>&1 | grep -E 'copied|zero_copy')"

# ─── the client matrix over the one port ────────────────────────────────────
for c in kc kp ck; do
    "$BIN" nc topic create "$c-g" --partitions 4 >/dev/null 2>&1 || bad "topic $c-g is made" ""
    "$BIN" nc topic create "$c-c" --partitions 1 >/dev/null 2>&1 || bad "topic $c-c is made" ""
done
B="127.0.0.1:$P"

if command -v kcat >/dev/null 2>&1; then
    seq 1 40 | sed 's/^/k&:v&/' | timeout 30 kcat -b "$B" -t kc-g -P -K: 2>"$T/kc.err" \
        && ok || bad "kcat produces keyed records over the one port" "$(cat "$T/kc.err")"
    got=$(for p in 0 1 2 3; do timeout 30 kcat -b "$B" -t kc-g -C -p "$p" -o beginning -e -q 2>>"$T/kc.err"; done | sort -V)
    [ "$got" = "$(seq 1 40 | sed 's/^/v/')" ] && ok || bad "kcat reads all four partitions back" "$got $(cat "$T/kc.err")"
    GX=(-X auto.offset.reset=earliest -X heartbeat.interval.ms=500 -X session.timeout.ms=10000)
    timeout 60 kcat -b "$B" -G kcg "${GX[@]}" kc-g >/dev/null 2>"$T/kcg1.err" &
    G1=$!
    for _ in $(seq 1 200); do grep -q 'assigned:.*\[3\]' "$T/kcg1.err" && break; sleep 0.1; done
    timeout 60 kcat -b "$B" -G kcg "${GX[@]}" kc-g >/dev/null 2>"$T/kcg2.err" &
    G2=$!
    for _ in $(seq 1 300); do
        [ "$(grep -c 'assigned:' "$T/kcg1.err")" -ge 2 ] && grep -q 'assigned:' "$T/kcg2.err" && break
        sleep 0.1
    done
    a1=$(grep 'assigned:' "$T/kcg1.err" | tail -1 | grep -o '\[[0-9]\]' | tr -d '[]' | sort | tr '\n' ' ')
    a2=$(grep 'assigned:' "$T/kcg2.err" | tail -1 | grep -o '\[[0-9]\]' | tr -d '[]' | sort | tr '\n' ' ')
    both=$(printf '%s%s' "$a1" "$a2" | tr ' ' '\n' | grep . | sort | tr '\n' ' ')
    [ "$(wc -w <<<"$a1")" = 2 ] && [ "$(wc -w <<<"$a2")" = 2 ] && [ "$both" = "0 1 2 3 " ] && ok \
        || bad "kcat's two members share the four partitions" "[$a1] [$a2] $(cat "$T/kcg1.err" "$T/kcg2.err" | tail -5)"
    kill "$G1" "$G2" 2>/dev/null; wait "$G1" "$G2" 2>/dev/null
    seq 1 10 | sed 's/^/c/' | timeout 30 kcat -b "$B" -t kc-c -p 0 -P 2>/dev/null
    got=$(timeout 30 kcat -b "$B" -G kcc -X auto.offset.reset=earliest -c 4 -q kc-c 2>"$T/kc.err")
    [ "$got" = $'c1\nc2\nc3\nc4' ] && ok || bad "kcat's group consumer reads the first four" "$got $(cat "$T/kc.err")"
    got=$(timeout 30 kcat -b "$B" -G kcc -X auto.offset.reset=earliest -c 6 -q kc-c 2>"$T/kc.err")
    [ "$got" = "$(seq 5 10 | sed 's/^/c/')" ] && ok || bad "kcat comes back after its commit" "$got $(cat "$T/kc.err")"
else
    echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"
fi

for mod in kafka confluent_kafka; do
    if ! python3 -c "import $mod" 2>/dev/null; then
        echo "  SKIP: python module $mod is not installed ($([ $mod = kafka ] && echo kafka-python || echo confluent-kafka))"
        continue
    fi
    c=$([ $mod = kafka ] && echo kp || echo ck)
    tally_to_end < <(timeout 180 python3 -u - "$mod" "$c" "$P" 2>&1 <<'PY'
import sys, time, threading
mod, c, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
who = "kafka-python" if mod == "kafka" else "confluent-kafka"
want = sorted("v%d" % i for i in range(40))
if mod == "kafka":
    import kafka
    from kafka.admin import KafkaAdminClient
    p = kafka.KafkaProducer(bootstrap_servers=B, acks="all")
    fs = [p.send(c + "-g", key=b"k%d" % i, value=b"v%d" % i) for i in range(40)]
    p.flush(30)
    check(who + " produces keyed records over the one port", all(f.succeeded() for f in fs))
    cons = kafka.KafkaConsumer(c + "-g", bootstrap_servers=B, group_id=c + "r", auto_offset_reset="earliest",
                               consumer_timeout_ms=6000)
    got = sorted(m.value.decode() for m in cons)
    cons.close()
    check(who + " reads every partition back through a group", got == want, got)
    def member():
        return kafka.KafkaConsumer(c + "-g", bootstrap_servers=B, group_id=c + "g", auto_offset_reset="earliest",
                                   heartbeat_interval_ms=500, session_timeout_ms=10000, max_poll_interval_ms=20000)
    assigned = lambda m: sorted(tp.partition for tp in m.assignment())
    poll = lambda m: m.poll(timeout_ms=200)
    def take(n):
        m = kafka.KafkaConsumer(c + "-c", bootstrap_servers=B, group_id=c + "c", auto_offset_reset="earliest",
                                enable_auto_commit=False, max_poll_records=1)
        out, deadline = [], time.time() + 30
        while len(out) < n and time.time() < deadline:
            for recs in m.poll(timeout_ms=500, max_records=1).values():
                out += [r.value.decode() for r in recs]
        m.commit()
        m.close()
        return out
    p.send(c + "-c", value=b"x").get(30)
    for i in range(1, 11):
        p.send(c + "-c", value=b"c%d" % i)
    p.flush(30)
    def groups():
        a = KafkaAdminClient(bootstrap_servers=B)
        out = sorted(g["group_id"] if isinstance(g, dict) else g[0] for g in a.list_groups())
        a.close()
        return out
    def described(ids):
        # One DescribeGroups for all of them, to broker 0, which coordinates each at another shard.
        a = KafkaAdminClient(bootstrap_servers=B)
        d = a.describe_groups(ids, group_coordinator_id=0)
        a.close()
        return {g: (v.get("error_code", 0), v.get("group_state", v.get("state"))) for g, v in d.items()}
else:
    import confluent_kafka as ck
    from confluent_kafka.admin import AdminClient
    p = ck.Producer({"bootstrap.servers": B, "acks": "all", "enable.idempotence": True})
    errs = []
    for i in range(40):
        p.produce(c + "-g", key="k%d" % i, value="v%d" % i, on_delivery=lambda e, m: e and errs.append(e))
    check(who + " produces keyed records idempotently over the one port", p.flush(30) == 0 and not errs, errs)
    cons = ck.Consumer({"bootstrap.servers": B, "group.id": c + "r", "auto.offset.reset": "earliest"})
    cons.subscribe([c + "-g"])
    got, deadline = [], time.time() + 30
    while len(got) < 40 and time.time() < deadline:
        m = cons.poll(0.5)
        if m is not None and not m.error():
            got.append(m.value().decode())
    cons.close()
    check(who + " reads every partition back through a group", sorted(got) == want, sorted(got))
    class member:
        def __init__(self):
            self.parts = []
            self.m = ck.Consumer({"bootstrap.servers": B, "group.id": c + "g", "auto.offset.reset": "earliest",
                                  "heartbeat.interval.ms": 500, "session.timeout.ms": 10000,
                                  "max.poll.interval.ms": 20000})
            self.m.subscribe([c + "-g"], on_assign=lambda _, ps: setattr(self, "parts", sorted(x.partition for x in ps)),
                             on_revoke=lambda _, ps: setattr(self, "parts", []))
        def close(self):
            self.m.close()
    assigned = lambda m: m.parts
    poll = lambda m: m.m.poll(0.2)
    def take(n):
        m = ck.Consumer({"bootstrap.servers": B, "group.id": c + "c", "auto.offset.reset": "earliest",
                         "enable.auto.commit": False})
        m.subscribe([c + "-c"])
        out, deadline = [], time.time() + 30
        while len(out) < n and time.time() < deadline:
            msg = m.poll(0.5)
            if msg is not None and not msg.error():
                out.append(msg.value().decode())
                m.commit(message=msg, asynchronous=False)
        m.close()
        return out
    p.produce(c + "-c", value="x")
    for i in range(1, 11):
        p.produce(c + "-c", value="c%d" % i)
    p.flush(30)
    def groups():
        a = AdminClient({"bootstrap.servers": B})
        res = a.list_consumer_groups().result(timeout=20)
        return sorted(g.group_id for g in res.valid)
    def described(ids):
        a = AdminClient({"bootstrap.servers": B})
        out = {}
        for g, f in a.describe_consumer_groups(ids).items():
            try:
                out[g] = (0, f.result(timeout=20).state.name)
            except Exception as e:
                out[g] = (repr(e), None)
        return out

m1 = member()
deadline = time.time() + 30
while assigned(m1) != [0, 1, 2, 3] and time.time() < deadline:
    poll(m1)
check(who + "'s first member is given all four partitions", assigned(m1) == [0, 1, 2, 3], assigned(m1))
m2 = member()
stop = False
def spin(m):
    while not stop:
        poll(m)
t1, t2 = threading.Thread(target=spin, args=(m1,)), threading.Thread(target=spin, args=(m2,))
t1.start(); t2.start()
deadline = time.time() + 40
while time.time() < deadline and not (len(assigned(m1)) == 2 and len(assigned(m2)) == 2):
    time.sleep(0.1)
a1, a2 = assigned(m1), assigned(m2)
stop = True
t1.join(); t2.join()
check(who + ": after the rebalance each member has two partitions, none twice",
      len(a1) == 2 and len(a2) == 2 and sorted(a1 + a2) == [0, 1, 2, 3], (a1, a2))
m1.close(); m2.close()
first = take(5)
check(who + "'s group consumer reads the first five", first == ["x", "c1", "c2", "c3", "c4"], first)
rest = take(6)
check(who + " comes back after its commit", rest == ["c%d" % i for i in range(5, 11)], rest)
gs = groups()
check(who + " lists the groups of every shard", all(g in gs for g in (c + "r", c + "g", c + "c", "grp0", "grp7")), gs)
ids = [c + "r", c + "c"] + ["grp%d" % i for i in range(8)]
d = described(ids)
check(who + " describes groups of every shard in one request",
      sorted(d) == sorted(ids) and all(e == 0 and st and str(st).lower() not in ("dead", "unknown") for e, st in d.values()), d)
print("end")
PY
)
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
