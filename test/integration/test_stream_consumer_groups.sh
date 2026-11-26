#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# KIP-848's consumer groups (ConsumerGroupHeartbeat, ConsumerGroupDescribe): the coordinator assigns the partitions
# with its own assignors, a partition reaches its new member only once the one before gave it up, and every heartbeat
# is answered at once -- with each shard a broker, and under --no-cluster where every shard answers as broker 0.
#
# What each part would catch:
#   * ApiVersions without ConsumerGroupHeartbeat, so librdkafka with group.protocol=consumer never joins
#   * a partition handed to a second member while the first still holds it, or never handed over at all
#   * a heartbeat that waits instead of answering, which under --no-cluster runs into the channel's 30 s limit
#   * a stale or unknown epoch taken, a bad regex, assignor or first heartbeat not refused with Kafka's error
#   * an OffsetCommit of a KIP-848 member refused at v9 or taken at a version before it, an OffsetFetch v8/v9 of
#     several groups answered by one shard only
#   * ConsumerGroupDescribe and ListGroups that do not say the group is a consumer group, or its members and shares
#   * a classic member let into a KIP-848 group with members
#   * confluent-kafka (librdkafka) unable to share partitions, take over a closed member's, follow a regex to a topic
#     made later, use the range assignor or come back after a commit; kafka-python unable to list the group or read
#     its offsets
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

echo "=== Integration: KIP-848 consumer groups, shards as brokers and under --no-cluster ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamcg
T=$SOCKETLEY_TMPD
PB=$((SL_PORT_BASE + 1850))
PN=$((SL_PORT_BASE + 1860))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream cgb -p "$PB" --shards 3 --anonymous --dir "$T/b" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards, each a broker, is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream cgn -p "$PN" --shards 3 --no-cluster --anonymous --dir "$T/n" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards under --no-cluster is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$PB" $((PB + 1)) $((PB + 2)) $((PB + 3)) "$PN"; do
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done
done

for mode in cgb cgn; do
P=$([ $mode = cgb ] && echo "$PB" || echo "$PN")
M=$([ $mode = cgb ] && echo "brokers" || echo "no-cluster")
for t in t4 ck-g ck-c ck-x kp-g; do
    "$BIN" "$mode" topic create "$t" --partitions 4 >/dev/null 2>&1 || bad "$M: topic $t is made" ""
done
for t in ck-r ck-r2; do
    "$BIN" "$mode" topic create "$t" --partitions 3 >/dev/null 2>&1 || bad "$M: topic $t is made" ""
done

# ─── the protocol by hand ───────────────────────────────────────────────────
tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$M" 2>&1 <<'PY'
import sys, time
port, M = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + M + ": " + name + ("" if cond else " -- " + str(detail)))
boot = k.Conn(port)
_, vs = k.api_versions(boot)
check("ApiVersions offers ConsumerGroupHeartbeat v0-1 and ConsumerGroupDescribe v0-1, OffsetCommit and OffsetFetch to v10",
      vs.get(68) == (0, 1) and vs.get(69) == (0, 1) and vs.get(8, (0, 0))[1] == 10 and vs.get(9, (0, 0))[1] == 10, vs)

def coordinator(group):
    e, node, host, cport = k.find_coordinator(boot, group)
    return k.Conn(cport)

def flat(a):
    return sorted((t, p) for t, ps in (a or []) for p in ps)

# Groups spread over the coordinators: each one's two members end with two partitions each, none held twice.
results, ids = [], {}
for i in range(6):
    g = "hand%d" % i
    c = coordinator(g)
    e1, _, _, ep1, iv1, a1 = k.consumer_heartbeat(c, g, "A", 0, topics=["t4"], owned=[])
    t0 = time.time()
    e2, _, _, ep2, iv2, a2 = k.consumer_heartbeat(c, g, "B", 0, topics=["t4"], owned=[])
    quick = time.time() - t0 < 1
    held_both = set(flat(a1)) & set(flat(a2))
    # A is told to keep two and still holds four: B is told nothing more until A says it gave two up.
    e3, _, _, ep3, _, a3 = k.consumer_heartbeat(c, g, "A", ep1, owned=a1)
    e4, _, _, _, _, a4 = k.consumer_heartbeat(c, g, "B", ep2, owned=a2)
    e5, _, _, ep5, _, _ = k.consumer_heartbeat(c, g, "A", ep3, owned=a3)
    e6, _, _, ep6, iv6, a6 = k.consumer_heartbeat(c, g, "B", ep2, owned=a2)
    results.append((g, e1, len(flat(a1)), e2, len(flat(a2)), iv2, quick, not held_both, e3, len(flat(a3)), a4, e5,
                    ep5 == ep2, e6, len(flat(a6)), iv6, set(flat(a3)).isdisjoint(flat(a6))))
    ids[g] = (c, a3, a6, ep5, ep6)
check("each group's first member is given all four, the second none while the first holds them, then two",
      all(r[1:] == (r[0], 0, 4, 0, 0, 500, True, True, 0, 2, None, 0, True, 0, 2, 5000, True)[1:] for r in results), results)

g = "hand0"
c, a_has, b_has, ep_a, ep_b = ids[g]
tid = a_has[0][0]
# Under --no-cluster one request about groups of every coordinator; with shards as brokers each asks its own.
def describe(groups):
    if M == "no-cluster":
        return k.consumer_describe(boot, groups)
    out = {}
    for gid in groups:
        out.update({gid: v for gid2, v in k.consumer_describe(coordinator(gid), groups).items() if gid2 == gid})
    return out
d = describe(["hand%d" % i for i in range(6)] + ["nosuch"])
st = {gid: (v[0], v[1], v[3], sorted(m[0] for m in v[4])) for gid, v in d.items()}
check("ConsumerGroupDescribe describes every coordinator's group as Stable",
      all(st.get("hand%d" % i) == (0, "Stable", "uniform", ["A", "B"]) for i in range(6)), st)
check("and a group nobody has is GROUP_ID_NOT_FOUND", st.get("nosuch", (0,))[0] == 69, st.get("nosuch"))
shares = {m[0]: sum(len(p) for _, p in m[2]) for m in d[g][4]}
check("it names each member's two partitions", shares == {"A": 2, "B": 2}, d[g])

# Kafka's errors for what a heartbeat may not be.
errs = (k.consumer_heartbeat(c, g, "C", 0, topics=["t4"], owned=[], rebalance_ms=-1)[0],
        k.consumer_heartbeat(c, g, "C", 0, topics=None, owned=[])[0],
        k.consumer_heartbeat(c, g, "C", 0, topics=["t4"], owned=[], assignor="cooperative-sticky")[0],
        k.consumer_heartbeat(c, g, "C", 0, regex="t4(", owned=[])[0],
        k.consumer_heartbeat(c, g, "", 0, topics=["t4"], owned=[])[0],
        k.consumer_heartbeat(c, g, "Z", 3)[0],
        k.consumer_heartbeat(c, g, "A", ep_a + 5)[0])
check("missing timeout, no subscription, an unknown assignor, a bad regex, no member id, an unknown member and a "
      "future epoch are INVALID_REQUEST x2, UNSUPPORTED_ASSIGNOR, INVALID_REGULAR_EXPRESSION, INVALID_REQUEST, "
      "UNKNOWN_MEMBER_ID, FENCED_MEMBER_EPOCH", errs == (42, 42, 112, 128, 42, 25, 110), errs)
check("the refused joins left no member behind", sorted(m[0] for m in k.consumer_describe(c, [g])[g][4]) == ["A", "B"],
      k.consumer_describe(c, [g])[g])

# Commits: with the member epoch at v9; the same at v8, or another epoch, refused.
p = a_has[0][1][0]
check("a member commits with its epoch at OffsetCommit v9", k.offset_commit(c, g, ep_a, "A", "t4", p, 7, v=9) == 0)
refused = (k.offset_commit(c, g, ep_a, "A", "t4", p, 8, v=8), k.offset_commit(c, g, ep_a + 3, "A", "t4", p, 8, v=9))
check("and is refused it at v8 (UNSUPPORTED_VERSION) and with an epoch it is not at (STALE_MEMBER_EPOCH)",
      refused == (35, 113), refused)
check("an OffsetFetch reads the commit back", k.offset_fetch(c, g, "t4", p, v=7) == (7, 0), k.offset_fetch(c, g, "t4", p, v=7))

# OffsetFetch v8: several groups in one request, each answered by its coordinator.
def fetch_many(conn, groups, v=8):
    w = k.W(True)
    w.count(len(groups))
    for gid, mid, ep in groups:
        w.string(gid)
        if v >= 9:
            w.string(mid).i32(ep)
        w.b += b"\x00"
        w.tags()
    w.i8(0).tags()
    r = conn.call(9, v, w.b, flexible=True)
    r.i32()
    def part():
        out = (r.i32(), r.i64()); r.i32(); r.string(); e = r.i16(); r.tags()
        return out + (e,)
    def topic():
        n = r.string(); ps = r.array(part); r.tags()
        return n, ps
    def group():
        gid = r.string(); ts = r.array(topic); e = r.i16(); r.tags()
        return gid, ts, e
    return r.array(group)
for i in range(1, 6):
    ci = ids["hand%d" % i][0]
    k.offset_commit(ci, "hand%d" % i, ids["hand%d" % i][3], "A", "t4", ids["hand%d" % i][1][0][1][0], 100 + i, v=9)
asked = [("hand%d" % i, None, -1) for i in range(6)]
many = fetch_many(boot, asked) if M == "no-cluster" else [
    x for i in range(6) for x in fetch_many(ids["hand%d" % i][0], asked) if x[0] == "hand%d" % i]
got = {gid: (e, [o for _, ps in ts for _, o, _ in ps]) for gid, ts, e in many}
check("an OffsetFetch v8 of six groups answers each with its commit",
      got == {"hand%d" % i: (0, [7 if i == 0 else 100 + i]) for i in range(6)}, got)
v9 = {gid: e for gid, _, e in fetch_many(c, [(g, "A", ep_a), (g, "Q", 1)], v=9)}
check("v9 checks the member asking", list(fetch_many(c, [(g, "A", ep_a)], v=9))[0][2] == 0 and
      fetch_many(c, [(g, "Q", 1)], v=9)[0][2] == 25, v9)

# A classic member is kept out while KIP-848 members are in.
e, *_ = k.join_group(c, g, "")
check("a classic JoinGroup to the group is INCONSISTENT_GROUP_PROTOCOL", e == 23, e)

# The second member leaves: the first is given all four at once on its next heartbeat.
el, _, _, epl, _, _ = k.consumer_heartbeat(c, g, "B", -1)
e7, _, _, ep7, _, a7 = k.consumer_heartbeat(c, g, "A", ep_a, owned=a_has)
check("a member that leaves with -1 is out, and the other is given its partitions",
      (el, epl, e7, len(flat(a7)), ep7 > ep_a) == (0, -1, 0, 4, True), (el, epl, e7, a7))

# A regex reaches a topic made after the member joined.
gr = "handre"
cr = coordinator(gr)
er, _, _, epr, _, ar = k.consumer_heartbeat(cr, gr, "R", 0, regex="re\\..*", owned=[])
k.create_topics(boot, "re.later", 3)
time.sleep(0.5)
er2, _, _, epr2, _, ar2 = k.consumer_heartbeat(cr, gr, "R", epr, owned=ar or [])
check("a regex member is given nothing, then the three partitions of a matching topic made later",
      (er, flat(ar), er2, len(flat(ar2)), epr2 > epr) == (0, [], 0, 3, True), (er, ar, er2, ar2))
print("end")
PY
)

lst=$("$BIN" "$mode" groups 2>&1)
grep -q '^hand0 Stable members=1 epoch=[0-9]* protocol=consumer' <<<"$lst" && ok \
    || bad "$M: the CLI lists the group as a consumer group" "$lst"
"$BIN" "$mode" group show hand0 2>&1 | grep -q 'member A epoch [0-9]* .* partitions t4/0 t4/1 t4/2 t4/3' && ok \
    || bad "$M: group show names its member's four partitions" "$("$BIN" "$mode" group show hand0 2>&1)"

# ─── confluent-kafka (librdkafka) with group.protocol=consumer ──────────────
if python3 -c "import confluent_kafka" 2>/dev/null; then
    tally_to_end < <(timeout 240 python3 -u - "$P" "$M" 2>&1 <<'PY'
import sys, time, threading
import confluent_kafka as ck
from confluent_kafka.admin import AdminClient, NewTopic
port, M = int(sys.argv[1]), sys.argv[2]
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + M + ": confluent-kafka " + name + ("" if cond else " -- " + str(detail)))
p = ck.Producer({"bootstrap.servers": B, "acks": "all"})
for i in range(40):
    p.produce("ck-g", key="k%d" % i, value="v%d" % i)
p.produce("ck-c", value="x", partition=0)
for i in range(1, 11):
    p.produce("ck-c", value="c%d" % i, partition=0)
p.flush(30)

class member:
    def __init__(self, group, topics, extra=None):
        self.parts, self.got, self.errors = [], [], []
        conf = {"bootstrap.servers": B, "group.id": group, "group.protocol": "consumer",
                "auto.offset.reset": "earliest", "error_cb": lambda e: self.errors.append(str(e))}
        conf.update(extra or {})
        self.m = ck.Consumer(conf)
        self.m.subscribe(topics, on_assign=lambda c, ps: self.on(ps, True), on_revoke=lambda c, ps: self.on(ps, False))
    def on(self, ps, add):
        s = set(self.parts)
        for x in ps:
            (s.add if add else s.discard)((x.topic, x.partition))
        self.parts = sorted(s)
    def poll(self, t=0.2):
        m = self.m.poll(t)
        if m is not None and not m.error():
            self.got.append(m.value().decode())
    def close(self):
        self.m.close()

def spin(ms, until, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline and not until():
        for m in ms:
            m.poll(0.1)
    return until()

m1 = member("ckg", ["ck-g"])
check("'s first member is given all four partitions",
      spin([m1], lambda: len(m1.parts) == 4, 30), (m1.parts, m1.errors))
m2 = member("ckg", ["ck-g"])
both = lambda: len(m1.parts) == 2 and len(m2.parts) == 2 and not set(m1.parts) & set(m2.parts)
check(": a second member takes two, and none is held by both", spin([m1, m2], both, 40), (m1.parts, m2.parts, m2.errors))
spin([m1, m2], lambda: len(set(m1.got + m2.got)) == 40, 20)
check(": the two read the forty records between them", sorted(set(m1.got + m2.got)) == sorted("v%d" % i for i in range(40)),
      len(set(m1.got + m2.got)))
m2.close()
check(": once the second closes, the first holds all four again", spin([m1], lambda: len(m1.parts) == 4, 30), m1.parts)
m1.close()

def take(n):
    m = ck.Consumer({"bootstrap.servers": B, "group.id": "ckc", "group.protocol": "consumer",
                     "auto.offset.reset": "earliest", "enable.auto.commit": False})
    m.subscribe(["ck-c"])
    out, deadline = [], time.time() + 30
    while len(out) < n and time.time() < deadline:
        msg = m.poll(0.5)
        if msg is not None and not msg.error():
            out.append(msg.value().decode())
            m.commit(message=msg, asynchronous=False)
    m.close()
    return out
first = take(5)
check("'s group consumer reads the first five, committing each", first == ["x", "c1", "c2", "c3", "c4"], first)
rest = take(6)
check(" comes back after its commits", rest == ["c%d" % i for i in range(5, 11)], rest)

# The range assignor, named by the client: two topics of three partitions co-partitioned, 0-1 of both and 2 of both,
# where uniform would give each member three.
r1 = member("ckr", ["ck-r", "ck-r2"], {"group.remote.assignor": "range"})
r2 = member("ckr", ["ck-r", "ck-r2"], {"group.remote.assignor": "range"})
want = sorted([[("ck-r", 0), ("ck-r", 1), ("ck-r2", 0), ("ck-r2", 1)], [("ck-r", 2), ("ck-r2", 2)]])
ranges = lambda: sorted([r1.parts, r2.parts]) == want
check(" with group.remote.assignor=range is given partitions 0-1 of both topics and 2 of both", spin([r1, r2], ranges, 40),
      (r1.parts, r2.parts))
a = AdminClient({"bootstrap.servers": B})
d = a.describe_consumer_groups(["ckr"])["ckr"].result(timeout=20)
check("'s admin describes the group: consumer type, Stable, range, two members with two and four partitions",
      str(d.type).endswith("CONSUMER") and str(d.state).endswith("STABLE") and d.partition_assignor == "range"
      and sorted(len(x.assignment.topic_partitions) for x in d.members) == [2, 4],
      (d.type, d.state, d.partition_assignor, [len(x.assignment.topic_partitions) for x in d.members]))
r1.close(); r2.close()

# A regex subscription follows a topic made after it subscribed.
x = member("ckx", ["^ck-x.*"])
spin([x], lambda: len(x.parts) == 4, 30)
a.create_topics([NewTopic("ck-x2", 2)])["ck-x2"].result(timeout=20)
check(" subscribed by regex is given a matching topic made later",
      spin([x], lambda: ("ck-x2", 1) in x.parts and len(x.parts) == 6, 45), x.parts)
x.close()
gs = {g.group_id: g for g in a.list_consumer_groups().result(timeout=20).valid}
check(" lists the groups as consumer groups",
      all(g in gs and str(gs[g].type).endswith("CONSUMER") for g in ("ckg", "ckc", "ckr")), {g: str(v.type) for g, v in gs.items()})
print("end")
PY
)
else
    echo "  SKIP: python module confluent_kafka is not installed (confluent-kafka); the librdkafka KIP-848 arm did not run"
fi

# ─── kafka-python: the admin side of a KIP-848 group ────────────────────────
if python3 -c "import kafka" 2>/dev/null; then
    tally_to_end < <(timeout 120 python3 -u - "$P" "$M" "$HERE" 2>&1 <<'PY'
import sys, time
port, M = int(sys.argv[1]), sys.argv[2]; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
from kafka.admin import KafkaAdminClient
from kafka.structs import TopicPartition
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + M + ": kafka-python " + name + ("" if cond else " -- " + str(detail)))
# A KIP-848 member that commits, by hand, since kafka-python speaks only the classic protocol.
boot = k.Conn(port)
_, _, _, cport = k.find_coordinator(boot, "kpg")
c = k.Conn(cport)
e, _, _, ep, _, a = k.consumer_heartbeat(c, "kpg", "kpm", 0, topics=["kp-g"], owned=[])
commits = [k.offset_commit(c, "kpg", ep, "kpm", "kp-g", p, 10 + p, v=9) for p in range(4)]
# And a classic group beside it, joined and committed by hand.
_, _, _, cport2 = k.find_coordinator(boot, "kpclassic")
c2 = k.Conn(cport2)
e, gen, _, _, mid, _ = k.join_group(c2, "kpclassic", "")
if e == 79:
    e, gen, _, _, mid, _ = k.join_group(c2, "kpclassic", mid)
k.sync_group(c2, "kpclassic", gen, mid, [(mid, b"a")])
k.offset_commit(c2, "kpclassic", gen, mid, "kp-g", 0, 3)
admin = KafkaAdminClient(bootstrap_servers=B)
ids = lambda gs: sorted(g["group_id"] for g in gs)
cons, classic = ids(admin.list_groups(types_filter=["consumer"])), ids(admin.list_groups(types_filter=["classic"]))
check("lists the KIP-848 group as a consumer group and the classic one as classic (ListGroups v5)",
      "kpg" in cons and "kpclassic" not in cons and "kpclassic" in classic and "kpg" not in classic, (cons, classic))
offs = admin.list_group_offsets({"kpg": None, "kpclassic": None})
got = {g: {tp.partition: om.offset for tp, om in o.items() if tp.topic == "kp-g"} for g, o in offs.items()}
check("reads both groups' committed offsets (OffsetFetch v8 per coordinator)",
      commits == [0] * 4 and got == {"kpg": {p: 10 + p for p in range(4)}, "kpclassic": {0: 3}}, (commits, got))
admin.close()
print("end")
PY
)
else
    echo "  SKIP: python module kafka is not installed (kafka-python); its admin arm did not run"
fi

# ─── kcat, when its librdkafka speaks KIP-848 ───────────────────────────────
if ! command -v kcat >/dev/null 2>&1; then
    echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"
elif ! kcat -b "127.0.0.1:$P" -X group.protocol=consumer -L -t t4 >/dev/null 2>"$T/kcv.err"; then
    echo "  SKIP: kcat's librdkafka ($(kcat -V 2>&1 | grep -o 'librdkafka [0-9.]*' | head -1)) has no group.protocol=consumer; its KIP-848 arm did not run"
else
    seq 1 8 | sed 's/^/kc/' | timeout 30 kcat -b "127.0.0.1:$P" -t kp-g -p 0 -P 2>/dev/null
    got=$(timeout 40 kcat -b "127.0.0.1:$P" -G kcg -X group.protocol=consumer -X auto.offset.reset=earliest -c 8 -q kp-g 2>"$T/kc.err")
    [ "$(sort <<<"$got" | head -1)" = kc1 ] && [ "$(wc -l <<<"$got")" = 8 ] && ok \
        || bad "$M: kcat's KIP-848 group consumer reads what was produced" "$got $(tail -3 "$T/kc.err")"
fi
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
