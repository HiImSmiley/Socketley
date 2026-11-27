#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Without --acl, DeleteRecords is an admin account's, but for one case: a Kafka Streams group purging what it has read
# of its own repartition topic, as Kafka Streams does every repartition.purge.interval.ms. It is decided at the
# group's coordinator, on another shard than the partition's here (three shards), and every condition must hold:
#   a) the asker is signed in as a member of the group now is, from the member's address
#   b) the topic is named as the group's repartition topic, <application.id>-<name>-repartition
#   c) the topic is a repartition topic of the topology the group registered
#   d) the records deleted are ones the group has committed past
# StreamsGroupHeartbeat v0 and the rest spoken raw, so each condition can be the only one that fails.
#
# What it would catch:
#   * a Streams application on a stream without --acl whose repartition topics grow for ever (each purge refused)
#   * any client that joins a group (or none) emptying a topic by naming it in a topology or after a group's name
#   * a group's member purging what the group has not read yet, or a changelog, which is never purged
#   * one request asking the coordinators a question per dash of the name and per partition named, without end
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

echo "=== Integration: a Streams group purges its own repartition topic, and nothing else, without --acl ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamspurge
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 2000))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'app-pencil-long\n' | "$BIN" stream passwd "$T/users" app >/dev/null 2>&1
printf 'other-pencil-long\n' | "$BIN" stream passwd "$T/users" other >/dev/null 2>&1
"$BIN" create stream s -p "$P" --shards 3 --users "$T/users" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards with --users and no --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" $((P + 1)) $((P + 2)); do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create words >/dev/null 2>&1
# A topic named after the group and not in its topology, made by the operator.
"$BIN" s topic create app-x-repartition >/dev/null 2>&1

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$BIN" 2>&1 <<'PY'
import subprocess, sys, time, uuid
port, binary = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def conn(at, user):
    c = k.Conn(at)
    e = k.sign_in_scram(c, user, user + "-pencil-long", "SCRAM-SHA-512")
    if e[0] != 0:
        raise ValueError("sign-in of %s: %s" % (user, e))
    return c
group, member, process = "app", str(uuid.uuid4()), str(uuid.uuid4())
_, node, _, cport = k.find_coordinator(conn(port, "app"), group)
coord = conn(cport, "app")
def topic_info(w, name):
    w.string(name).i32(1).i16(1).count(0).tags()
def heartbeat(epoch):
    """The member's StreamsGroupHeartbeat v0: subtopology 0 reads words and writes app-r-repartition; subtopology 1
    reads app-r-repartition and, named as a repartition topic though it is no such name, app-store-changelog."""
    w = k.W(True)
    w.string(group).string(member).i32(epoch).i32(0).string(None).string(None).i32(30000)
    w.i8(1).i32(1).count(2)
    w.string("0"); w.count(1); w.string("words"); w.count(0); w.count(0)
    w.count(1); w.string("app-r-repartition"); w.count(0); w.count(0); w.tags()
    w.string("1"); w.count(0); w.count(0); w.count(0); w.count(0)
    w.count(2); topic_info(w, "app-r-repartition"); topic_info(w, "app-store-changelog"); w.count(0); w.tags()
    w.tags()
    w.count(-1); w.count(-1); w.count(-1)
    w.string(process); w.i8(-1)
    w.count(-1); w.count(-1); w.count(-1)
    w.i8(0); w.tags()
    r = coord.call(88, 0, w.b, flexible=True)
    r.i32()
    e, msg = r.i16(), r.string()
    r.string()
    return e, msg, r.i32()
e, msg, epoch = heartbeat(0)
check("the group's member is taken with its topology", e == 0, (e, msg))
for _ in range(40):
    _, topics = k.metadata(conn(port, "app"), None, 1)
    if "app-r-repartition" in topics and "app-store-changelog" in topics:
        break
    time.sleep(0.25)
    e, msg, epoch = heartbeat(epoch)
brokers, topics = k.metadata(conn(port, "app"), None, 1)
check("its internal topics are made", "app-r-repartition" in topics and "app-store-changelog" in topics, sorted(topics))
port_of = {b[0]: b[2] for b in brokers}
def leader_port(topic):
    return port_of[topics[topic][1][0][2]]
# Five records in each of the three topics, the group's commit at 3 in each.
for t in ("app-r-repartition", "app-store-changelog", "app-x-repartition"):
    pc = conn(leader_port(t), "app")
    k.produce(pc, t, 0, k.batch([(None, b"r%d" % i, []) for i in range(5)]))
    e = k.offset_commit(coord, group, epoch, member, t, 0, 3, v=8)
    check("the group commits 3 on %s" % t, e == 0, e)
print("note: the group's coordinator at port %d, app-r-repartition led at %d" % (cport, leader_port("app-r-repartition")))
def purge(user, topic, before):
    return k.delete_records(conn(leader_port(topic), user), topic, 0, before)
low, e = purge("app", "app-r-repartition", 2)
check("the member's login purges its group's repartition topic up to below its commit", e == 0 and low == 2, (low, e))
low, e = purge("app", "app-r-repartition", 3)
check("and up to its commit", e == 0 and low == 3, (low, e))
# a) another login
low, e = purge("other", "app-r-repartition", 3)
check("a) a login no member of the group has is refused", e == 29, (low, e))
# b) in the topology as a repartition topic, but not named as one
low, e = purge("app", "app-store-changelog", 2)
check("b) a topic not named <group>-<name>-repartition is refused, though the topology lists it", e == 29, (low, e))
# c) named as one, but not in the topology
low, e = purge("app", "app-x-repartition", 2)
check("c) a topic named as the group's repartition topic but not in its topology is refused", e == 29, (low, e))
# d) past the group's commit
low, e = purge("app", "app-r-repartition", 5)
check("d) past the group's committed offset is refused", e == 29, (low, e))
low, e = purge("app", "app-r-repartition", -1)
check("d) and so is to the end, the commit being short of it", e == 29, (low, e))
# One request naming the partition two thousand times asks the coordinators no more than 1024 questions in all (one a
# naming here, app: two thousand before).
def asks():
    out = subprocess.run([binary, "stats", "s"], capture_output=True, text=True).stdout
    return sum(int(l.split(":", 1)[1]) for l in out.splitlines() if l.startswith("streams_purge_asks:"))
before = asks()
w = k.W(False)
w.count(1).string("app-r-repartition").count(2000)
for _ in range(2000):
    w.i32(0).i64(1)
w.i32(10000)
r = conn(leader_port("app-r-repartition"), "app").call(21, 1, w.b, flexible=False)
asked = asks() - before
check("a request naming a partition two thousand times asks at most 1024 questions", 0 < asked <= 1024, asked)
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
