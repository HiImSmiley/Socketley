#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream of several shards is as many brokers: each on a port of its own, every one answering the bootstrap port with
# the whole metadata, each partition led by one of them, and what only shard 0 writes passed to it from any.
#
# What each part would catch:
#   * a shard that does not bind its own port, or a metadata that names another port than the one it is on
#   * a partition led by two shards, or produced to on one that does not lead it
#   * a CreateTopics asked of shard 1 refused rather than passed on to shard 0, or a topic shard 1 never sees
#   * a group whose coordinator is not the shard FindCoordinator names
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

echo "=== Integration: a stream's shards are brokers of their own ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamshards
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1760))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream events -p "$P" --shards 2 --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for port in "$P" $((P + 1)) $((P + 2)); do
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.1; done
    ss -ltn 2>/dev/null | grep -q ":$port " && ok || bad "port $port is bound" "$(ss -ltn | grep ":$P")"
done

tally_to_end < <(timeout 90 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
boot = k.Conn(port)
brokers, _ = k.metadata(boot, None, 1)
check("the bootstrap port names two brokers, at port+1 and port+2",
      sorted((b[0], b[2]) for b in brokers) == [(0, port + 1), (1, port + 2)], brokers)
# CreateTopics asked of broker 1, which passes it to shard 0.
b1 = k.Conn(port + 2)
res = k.create_topics(b1, "spread", 4)
check("a CreateTopics asked of shard 1 is made by shard 0", res and res[0][1] == 0, res)
leaders = {}
for _ in range(50):
    _, topics = k.metadata(b1, ["spread"], 1)
    e, parts = topics.get("spread", (3, []))
    if e == 0 and len(parts) == 4:
        leaders = {p: l for p, _, l in parts}
        break
    time.sleep(0.1)
check("shard 1 learns of the topic", len(leaders) == 4, leaders)
check("the partitions are spread over both shards", sorted(set(leaders.values())) == [0, 1], leaders)
_, t0 = k.metadata(k.Conn(port + 1), ["spread"], 1)
check("both shards name the same leaders", {p: l for p, _, l in t0["spread"][1]} == leaders, t0)
conns = {0: k.Conn(port + 1), 1: b1}
for p, leader in sorted(leaders.items()):
    _, e, base = k.produce(conns[leader], "spread", p, k.batch([(None, b"p%d" % p, [])]))
    check("partition %d takes a produce on its leader" % p, e == 0 and base == 0, (e, base))
    _, e, _ = k.produce(conns[1 - leader], "spread", p, k.batch([(None, b"x", [])]))
    check("and refuses one on the other shard with NOT_LEADER_OR_FOLLOWER", e == 6, e)
    err, part = k.fetch(conns[leader], "spread", p, 0)
    got = [r[2] for b in k.read_batches(part[4]) for r in b[2]]
    check("partition %d reads back on its leader" % p, got == [b"p%d" % p], got)
# A group is coordinated by the shard FindCoordinator names.
e, node, host, cport = k.find_coordinator(boot, "billing")
check("FindCoordinator names one of the two", e == 0 and cport == port + 1 + node, (e, node, cport))
coord = k.Conn(cport)
e, gen, proto, leader, mid, members = k.join_group(coord, "billing", "")
e, gen, proto, leader, mid, members = k.join_group(coord, "billing", mid)
check("a join on the coordinator makes generation 1", e == 0 and gen == 1, (e, gen))
other = k.Conn(port + 1 + (1 - node))
e, *_ = k.join_group(other, "billing", "x")
check("the other shard says NOT_COORDINATOR", e == 16, e)
print("end")
PY
)

out=$("$BIN" events consume spread --count 10 2>&1)
[ "$(printf '%s\n' "$out" | sort | tr '\n' ' ')" = "p0 p1 p2 p3 " ] && ok \
    || bad "the CLI reads every partition, each from the shard that leads it" "$out"
"$BIN" events produce spread --key k1 "keyed" >/dev/null 2>&1 && ok || bad "the CLI produces by key to the leading shard" ""

out=$("$BIN" events check 2>&1)
# Each line goes on with the SASL mechanisms the port offers (fc1ff46cf), none here.
[ "$(grep -c ': answers Kafka, ' <<<"$out")" = 3 ] && ok || bad "check dials the bootstrap port and both brokers" "$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
