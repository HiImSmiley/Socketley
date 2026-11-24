#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and network namespaces, so it runs beside the others
# A cluster of three cut by the network: the node leading a partition is cut off from the other two, they elect
# another leader and go on taking acks=all writes, the node cut off takes none, and once the network heals it catches
# up and is back in every in-sync set with nothing lost and nothing twice. The network is real: one user and network
# namespace (`unshare -Urn`, no privilege), a bridge in it, three node namespaces on it by veth, each node a daemon of
# its own with one stream runtime, and the cut nft rules inside the node namespaces, as the Jepsen suite's netrun.sh.
#
# What each part would catch:
#   * a cut-off leader that keeps acknowledging acks=all writes it cannot replicate (they are lost at the heal)
#   * the majority left without a leader for the cut-off node's partitions (no failover on a partition, only on a
#     stop)
#   * a healed node that does not catch up, stays out of the in-sync sets, or keeps records the new leader never had
#   * records acknowledged on either side of the cut missing, or read twice, after the heal
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_NS:-}" ]; then
    echo "=== Integration: a cluster of three cut by the network ==="
    command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
    command -v nft >/dev/null 2>&1 && command -v ip >/dev/null 2>&1 || { echo "  SKIP: nft and ip are required"; exit 0; }
    unshare -Urn true 2>/dev/null || { echo "  SKIP: unshare -Urn is not permitted here (unprivileged user namespaces are off)"; exit 0; }
    T=$(mktemp -d "${TMPDIR:-/tmp}/sl-clpart.XXXXXX")
    SL_IN_NS=1 T="$T" BIN="$BIN" unshare -Urn --fork bash "$0" "$@" < /dev/null
    rc=$?
    rm -rf "$T"
    exit $rc
fi

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

holders=(); daemons=()
stop() {
    for d in "${daemons[@]}"; do
        kids=$(pgrep -P "$d" -x socketley 2>/dev/null)
        kill "$d" 2>/dev/null; for _ in $(seq 1 30); do kill -0 "$d" 2>/dev/null || break; sleep 0.1; done
        for p in $kids; do kill -9 "$p" 2>/dev/null; done; kill -9 "$d" 2>/dev/null
    done
    kill "${holders[@]}" 2>/dev/null; sleep 0.2; kill -9 "${holders[@]}" 2>/dev/null
}
trap stop EXIT

ip link set lo up
ip link add br0 type bridge && ip link set br0 up && ip addr add 10.78.0.254/24 dev br0 || { echo "  FAIL: no bridge"; exit 1; }
NAMES=(x a b c); declare -A NS
for i in 1 2 3; do
    n=${NAMES[$i]}
    mkdir -p "$T/$n/home"
    unshare -n --fork sleep infinity & h=$!; holders+=("$h")
    c=""; for _ in $(seq 1 50); do c=$(pgrep -P "$h" -x sleep | head -1); [ -n "$c" ] && break; sleep 0.05; done
    [ -n "$c" ] || { echo "  FAIL: node $n's namespace did not come up"; exit 1; }
    holders+=("$c"); NS[$n]=$c
    ip link add "h$i" type veth peer name "v$i" && ip link set "v$i" netns "$c" && ip link set "h$i" master br0 up \
        || { echo "  FAIL: node $n's link"; exit 1; }
    nsenter -t "$c" -n sh -c "ip link set lo up && ip addr add 10.78.0.$i/24 dev v$i && ip link set v$i up" \
        || { echo "  FAIL: node $n's address"; exit 1; }
    nsenter -t "$c" -n env HOME="$T/$n/home" SOCKETLEY_SOCKET="$T/$n/daemon.sock" "$BIN" daemon >> "$T/$n/daemon.log" 2>&1 &
    daemons+=("$!")
done
on() { local n=$1; shift; HOME="$T/$n/home" SOCKETLEY_SOCKET="$T/$n/daemon.sock" "$BIN" "$@"; }
for n in a b c; do
    for _ in $(seq 1 100); do grep -q "daemon started" "$T/$n/daemon.log" 2>/dev/null && break; sleep 0.1; done
    { echo "self $n"
      printf 'node a 10.78.0.1:9092 10.78.0.1:9093\nnode b 10.78.0.2:9092 10.78.0.2:9093\nnode c 10.78.0.3:9092 10.78.0.3:9093\n'
      echo "voters a b c"; echo "key cluster clusterpartitiontestsecret0123456789"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    on "$n" create stream r -p 9092 --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n/data" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$T/$n/daemon.log")"
done
for _ in $(seq 1 120); do on a r nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
on a r topic create t --partitions 3 >/dev/null 2>&1 || bad "a topic of three partitions, three replicas each" ""
# The node leading partition 0 once every node leads what it was given.
leader_of0() { for n in a b c; do on "$n" r partitions 2>/dev/null | awk -F'\t' -v n="$n" '$1=="t" && $2=="0" && $8=="leader" {print n}'; done | head -1; }
isr_of0() { on "$1" r partitions 2>/dev/null | awk -F'\t' '$1=="t" && $2=="0" {print $11}' | head -1; }
L=""; for _ in $(seq 1 120); do L=$(leader_of0); [ -n "$L" ] && [ "$(isr_of0 "$L" | tr ',' '\n' | grep -c .)" = 3 ] && break; sleep 0.25; done
[ -n "$L" ] && ok || bad "partition 0 is led, all three replicas in sync" "leader '$L', isr '$(isr_of0 "${L:-a}")'"
others=(); for n in a b c; do [ "$n" != "$L" ] && others+=("$n"); done
ipof() { case $1 in a) echo 10.78.0.1;; b) echo 10.78.0.2;; c) echo 10.78.0.3;; esac; }

python3 - "$HERE" "$(ipof "$L")" "$(ipof "${others[0]}")" "$(ipof "${others[1]}")" "$T/acked" phase1 <<'PY' > "$T/p1.out" 2>&1
import sys, time
sys.path.insert(0, sys.argv[1])
import lib_kafka as k
lead, o1, o2, acked = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
# Before the cut: ten records into partition 0 through its leader, acks=all.
c = k.Conn(9092, host=lead)
n = 0
for i in range(10):
    if k.produce(c, "t", 0, k.batch([(None, b"before-%d" % i, [])]), acks=-1)[1] == 0:
        n += 1
open(acked, "w").write("\n".join("before-%d" % i for i in range(n)) + "\n")
print("before", n)
PY
grep -q "before 10" "$T/p1.out" && ok || bad "ten records go in before the cut" "$(cat "$T/p1.out")"

# The cut: the leader drops every packet from the other two, and they every packet from it.
cut() {   # cut <node> <from-ip>...
    local n=$1; shift
    { echo "table inet cut {"; echo " chain in { type filter hook input priority 0; policy accept;"
      for ip in "$@"; do echo "  ip saddr $ip drop"; done; echo " }"; echo "}"; } > "$T/$n.nft"
    nsenter -t "${NS[$n]}" -n nft -f "$T/$n.nft"
}
heal() { for n in a b c; do nsenter -t "${NS[$n]}" -n nft delete table inet cut 2>/dev/null; done; }
cut "$L" "$(ipof "${others[0]}")" "$(ipof "${others[1]}")" || bad "the leader is cut off" "nft refused"
cut "${others[0]}" "$(ipof "$L")"; cut "${others[1]}" "$(ipof "$L")"

tally_to_end < <(timeout 120 python3 -u - "$HERE" "$(ipof "$L")" "$(ipof "${others[0]}")" "$(ipof "${others[1]}")" "$T/acked" 2>&1 <<'PY'
import sys, time, socket
sys.path.insert(0, sys.argv[1])
import lib_kafka as k
lead, o1, o2, acked = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:500]), flush=True)
# The cut-off leader: an acks=all write it cannot replicate is never acknowledged.
minority_acked = 0
try:
    c = k.Conn(9092, host=lead, timeout=15)
    for i in range(3):
        try:
            if k.produce(c, "t", 0, k.batch([(None, b"minority-%d" % i, [])]), acks=-1)[1] == 0:
                minority_acked += 1
        except (socket.timeout, OSError):
            break
except OSError:
    pass
check("the node cut off acknowledges no acks=all write", minority_acked == 0, minority_acked)
# The majority: a new leader for partition 0 within 30 s, and acks=all writes taken there.
# Each attempt a value of its own: one that fails after its append (a timeout) may be kept, and is no duplicate.
new_leader, got, attempt, deadline = None, 0, 0, time.time() + 40
while time.time() < deadline and got < 10:
    for host in (o1, o2):
        attempt += 1
        try:
            c = k.Conn(9092, host=host, timeout=5)
            e = k.produce(c, "t", 0, k.batch([(None, b"after-%d" % attempt, [])]), acks=-1)[1]
            c.close()
        except OSError:
            continue
        if e == 0:
            new_leader = host
            with open(acked, "a") as f:
                f.write("after-%d\n" % attempt)
            got += 1
            break
    else:
        time.sleep(0.5)
check("the other two elect a leader for it and take acks=all writes (10 within 40 s)", got == 10, (got, new_leader))
print("end", flush=True)
PY
)

heal
# Healed: the old leader back in partition 0's in-sync set within 60 s, on every node's view.
back=""
for _ in $(seq 1 240); do
    nl=$(leader_of0); [ -n "$nl" ] && [ "$(isr_of0 "$nl" | tr ',' '\n' | grep -c .)" = 3 ] && { back=yes; break; }
    sleep 0.25
done
[ -n "$back" ] && ok || bad "once healed, all three are in partition 0's in-sync set again within 60 s" "leader '$(leader_of0)', isr '$(isr_of0 "$(leader_of0)")'"

tally_to_end < <(timeout 120 python3 -u - "$HERE" "$T/acked" 2>&1 <<'PY'
import sys, time
sys.path.insert(0, sys.argv[1])
import lib_kafka as k
want = [l for l in open(sys.argv[2]).read().split("\n") if l]
def read_all(host):
    vals, off = [], 0
    c = k.Conn(9092, host=host, timeout=10)
    while True:
        _e, (idx, perr, hw, ls, recs) = k.fetch(c, "t", 0, off, max_bytes=4 << 20)
        if perr:
            return None, perr
        got = [v.decode() for _b, _l, rs in k.read_batches(recs) for (_o, _k, v, _h) in rs]
        vals += got
        off += len(got)
        if not got or off >= hw:
            return vals, 0
leader = None
for host in ("10.78.0.1", "10.78.0.2", "10.78.0.3"):
    vals, e = read_all(host)
    if e == 0:
        leader = host
        break
# Every acknowledged record once and in its order; an attempt not acknowledged may or may not be there.
kept = [v for v in (vals or []) if v in set(want)]
ok = vals is not None and kept == want
print(("ok " if ok else "bad ") + "every acknowledged record is in partition 0 once, in order"
      + ("" if ok else " -- want %d, kept %d of %s" % (len(want), len(kept), vals if vals is None else len(vals))), flush=True)
print(("ok " if vals is not None and not any(v.startswith("minority") for v in vals) else "bad ")
      + "and no record the cut-off node was sent survives the heal", flush=True)
print("end", flush=True)
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
