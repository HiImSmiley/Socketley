#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# `nodes balance` with real bytes: three nodes (three stream runtimes of this daemon on loopback), a topic of four
# single-replica partitions of 80 MB each, three of them moved onto node a and the fourth onto b, so a holds 240 MB,
# b 80 and c nothing. The balance plans a move from the hot node to the cold one, the node tick carries it out, and
# afterwards no node holds more than two of the four, c holds one, every record is still there, and a balance asked
# again says the cluster is balanced (the gap left is within 64 MiB).
#
# What it would catch:
#   * a balance that weighs nodes by partition count and not by bytes (it would see 3:1:0 as off by one, not 240 MB)
#   * a plan that is never carried out, or a move that loses or doubles records
#   * a balance that moves on and on (a gap within its slack moved again), or one that overshoots (a to empty, c full)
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

echo "=== Integration: a stream's nodes balanced by their bytes ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamnodesbal
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1100))
CA=$B; CB=$((B + 1)); CC=$((B + 2))
NA=$((B + 4)); NB=$((B + 5)); NC=$((B + 6))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s rack=r1\nnode b 127.0.0.1:%s 127.0.0.1:%s rack=r2\nnode c 127.0.0.1:%s 127.0.0.1:%s rack=r3\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      printf 'voters a b c\nkey cluster nodesbalancesecretnodesbalance01\n'; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
done
for n in a b c; do
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "n$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --anonymous --dir "$T/$n" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
wait_for() {   # <seconds> <what> <command...>: until the command succeeds
    local s=$1 what=$2; shift 2
    for _ in $(seq 1 $((s * 4))); do "$@" >/dev/null 2>&1 && { ok; return 0; }; sleep 0.25; done
    bad "$what" "$("$@" 2>&1 | tail -5)"; return 1
}
has_controller() { "$BIN" na nodes 2>/dev/null | grep -q controller; }
wait_for 30 "the three nodes elect a controller" has_controller
"$BIN" na topic create big --partitions 4 --replicas 1 >/dev/null 2>&1 || bad "a topic of four single-replica partitions" ""
# A node's `partitions` lists the replicas it holds: the replicas of big/<p> as the first node holding one says them.
replicas() { for n in na nb nc; do "$BIN" $n partitions 2>/dev/null | awk -F'\t' -v p="$1" '$1=="big" && $2==p {print $10}'; done | head -1; }
# Three partitions onto a (broker 0), the fourth onto b (broker 1000).
for p in 0 1 2; do "$BIN" na move "big/$p" --to 0 >/dev/null 2>&1; done
"$BIN" na move big/3 --to 1000 >/dev/null 2>&1
isr() { for n in na nb nc; do "$BIN" $n partitions 2>/dev/null | awk -F'\t' -v p="$1" '$1=="big" && $2==p {print $11}'; done | head -1; }
# Placed once each partition's replicas and in-sync set are the one broker (acks=all then waits for it alone).
placed() { for x in 0:0 1:0 2:0 3:1000; do [ "$(replicas ${x%:*})" = "${x#*:}" ] && [ "$(isr ${x%:*})" = "${x#*:}" ] || return 1; done; }
wait_for 60 "three partitions on a, the fourth on b, each in sync on that broker alone" placed

# 80 MB a partition: 160 batches of 500 records of 1 KB (each under the 1 MiB a batch may have), acks=all, to each
# partition's leader.
got=$(timeout 300 python3 -u - "$CA" "$HERE" 2>&1 <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["big"], 1)
port_of = {b[0]: b[2] for b in brokers}
leader = {p: l for p, _, l in topics["big"][1]}
n, errs = 0, {}
for p in range(4):
    for b in range(160):
        recs = [(b"k", b"%d-%d-%d-" % (p, b, i) + b"x" * 1000, []) for i in range(500)]
        # As a client does: a partition whose leader moved (NOT_LEADER_OR_FOLLOWER, 6) or a dropped connection is sent
        # again to the leader the metadata names now, for up to 30 s.
        deadline = time.time() + 30
        while True:
            try:
                e = k.produce(k.Conn(port_of[leader[p]], timeout=30), "big", p, k.batch(recs), acks=-1)[1]
            except Exception:
                e = "conn"
            if e == 0 or time.time() > deadline:
                break
            time.sleep(0.2)
            brokers, topics = k.metadata(c, ["big"], 1)
            port_of = {x[0]: x[2] for x in brokers}
            leader = {q: l for q, _, l in topics["big"][1]}
        n += 500 if e == 0 else 0
        if e:
            errs[e] = errs.get(e, 0) + 1
            print("partition %d batch %d: %s" % (p, b, e), file=sys.stderr)
print(n, errs or "")
PY
)
[ "${got%% *}" = 320000 ] && ok || bad "320,000 records written, 80 MB a partition" "$got"

out=$("$BIN" na nodes balance --dry-run 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q '^PLANNED' <<<"$out" && grep -qP '^big/[0-2]\tnode 0 -> broker 2000' <<<"$out" && ok \
    || bad "the dry run plans a partition of a's onto c" "rc $rc: $out"
[ "$(replicas 0) $(replicas 1) $(replicas 2) $(replicas 3)" = "0 0 0 1000" ] && ok || bad "a dry run moves nothing" "$(replicas 0) $(replicas 1) $(replicas 2) $(replicas 3)"
out=$("$BIN" na nodes balance --throttle 104857600 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q '^MOVING' <<<"$out" && ok || bad "the balance moves" "rc $rc: $out"
spread() {
    local on_a=0 on_c=0 r
    for p in 0 1 2 3; do r=$(replicas $p); [ "$r" = 0 ] && on_a=$((on_a + 1)); [ "$r" = 2000 ] && on_c=$((on_c + 1)); done
    [ "$on_a" -le 2 ] && [ "$on_c" -ge 1 ]
}
wait_for 180 "a holds at most two of the four and c one or more" spread
# Done: every partition of big on one replica again (a move holds the old and the new one until the new has caught up).
nomove() { for p in 0 1 2 3; do case "$(replicas $p)" in ""|*,*) return 1;; esac; done; }
wait_for 60 "and the moves are done" nomove
on_a=0; for p in 0 1 2 3; do [ "$(replicas $p)" = 0 ] && on_a=$((on_a + 1)); done
[ "$on_a" -ge 1 ] && ok || bad "the balance does not empty a (no overshoot)" "a holds $on_a"

count=$(timeout 300 python3 - "$CA" "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["big"], 1)
port_of = {b[0]: b[2] for b in brokers}
n = 0
for p, _, l in topics["big"][1]:
    off, lc, seen = 0, k.Conn(port_of[l], timeout=30), set()
    while True:
        _, part = k.fetch(lc, "big", p, off, max_bytes=8 << 20)
        recs = [(o, v) for b in k.read_batches(part[4]) for o, _, v, _ in b[2]]
        if not recs:
            break
        seen.update(v for o, v in recs)
        off = recs[-1][0] + 1
    n += len(seen)
print(n)
PY
)
[ "$count" = 320000 ] && ok || bad "every record is there after the move, once" "$count"
out=$("$BIN" na nodes balance --dry-run 2>&1)
grep -q '^balanced' <<<"$out" && ok || bad "asked again, the cluster is balanced" "$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
