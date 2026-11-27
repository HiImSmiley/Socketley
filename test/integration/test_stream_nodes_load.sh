#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's cluster changed under load: three nodes and a fourth added (three, then four stream runtimes of this
# daemon on loopback), a producer writing with acks=all throughout while the voters go from a,b,c to a,b,d and c is
# drained under a throttle and removed; then c's process stopped, and the controller's leader asked to stop voting.
#
# What each part would catch:
#   * a voter change that loses the controller's quorum (no controller for more than a second while it runs)
#   * a record acknowledged with acks=all and then lost across the moves, or a producer stalled 30 s by them
#   * a drained node still holding a replica, or still in the metadata clients get once it is removed
#   * a cluster that needs c's process once c is removed (metadata or produce failing after it stops)
#   * a controller's leader taken out of the voters that does not hand its leadership on first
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

echo "=== Integration: a stream's nodes revoted, drained and removed under acks=all load ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamnodesload
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1090))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); CD=$((B + 3))
NA=$((B + 4)); NB=$((B + 5)); NC=$((B + 6)); ND=$((B + 7))
BG=()
trap 'touch "$T/stop"; for p in "${BG[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop' EXIT
daemon_start "$BIN"

lines() {   # the file's lines for a cluster of $1 nodes, voters "$2"
    printf 'node a 127.0.0.1:%s 127.0.0.1:%s rack=r1\nnode b 127.0.0.1:%s 127.0.0.1:%s rack=r2\nnode c 127.0.0.1:%s 127.0.0.1:%s rack=r3\n' \
        "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
    [ "$1" = 4 ] && printf 'node d 127.0.0.1:%s 127.0.0.1:%s rack=r1\n' "$CD" "$ND"
    printf 'voters %s\nkey cluster nodesloadsecretnodesloadsecret01\n' "$2"
}
write_files() { for n in a b c d; do { echo "self $n"; lines "$1" "$2"; } > "$T/$n.nodes"; chmod 600 "$T/$n.nodes"; done; }
wait_for() {   # <seconds> <what> <command...>: until the command succeeds
    local s=$1 what=$2; shift 2
    for _ in $(seq 1 $((s * 4))); do "$@" >/dev/null 2>&1 && { ok; return 0; }; sleep 0.25; done
    bad "$what" "$("$@" 2>&1 | tail -5)"; return 1
}
controller() { for n in na nb nd; do "$BIN" $n nodes 2>/dev/null | awk -F'\t' '$8=="controller" {print $1}' | head -1 | grep . && return 0; done; return 1; }
role() { "$BIN" "$1" nodes 2>/dev/null | awk -F'\t' -v n="$2" '$1==n {print $6}'; }

write_files 3 "a b c"
for n in a b c; do
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "n$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
wait_for 30 "the three nodes elect a controller" controller
# Asked again as long as the answer says so: a node whose link to the controller's leader is not up yet answers "ask
# again" (under load, a moment after the election), and the create is the controller's to do once it is.
made_t() { "$BIN" na topic create t --partitions 6 >/dev/null 2>&1; "$BIN" na topics 2>/dev/null | grep -q '^t '; }
wait_for 30 "a topic of six partitions on three replicas" made_t
write_files 4 "a b c"
"$BIN" create stream nd -p "$CD" --nodes "$T/d.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "node d is made with the new file" ""
"$BIN" na nodes reload >/dev/null 2>&1
d_learner() { "$BIN" na nodes 2>/dev/null | awk -F'\t' '$1=="d" && $6=="learner" && $7=="up"' | grep -q .; }
wait_for 30 "d joins the controller as a learner" d_learner

# ── the load: one record a request, acks=all, every acknowledged one written down ──────────────────────────────
# As a client does: on an error or a broken connection the leaders are read again from any node that answers and
# the record is sent again (so a record may land twice, never be missing), for up to 30 s before it counts a stall.
python3 -u - "$T" "$HERE" "$CA" "$CB" "$CD" > "$T/producer.out" 2>&1 <<'PY' &
import os, sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
T, boot = sys.argv[1], [int(p) for p in sys.argv[3:]]
def meta():
    for port in boot:
        try:
            b, t = k.metadata(k.Conn(port, timeout=5), ["t"], 1)
            return {x[0]: x[2] for x in b}, {q: l for q, _, l in t["t"][1]}
        except Exception:
            continue
    return None
brokers, leaders = meta()
conns, errs, stalls, i = {}, {}, 0, 0
acked = open(T + "/acked", "w")
while not os.path.exists(T + "/stop"):
    p, v = i % 6, b"v%d" % i
    deadline, done = time.time() + 30, False
    while time.time() < deadline and not done:
        l = leaders.get(p)
        try:
            if l not in conns:
                conns[l] = k.Conn(brokers[l], timeout=10)
            e = k.produce(conns[l], "t", p, k.batch([(b"k", v, [])]))[1]
        except Exception:
            e = "conn"
            conns.pop(l, None)
        if e == 0:
            done = True
            break
        errs[e] = errs.get(e, 0) + 1
        time.sleep(0.1)
        m = meta()
        if m:
            brokers, leaders = m
            conns = {}
    if done:
        acked.write("%d %s\n" % (p, v.decode()))
        acked.flush()
    else:
        stalls += 1
    i += 1
    time.sleep(0.005)
print("acked %d stalls %d errors %s" % (sum(1 for _ in open(T + "/acked")), stalls, errs))
PY
BG+=($!); PRODUCER=$!
# The controller, sampled every quarter second while the cluster changes: the longest run of samples without one.
( while [ ! -e "$T/stop" ]; do controller >/dev/null 2>&1 && echo y || echo n; sleep 0.25; done ) > "$T/controller.samples" &
BG+=($!); SAMPLER=$!
sleep 3
[ -s "$T/acked" ] && ok || bad "the producer writes with acks=all" "$(cat "$T/producer.out")"

# ── the voters a,b,c -> a,b,d with the load running ───────────────────────────────────────────────────────────
write_files 4 "a b d"
"$BIN" na nodes reload >/dev/null 2>&1
revoted() { [ "$(role na d)" = voter ] && [ "$(role na c)" = learner ]; }
wait_for 40 "d votes and c no longer does, the load running" revoted

# ── c drained under the throttle with the load running, then removed ──────────────────────────────────────────
out=$("$BIN" na nodes drain c --throttle 10485760 2>&1)
grep -q 'drains' <<<"$out" && ok || bad "c drains" "$out"
no_c() { ! "$BIN" na partitions 2>/dev/null | awk -F'\t' '{print $10}' | tr ',' '\n' | grep -qx 2000; }
wait_for 120 "c's replicas move off it under the load" no_c
full() { for n in na nb nd; do [ -z "$("$BIN" $n partitions --under-replicated 2>/dev/null | grep -v '^TOPIC')" ] || return 1; done; }
wait_for 60 "every partition fully in sync after the moves" full
touch "$T/stop"
wait "$PRODUCER" "$SAMPLER" 2>/dev/null
sum=$(tail -1 "$T/producer.out")
grep -q ' stalls 0 ' <<<"$sum" && ok || bad "the producer never waited 30 s for an acknowledgement" "$sum"
gap=$(awk '$1=="n" {r++; if (r > m) m = r; next} {r = 0} END {print m + 0}' "$T/controller.samples")
[ "$gap" -le 4 ] && ok || bad "the cluster had a controller throughout (no gap over a second)" "longest gap $gap samples of 0.25 s"
# Every acknowledged record is there, read from each partition's leader.
missing=$(timeout 120 python3 - "$CA" "$HERE" "$T/acked" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["t"], 1)
port_of = {b[0]: b[2] for b in brokers}
have = set()
for p, _, leader in topics["t"][1]:
    off, lc = 0, k.Conn(port_of[leader])
    while True:
        _, part = k.fetch(lc, "t", p, off)
        recs = [(o, v) for b in k.read_batches(part[4]) for o, _, v, _ in b[2]]
        if not recs:
            break
        have.update((p, v.decode()) for o, v in recs)
        off = recs[-1][0] + 1
want = set()
for line in open(sys.argv[3]):
    p, v = line.split()
    want.add((int(p), v))
lost = want - have
print("%d of %d" % (len(lost), len(want)), sorted(lost)[:5])
PY
)
[ "${missing%% *}" = 0 ] && ok || bad "every record acknowledged with acks=all is there after the moves" "$missing lost"
out=$("$BIN" na nodes remove c 2>&1)
grep -q 'no longer one of the cluster' <<<"$out" && ok || bad "the drained c is removed" "$out"

# ── clients never see c again, and the cluster needs no c ───────────────────────────────────────────────────
# Each node applies the removal as the controller's log reaches it, a moment after the answer: asked until none
# names c, ten seconds at most.
brokers_seen() { timeout 30 python3 - "$CA" "$CB" "$CD" "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[4])
import lib_kafka as k
print(" ".join(sorted({str(b[0]) for port in sys.argv[1:4] for b in k.metadata(k.Conn(int(port)), ["t"], 1)[0]})))
PY
}
for _ in $(seq 1 50); do
    seen=$(brokers_seen)
    [ -n "$seen" ] && ! grep -qw 2000 <<<"$seen" && break
    sleep 0.2
done
! grep -qw 2000 <<<"$seen" && [ -n "$seen" ] && ok || bad "no node's metadata names c's broker once c is removed" "brokers $seen"
"$BIN" nc stop >/dev/null 2>&1
sleep 2
got=$(timeout 60 python3 - "$CA" "$HERE" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["t"], 1)
port_of = {b[0]: b[2] for b in brokers}
errs = [k.produce(k.Conn(port_of[l]), "t", p, k.batch([(b"k", b"after-c", [])]))[1] for p, _, l in topics["t"][1]]
print(" ".join(map(str, errs)))
PY
)
[ "$got" = "0 0 0 0 0 0" ] && ok || bad "with c's process stopped every partition takes a write with acks=all" "$got"

# ── the controller's leader taken out of the voters hands its leadership on first ───────────────────────────
lead=$(controller)
others=$(tr -d "$lead" <<<"abd" | sed 's/./& /g')
write_files 4 "$others"
"$BIN" na nodes reload >/dev/null 2>&1
handed() { local now; now=$(controller) && [ "$now" != "$lead" ] && [ "$(role "n$now" "$lead")" = learner ]; }
wait_for 40 "the controller's leader ($lead) out of the voters hands on and becomes a learner" handed
wait_for 10 "and the cluster keeps a controller" controller

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
