#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Replication's failure paths (P2, entries 61 and 70) on four nodes (stream runtimes of this daemon on loopback, one
# shard each; a, b and c vote for the controller, d does not), a topic of one partition with min.insync.replicas=2
# moved onto a, b and d (a leads): so two of its replicas can be stopped while two voters still elect a controller,
# whose quorum every change of the in-sync set needs, as Kafka's does.
#   * ListOffsets and DeleteRecords asked of a follower: NOT_LEADER_OR_FOLLOWER
#   * both followers stopped (SIGSTOP): an acks=all produce answered REQUEST_TIMED_OUT or NOT_ENOUGH_REPLICAS(_AFTER_
#     APPEND), never success; the record it appended is above the high watermark, and no reader sees it — `consume`,
#     ListOffsets latest
#   * the followers back: in sync again, the record replicated and then readable
#   * DeleteRecords on the leader moves every follower's start
#   * the ELR (KIP-966): d stopped (the ISR two, at min.insync), then b (the ISR one, b eligible), a killed, b and d
#     resumed: b leads, not d, which missed records, and every acknowledged record is there
#   * a leader killed under load (entry 61): a follower of the in-sync set leads, no acknowledged record lost
#   * OffsetForLeaderEpoch after the elections: answered at the partition's epoch (past 0) with that epoch's end, as a
#     consumer validating its position needs it; a follower answers NOT_LEADER_OR_FOLLOWER
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: replication's failure paths on three nodes ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamfailover
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1694))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); CD=$((B + 3)); NA=$((B + 6)); NB=$((B + 7)); NC=$((B + 8)); ND=$((B + 9))
STOPPED=""
UP="fa fb fc fd "   # the nodes asked: a stopped node's runtime answers no CLI command
cont_all() { local p; for p in $STOPPED; do kill -CONT "$p" 2>/dev/null; done; STOPPED=""; UP=$(up_now); }
up_now() { local n; for n in fa fb fc fd; do [ " $DOWN " = *" $n "* ] || printf '%s ' "$n"; done; }
DOWN=""
trap 'cont_all; daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops failoveropskey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
for n in a b c d; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$NA" "$CB" "$NB"
      printf 'node c 127.0.0.1:%s 127.0.0.1:%s\nnode d 127.0.0.1:%s 127.0.0.1:%s\n' "$CC" "$NC" "$CD" "$ND"
      echo "voters a b c"; echo "key cluster failovertestsecretfailovertest012345"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "f$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --keys "$T/keys" \
        --dir "$T/$n" -s >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" fa nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
port_of() { case $1 in fa) echo "$CA";; fb) echo "$CB";; fc) echo "$CC";; fd) echo "$CD";; esac; }
node_of() { case $1 in 0) echo fa;; 1000) echo fb;; 2000) echo fc;; 3000) echo fd;; esac; }
pids_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' '; }
pause() { local p; for p in $(pids_of "$1"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -STOP "$p" && STOPPED+=" $p"; done; UP=${UP/$1 /}; }
kill_node() {   # kill -9, kept down
    local p; for p in $(pids_of "$1"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
    "$BIN" stop "$1" >/dev/null 2>&1; DOWN+=" $1"; UP=${UP/$1 /}
}
revive() { "$BIN" start "$1" >/dev/null 2>&1; DOWN=${DOWN/ $1/}; UP=$(up_now); }
row() { "$BIN" "$1" partitions 2>/dev/null | awk -F'\t' '$1=="f" && $2=="0"'; }
leader() { local n l; for n in "$@"; do l=$(row "$n" | awk -F'\t' '$8=="leader" {print $9}'); [ -n "$l" ] && { node_of "$l"; return; }; done; }
isr_size() { row "$1" | awk -F'\t' '{print split($11, i, ",")}'; }

"$BIN" fa topic create f --partitions 1 --config min.insync.replicas=2 >/dev/null 2>&1 && ok || bad "a topic on three replicas, min.insync 2" ""
for _ in $(seq 1 120); do [ -n "$(leader fa fb fc fd)" ] && break; sleep 0.5; done
out=$("$BIN" fa move f/0 --to 0,1000,3000 2>&1)
reps() { row "$1" | awk -F'\t' '{print $10}'; }
for _ in $(seq 1 120); do L=$(leader fa fb fc fd); [ -n "$L" ] && [ "$(reps "$L")" = "0,1000,3000" ] && [ "$(isr_size "$L")" = 3 ] && break; sleep 0.5; done
[ "$L" != fa ] && "$BIN" fa elect f/0 >/dev/null 2>&1
for _ in $(seq 1 60); do L=$(leader fa fb fc fd); [ "$L" = fa ] && [ "$(isr_size fa)" = 3 ] && break; sleep 0.5; done
[ "$L" = fa ] && [ "$(reps fa)" = "0,1000,3000" ] && [ "$(isr_size fa)" = 3 ] && ok \
    || bad "the partition on a, b and d, a leading, all three in sync" "$out; $(row fa; row "${L:-fa}")"
L=fa; F1=fb; F2=fd

# k.py <port> <op> ...: one Kafka request, its error and what it says.
kreq() {
    timeout 60 python3 - "$HERE" "$T/acked" "$@" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[1])
import lib_kafka as k
acked, port, op, args = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5:]
c = k.Conn(port, timeout=15)
e0, _ = k.sign_in_plain(c, "ops", "failoveropskey0123456789")
if e0:
    print("-2 sign-in", e0); sys.exit(0)
if op == "produce":          # tag count: acks=all, a batch of `count`; error and base
    tag, n = args[0], int(args[1])
    vals = [b"%s-%d" % (tag.encode(), i) for i in range(n)]
    try:
        _, e, base = k.produce(c, "f", 0, k.batch([(None, v, []) for v in vals]), acks=-1)
    except Exception as x:
        print("-1 -1"); sys.exit(0)
    if e == 0:
        with open(acked, "a") as out:
            for i, v in enumerate(vals):
                out.write("%d %s\n" % (base + i, v.decode()))
    print(e, base)
elif op == "latest":
    e, off, _ = k.list_offsets(c, "f", 0, -1)
    print(e, off)
elif op == "earliest":
    e, off, _ = k.list_offsets(c, "f", 0, -2)
    print(e, off)
elif op == "delete":
    lw, e = k.delete_records(c, "f", 0, int(args[0]))
    print(e, lw)
elif op == "epochend":       # OffsetForLeaderEpoch v3 as a consumer validates its position: at which current epoch
    for cur in range(1, 60):
        w = k.W()
        w.i32(-1).count(1).string("f").count(1).i32(0).i32(cur).i32(cur)
        r = c.call(23, 3, w.b)
        r.i32()
        e, _, ep, end = r.array(lambda: (r.string(), r.array(lambda: (r.i16(), r.i32(), r.i32(), r.i64())))[1])[0][0]
        if e != 74:              # FENCED_LEADER_EPOCH: the partition is past `cur`
            break
    print(e, cur, ep, end)
elif op == "check":          # every acknowledged record at its offset
    want = {}
    for line in open(acked):
        off, v = line.split()
        want[int(off)] = v.encode()
    have, off = {}, 0
    start = k.list_offsets(c, "f", 0, -2)[1]
    off = max(0, start)
    while True:
        err, part = k.fetch(c, "f", 0, off)
        if err or part[1] != 0:
            break
        bs = k.read_batches(part[4])
        if not bs:
            break
        for base, last, recs in bs:
            for o, key, value, h in recs:
                have[o] = value
        off = bs[-1][1] + 1
    missing = [o for o in want if o >= start and have.get(o) != want[o]]
    print(len(want), len(missing))
PY
}
# Retried until it answers 0 (a client's retries while a new leader is elected): kreq_ok <node> <op> ...
kreq_ok() {   # node op ...: the node first, then whichever running node leads
    local n=$1 out=""; shift
    for _ in $(seq 1 60); do
        [ -n "$n" ] && out=$(kreq "$(port_of "$n")" "$@") && [ "${out%% *}" = 0 ] && { echo "$out"; return 0; }
        sleep 0.5; n=$(leader $UP)
    done
    echo "$out"; return 1
}

# A follower answers neither ListOffsets nor DeleteRecords.
out=$(kreq "$(port_of "$F1")" latest)
[ "${out%% *}" = 6 ] && ok || bad "ListOffsets of a follower: NOT_LEADER_OR_FOLLOWER" "$out"
out=$(kreq "$(port_of "$F1")" delete 1)
[ "${out%% *}" = 6 ] && ok || bad "DeleteRecords of a follower: NOT_LEADER_OR_FOLLOWER" "$out"

for i in 1 2 3 4 5; do kreq_ok "$L" produce "base$i" 20 >/dev/null || bad "acks=all with all three in sync ($i)" ""; done
hw0=$(kreq "$(port_of "$L")" latest | awk '{print $2}')
[ "$hw0" = 100 ] && ok || bad "100 records acknowledged, the high watermark at 100" "$hw0"

# Both followers stopped: no acks=all succeeds, and what the leader appended stays unread.
pause "$F1"; pause "$F2"
out=$(kreq "$(port_of "$L")" produce above 10)
case "${out%% *}" in 7|19|20) ok ;; *) bad "acks=all with both followers stopped: timed out or not enough replicas" "$out" ;; esac
hw1=$(kreq "$(port_of "$L")" latest | awk '{print $2}')
[ "$hw1" = 100 ] && ok || bad "ListOffsets latest stays at the high watermark" "$hw1"
n=$("$BIN" "$L" consume f --from earliest 2>/dev/null | grep -c .)
[ "$n" = 100 ] && ok || bad "consume shows nothing above the high watermark" "$n records"
cont_all
for _ in $(seq 1 120); do [ "$(isr_size "$L")" = 3 ] && break; sleep 0.5; done
[ "$(isr_size "$L")" = 3 ] && ok || bad "both followers back in the in-sync set" "$(row "$L")"
for _ in $(seq 1 40); do hw2=$(kreq "$(port_of "$L")" latest | awk '{print $2}'); [ "${hw2:-0}" -ge 110 ] && break; sleep 0.25; done
[ "${hw2:-0}" -ge 110 ] && ok || bad "the record appended while they were stopped replicated and readable" "$hw2; $(row "$L")"

# DeleteRecords on the leader: every follower's start follows.
out=$(kreq "$(port_of "$L")" delete 10)
[ "${out%% *}" = 0 ] && ok || bad "DeleteRecords on the leader" "$out"
starts() { local n; for n in "$@"; do row "$n" | awk -F'\t' '{print $4}'; done | sort -u | tr '\n' ' '; }
for _ in $(seq 1 60); do [ "$(starts fa fb fd)" = "10 " ] && break; sleep 0.5; done
[ "$(starts fa fb fd)" = "10 " ] && ok || bad "every replica's start at 10" "$(starts fa fb fd)"

# The ELR: F2 stopped, records acknowledged by L and F1; F1 stopped (eligible); L killed; both resumed.
pause "$F2"
for _ in $(seq 1 120); do [ "$(isr_size "$L")" = 2 ] && break; sleep 0.5; done
[ "$(isr_size "$L")" = 2 ] && ok || bad "with $F2 stopped the in-sync set is two" "$(row "$L")"
for i in 1 2; do kreq_ok "$L" produce "elr$i" 20 >/dev/null || bad "acks=all at min.insync ($i)" ""; done
pause "$F1"
for _ in $(seq 1 120); do [ "$(isr_size "$L")" = 1 ] && break; sleep 0.5; done
[ "$(isr_size "$L")" = 1 ] && ok || bad "with $F1 stopped too the in-sync set is one" "$(row "$L")"
kill_node "$L"
cont_all
for _ in $(seq 1 120); do NL=$(leader "$F1" "$F2"); [ -n "$NL" ] && break; sleep 0.5; done
[ "$NL" = "$F1" ] && ok || bad "the eligible follower ($F1) leads, not the one that missed records ($F2)" "${NL:-nobody}: $(row "$F1")"
read -r nw nm <<<"$(kreq "$(port_of "${NL:-$F1}")" check)"
[ "${nm:-x}" = 0 ] && [ "${nw:-0}" -ge 140 ] && ok || bad "every acknowledged record on the new leader" "acked ${nw:-?}, missing ${nm:-?}"

# L back; then the leader killed under load: an in-sync follower leads, nothing acknowledged lost.
revive "$L"
for _ in $(seq 1 240); do NL=$(leader $UP); [ -n "$NL" ] && [ "$(isr_size "$NL")" = 3 ] && break; sleep 0.5; done
[ "$(isr_size "$NL")" = 3 ] && ok || bad "all three in sync again after the ELR election" "$(row "$NL")"
( for i in $(seq 1 40); do kreq_ok "$NL" produce "load$i" 10 >/dev/null; done ) &
W=$!
sleep 2
kill_node "$NL"
wait "$W"
REST=$(for n in fa fb fd; do [ "$n" != "$NL" ] && echo "$n"; done | tr '\n' ' ')
for _ in $(seq 1 120); do L3=$(leader $REST); [ -n "$L3" ] && break; sleep 0.5; done
[ -n "$L3" ] && ok || bad "a follower leads after the leader was killed under load" "$(row fa; row fb; row fc)"
read -r nw nm <<<"$(kreq "$(port_of "${L3:-fa}")" check)"
[ "${nm:-x}" = 0 ] && [ "${nw:-0}" -gt 140 ] && ok || bad "no acknowledged record lost across the kill" "acked ${nw:-?}, missing ${nm:-?}"

# A consumer validates its position after the leader changed (KIP-320): OffsetForLeaderEpoch at the partition's epoch,
# which is past 0 by now, answers that epoch's end, not UNKNOWN_LEADER_EPOCH for ever.
read -r oe ocur oep oend <<<"$(kreq "$(port_of "${L3:-fa}")" epochend)"
[ "${oe:-x}" = 0 ] && [ "${ocur:-0}" -ge 1 ] && [ "${oep:-0}" -ge 1 ] && [ "${oend:-0}" -gt 140 ] && ok \
    || bad "OffsetForLeaderEpoch at the leader's epoch after two elections" "error ${oe:-?} at epoch ${ocur:-?}: epoch ${oep:-?} ends at ${oend:-?}"
read -r oe ocur _ <<<"$(kreq "$(port_of "$(for n in $REST; do [ "$n" != "$L3" ] && echo "$n"; done | head -1)")" epochend)"
[ "${oe:-x}" = 6 ] && ok || bad "OffsetForLeaderEpoch of a follower: NOT_LEADER_OR_FOLLOWER" "error ${oe:-?}"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
