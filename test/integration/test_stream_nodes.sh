#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's cluster changed while it runs: three nodes (three stream runtimes of this daemon on loopback, each with
# its own nodes file), a fourth added by a line appended to every file and `nodes reload`, the voters changed the
# same way, a node drained (its replicas moved off it under the throttle) and removed, and a balance planned.
#
# What each part would catch:
#   * a node appended to the files not dialled, not made a learner, or a node's line change taken
#   * the voters moved in a step that loses the controller's quorum, or a learner made a voter before it caught up
#   * a drained node still given new partitions, still holding a replica when it says drained, or removed while it
#     holds one or votes
#   * records lost across the moves (acks=all before, every record readable after)
#   * a balance that moves anything on a cluster that is balanced, or fails to say so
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

echo "=== Integration: a stream's nodes added, revoted, drained and removed while it runs ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamnodes
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1082))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); CD=$((B + 3))
NA=$((B + 4)); NB=$((B + 5)); NC=$((B + 6)); ND=$((B + 7))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

lines() {   # the file's lines for a cluster of $1 voters "$2"
    printf 'node a 127.0.0.1:%s 127.0.0.1:%s rack=r1\nnode b 127.0.0.1:%s 127.0.0.1:%s rack=r2\nnode c 127.0.0.1:%s 127.0.0.1:%s rack=r3\n' \
        "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
    [ "$1" = 4 ] && printf 'node d 127.0.0.1:%s 127.0.0.1:%s rack=r1\n' "$CD" "$ND"
    printf 'voters %s\nkey cluster nodestestsecretnodestestsecret0123\n' "$2"
}
write_files() { for n in a b c d; do { echo "self $n"; lines "$1" "$2"; } > "$T/$n.nodes"; chmod 600 "$T/$n.nodes"; done; }
write_files 3 "a b c"
for n in a b c; do
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "n$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
wait_for() {   # <seconds> <what> <command...>: until the command succeeds
    local s=$1 what=$2; shift 2
    for _ in $(seq 1 $((s * 4))); do "$@" >/dev/null 2>&1 && { ok; return 0; }; sleep 0.25; done
    bad "$what" "$("$@" 2>&1 | tail -5)"; return 1
}
has_controller() { "$BIN" na nodes 2>/dev/null | grep -q controller; }
wait_for 30 "the three nodes elect a controller" has_controller
"$BIN" na topic create t --partitions 6 >/dev/null 2>&1 || bad "a topic of six partitions on three replicas" ""
produce() {
    timeout 120 python3 - "$CA" "$HERE" "$1" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["t"], 1)
port_of = {b[0]: b[2] for b in brokers}
n = 0
errs = {}
# As a client does: a partition whose leader has not taken it yet (NOT_LEADER_OR_FOLLOWER, 6) is asked again a
# moment later, its leader read again from the metadata, for up to ten seconds.
deadline = time.time() + 10
conns = {}
def leader_conn(p, fresh):
    global brokers, topics, port_of
    if fresh:
        brokers, topics = k.metadata(c, ["t"], 1)
        port_of = {b[0]: b[2] for b in brokers}
    leader = {q: l for q, _, l in topics["t"][1]}[p]
    if fresh or leader not in conns:
        conns[leader] = k.Conn(port_of[leader])
    return conns[leader]
per = int(sys.argv[3])
for p in range(6):
    # A partition's records in one batch, as a client's linger gathers them.
    recs = [(b"k", b"%d-%d" % (p, i), []) for i in range(per)]
    fresh = False
    deadline = time.time() + 30
    while True:
        e = k.produce(leader_conn(p, fresh), "t", p, k.batch(recs))[1]
        if e != 6 or time.time() > deadline:
            break
        fresh = True
        time.sleep(0.2)
    n += per if e == 0 else 0
    if e:
        errs.setdefault(p, set()).add(e)
print(n, " ".join("p%d:%s" % (p, ",".join(map(str, sorted(es)))) for p, es in sorted(errs.items())))
PY
}
count_all() {
    timeout 60 python3 - "$CA" "$HERE" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
brokers, topics = k.metadata(c, ["t"], 1)
port_of = {b[0]: b[2] for b in brokers}
n = 0
for p, _, leader in topics["t"][1]:
    _, part = k.fetch(k.Conn(port_of[leader]), "t", p, 0)
    n += sum(len(b[2]) for b in k.read_batches(part[4]))
print(n)
PY
}
sleep 2
got=$(produce 20 2>&1 | tail -3)
[ "${got%% *}" = 120 ] && ok || bad "120 records written with acks=all" "$got"

# ── a fourth node ───────────────────────────────────────────────────────────
write_files 4 "a b c"
"$BIN" create stream nd -p "$CD" --nodes "$T/d.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "node d is made with the new file" ""
out=$("$BIN" na nodes reload 2>&1)
grep -q '^a ok' <<<"$out" && grep -q '^b ok' <<<"$out" && grep -q '^c ok' <<<"$out" && ok \
    || bad "every node reads its file again" "$out"
d_learner() { "$BIN" na nodes 2>/dev/null | awk -F'\t' '$1=="d" && $6=="learner" && $7=="up"' | grep -q .; }
wait_for 30 "d joins the controller as a learner, its link up" d_learner

# ── the voters: a b d ───────────────────────────────────────────────────────
write_files 4 "a b d"
"$BIN" na nodes reload >/dev/null 2>&1
revoted() { "$BIN" na nodes 2>/dev/null | awk -F'\t' '($1=="d" && $6=="voter") || ($1=="c" && $6=="learner")' | wc -l | grep -qx 2; }
wait_for 40 "d votes and c no longer does" revoted
wait_for 10 "and the cluster keeps a controller throughout" has_controller

# ── c drained and removed ───────────────────────────────────────────────────
out=$("$BIN" na nodes drain c --throttle 10485760 2>&1)
grep -q 'drains' <<<"$out" && ok || bad "c drains" "$out"
"$BIN" na topic create u --partitions 4 >/dev/null 2>&1
no_c() { ! "$BIN" na partitions 2>/dev/null | awk -F'\t' '{print $10}' | tr ',' '\n' | grep -qx 2000; }
wait_for 90 "c's replicas move off it" no_c
out=$("$BIN" na partitions 2>&1)
! awk -F'\t' '$1=="u" {print $10}' <<<"$out" | tr ',' '\n' | grep -qx 2000 && ok \
    || bad "a topic made while c drains has no replica on it" "$out"
[ "$(count_all)" = 120 ] && ok || bad "every record is there after the moves" "$(count_all)"
# The replicas now on d are fetched by the nodes that follow them, d's address learnt at the reload: nothing stays
# under-replicated.
full() { for n in na nb nd; do [ -z "$("$BIN" $n partitions --under-replicated 2>/dev/null | grep -v '^TOPIC')" ] || return 1; done; }
wait_for 60 "every partition fully in sync after the moves (d followed by the others)" full
# What a fleet places and drains by: a node whose replicas are all in sync says it is ready.
for n in na nb nd; do
    out=$("$BIN" stats $n 2>&1)
    grep -qx 'cluster_ready:1' <<<"$out" && grep -qx 'replicas_out_of_sync:0' <<<"$out" && ok \
        || bad "$n says it is ready once its replicas are in sync" "$(grep -E 'cluster_ready|out_of_sync' <<<"$out")"
done
out=$("$BIN" na nodes remove c 2>&1)
grep -q 'no longer one of the cluster' <<<"$out" && ok || bad "a drained c is removed" "$out"
"$BIN" na nodes 2>/dev/null | awk -F'\t' '$1=="c" {print $NF}' | grep -qx removed && ok \
    || bad "nodes says c is removed" "$("$BIN" na nodes 2>&1)"
out=$("$BIN" na nodes remove b 2>&1); rc=$?
[ $rc -ne 0 ] && grep -qE "votes for the controller|controller's leader" <<<"$out" && ok || bad "a voter is not removed" "rc $rc: $out"

# ── balance ─────────────────────────────────────────────────────────────────
out=$("$BIN" na nodes balance --dry-run 2>&1); rc=$?
[ $rc -eq 0 ] && { grep -q '^balanced' <<<"$out" || grep -q 'PLANNED' <<<"$out"; } && ok \
    || bad "a balance plans or says the cluster is balanced" "rc $rc: $out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
