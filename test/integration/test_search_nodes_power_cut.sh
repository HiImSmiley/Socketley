#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes, a power cut of two nodes of three at once -- what the cluster acknowledged is on every
# node after it.  Each node's directory (its indexes and its Raft log) lies on a dm-flakey device of its own
# (lib_power_cut.sh); the cut makes two devices drop every write from one moment, the processes are killed and those
# filesystems unmounted (what was only in their page cache gone), then mounted again and the nodes started.
#   followers  all three up, the two followers cut: the leader's disk keeps it all, and it brings them up again;
#   leader     one node stopped, the leader and the other follower take the writes and are cut together, so the
#              writes are only on those two disks; the stopped node and the follower come back first and elect a
#              leader of their own, the old leader after them -- an entry it alone held is overwritten then.
# A write the majority cannot hold (the follower frozen, the third node stopped) must not be acknowledged.
# Needs sudo without a password and dm-flakey; skipped without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the Raft log's records answered before their fsync (an entry acknowledged, then gone from both cut disks; the
#     node that was stopped never gets it, so the nodes end apart)
#   * a leader that answers a write before a majority holds it (acknowledged with the follower frozen, then lost to
#     the follower's leadership after the cut)
#   * a node that does not start on its disk after the cut, or a cluster that elects no leader again
#   * a write applied twice on a node, or the nodes ending with different documents
#
# RED: the Raft log's fsync taken out (raft_storage.cpp, a write of nothing in its place): "leader: every
# acknowledged document is on every node" fails. RED: a proposal not held until it is committed (search_nodes.cpp
# cluster_propose): "a write the majority does not hold is not acknowledged" fails.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_power_cut.sh"

echo "=== Integration: a search cluster, two nodes of three losing power at once ==="
pc_need || exit 0

daemon_isolate search_nodes_power_cut
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1971)) [b]=$((SL_PORT_BASE+1972)) [c]=$((SL_PORT_BASE+1973)))
worker() { ss -ltnpH "sport = :${PORT[$1]}" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "${SOCKETLEY_DPID:-0}" | head -1; }
cleanup() {
    local n p
    for n in a b c; do p=$(worker $n); [ -n "$p" ] && kill -CONT "$p" 2>/dev/null; done
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
search_keys "$T/keys"
for n in a b c; do pc_make $n "$T/$n" || { bad "$n: device" "dm-flakey"; exit 1; }; done

daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m http://127.0.0.1:${PORT[$m]}"; done; echo "key clusterNodeKey0123456789"; } > "$T/nodes-$n"
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "${PC_MNT[$n]}/s" --nodes "$T/nodes-$n" --fsync always -s >/dev/null 2>&1 ||
        bad "create $n" "$(tail -3 "$SOCKETLEY_DLOG")"
done
# The leader as the nodes answer now, not as a figure names it (stats lag a publish): the node that takes a write
# (an index deletion of nothing, a task that fails and changes nothing) where a follower answers 307, none 503.
leader() {
    local n
    for n in "$@"; do
        [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 -X DELETE -H "Authorization: Bearer $SKEY" \
            "http://127.0.0.1:${PORT[$n]}/indexes/zz-probe")" = 202 ] && { echo $n; return; }
    done
    echo none
}
wait_leader() { local _ L; for _ in $(seq 1 150); do L=$(leader "$@"); [ "$L" != none ] && { echo $L; return; }; sleep 0.2; done; echo none; }
# write <port> <id> <tries of 0.05 s>: one document; prints its id when the task succeeded within the tries.
write() {
    local t s="" _
    t=$(api "$1" POST /indexes/r/documents --data "[{\"id\":$2,\"v\":\"v$2\"}]" --max-time 5 | task_of)
    [ -n "$t" ] || return 0
    for _ in $(seq 1 "${3:-200}"); do
        s=$(api "$1" GET "/tasks/$t" --max-time 2 | jq_py 'print(d.get("status",""))')
        [ "$s" = succeeded ] && { echo "$2"; return 0; }
        [ "$s" = failed ] && return 0
        sleep 0.05
    done
}
missing_on() {   # missing_on <node> <ids...>: the ids the node does not hold
    local n=$1 i out=""; shift
    for i in "$@"; do [ "$(api "${PORT[$n]}" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] || out="$out $i"; done
    echo "${out# }"
}
count_on() { api "${PORT[$1]}" GET /indexes/r/stats | jq_py 'print(d.get("numberOfDocuments",""))'; }
# The cut: the named devices drop every write, then the daemon and every worker go (SIGKILL takes a frozen one too);
# those filesystems unmounted and mounted again as their disks hold them.
power_cut() {
    pc_cut "$@" || bad "drop writes" "dmsetup"
}
crash_and_remount() {
    local n p
    for n in a b c; do p=$(worker $n); [ -n "$p" ] && kill -9 "$p" 2>/dev/null; done
    kill -9 "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    for n in "$@"; do pc_unmount $n || bad "$n: unmount" "the mount stayed busy"; done
    for n in "$@"; do pc_restore $n || bad "$n: mount again" "the device did not mount after the cut"; done
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
}
up() { wait_health "${PORT[$1]}" || { "$BIN" start s$1 >/dev/null 2>&1; wait_health "${PORT[$1]}"; }; }

L=$(wait_leader a b c)
same "a leader is elected" "$([ "$L" != none ] && echo yes)" "yes"
[ "$L" = none ] && exit 1
base=$(write "${PORT[$L]}" 0)
same "a first write is on every node" "$base $(for n in a b c; do wait_docs "${PORT[$n]}" r 1; done | tr '\n' ' ')" "0 1 1 1 "
sync   # the index made and settled on every disk, so what a cut takes is the writes after

# ── followers: all three up, the two followers cut ──────────────────────────
acked=$(for i in $(seq 1 15); do write "${PORT[$L]}" $i; done | tr '\n' ' ')
FS=$(for n in a b c; do [ $n != "$L" ] && echo $n; done | tr '\n' ' ')
power_cut $FS
crash_and_remount $FS
for n in a b c; do up $n; done
L=$(wait_leader a b c)
same "followers: a leader again after the cut" "$([ "$L" != none ] && echo yes)" "yes"
same "followers: the writes acknowledged" "$(echo $acked | wc -w)" "15"
for n in a b c; do wait_docs "${PORT[$n]}" r 16 300 >/dev/null; done
same "followers: every acknowledged document is on every node" "$(for n in a b c; do echo "$n:$(missing_on $n $acked)"; done | tr '\n' ' ')" "a: b: c: "

# ── leader: one node stopped, the leader and a follower take the writes, both cut ──
L=$(wait_leader a b c)
X=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
F=$(for n in a b c; do [ $n != "$L" ] && [ $n != "$X" ] && echo $n; done)
"$BIN" stop s$X >/dev/null 2>&1
acked2=$(for i in $(seq 21 40); do write "${PORT[$L]}" $i; done | tr '\n' ' ')
same "leader: the writes with two nodes of three acknowledged" "$(echo $acked2 | wc -w)" "20"
# The follower frozen: the leader alone holds what it is sent now, which is no majority.
fpid=$(worker $F); kill -STOP "$fpid"
lone=$(for i in 51 52 53; do write "${PORT[$L]}" $i 40; done | tr '\n' ' ')
same "a write the majority does not hold is not acknowledged" "$lone" ""
power_cut "$L" "$F"
# The old leader kept down when the daemon comes back (its device drops what the stop writes), to start last.
"$BIN" stop s$L >/dev/null 2>&1
crash_and_remount "$L" "$F"
up "$F"; "$BIN" start s$X >/dev/null 2>&1; up "$X"
L2=$(wait_leader "$X" "$F")
same "leader: the stopped node and the follower elect a leader" "$([ "$L2" != none ] && echo yes)" "yes"
same "and take a write of their own" "$(write "${PORT[$L2]}" 60)" "60"
"$BIN" start s$L >/dev/null 2>&1; up "$L"
all="0 $acked $acked2 60"
for n in a b c; do wait_docs "${PORT[$n]}" r "$(echo $all | wc -w)" 300 >/dev/null; done
same "leader: every acknowledged document is on every node" "$(for n in a b c; do echo "$n:$(missing_on $n $all)"; done | tr '\n' ' ')" "a: b: c: "
counts=$(for n in a b c; do count_on $n; done | sort -u | tr '\n' ' ')
same "and the nodes hold the same documents, none twice" "$counts" "$(echo $all | wc -w) "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
