#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --nodes with --fsync interval, a follower losing power just after it took writes from the log.
# Under interval a task's line and its documents reach the disk within five seconds of the answer; how far the node
# ran the log (raft-applied) must not reach it before them, or the node starts again past entries whose tasks its
# disk never held and lacks their documents for good, though the log has them.  The follower's directory lies on a
# dm-flakey device (lib_power_cut.sh); the cut comes at once after the writes are acknowledged.
# Needs sudo without a password and dm-flakey; skipped without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * raft-applied written with its own fsync as each entry is taken, ahead of the task lines it stands for
#   * a follower that does not run the log's entries again from its older position after the cut
#   * a write applied twice on a node, or the nodes ending with different documents
#
# Not seen red: on ext4 in its ordered mode the fsync of raft-applied itself commits the journal and with it the lines
# appended to tasks.log, so dev's order (the position synced as each entry is taken) loses nothing here either.  The
# order is wrong on a filesystem that does not do that (XFS, ext4 data=writeback, btrfs); this file holds the outcome
# -- nothing acknowledged is missing on the node that lost power -- wherever it is run.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_power_cut.sh"

echo "=== Integration: a search cluster, a node losing power between its position and its tasks ==="
pc_need || exit 0

daemon_isolate search_nodes_interval_cut
T="$SOCKETLEY_TMPD"
declare -A PORT=([a]=$((SL_PORT_BASE+1974)) [b]=$((SL_PORT_BASE+1975)) [c]=$((SL_PORT_BASE+1976)))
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
    "$BIN" create search s$n -p "${PORT[$n]}" --keys "$T/keys" --dir "${PC_MNT[$n]}/s" --nodes "$T/nodes-$n" --fsync interval -s >/dev/null 2>&1 ||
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
sleep 6; sync   # the index made, its tick past and all of it on every disk: what the cut takes is the writes after

F=$(for n in a b c; do [ $n != "$L" ] && { echo $n; break; }; done)
acked=$(for i in $(seq 1 15); do write "${PORT[$L]}" $i; done | tr '\n' ' ')
same "the writes are acknowledged" "$(echo $acked | wc -w)" "15"
same "and the follower holds them before the cut" "$(wait_docs "${PORT[$F]}" r 16 100)" "16"
power_cut "$F"
crash_and_remount "$F"
for n in a b c; do up $n; done
L=$(wait_leader a b c)
same "a leader again after the cut" "$([ "$L" != none ] && echo yes)" "yes"
for n in a b c; do wait_docs "${PORT[$n]}" r 16 300 >/dev/null; done
same "every acknowledged document is on the node that lost power" "$(missing_on $F $acked)" ""
counts=$(for n in a b c; do count_on $n; done | sort -u | tr '\n' ' ')
same "and the nodes hold the same documents, none twice" "$counts" "16 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
