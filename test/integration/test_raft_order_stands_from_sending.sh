#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# A daemon tells the worker of a cache replica what it is every tick, and each word stands for the lease the daemon
# still held when it sent it.  A worker that was busy reads those words late.  Counted from the reading, a word
# three seconds old gave the worker three more seconds as the primary, after the daemon's lease had run out and the
# cluster was free to promote another replica: two primaries.
#
# What each check would catch:
#   * taken    the primary's worker, back after its daemon went silent for longer than a lease, taking a write on
#              the strength of the words that lay unread in its socket
#   * role     the same worker calling itself the primary in its own stats
#   * back     the fix fencing a replica for good: with its daemon back, the cluster has one primary again
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-ordersent-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1900))
CB=$((SL_PORT_BASE + 1800))
NODES=()
RAFT_COMPACT_EVERY=1000
STOPPED=()

echo "=== Integration: a replica's order stands from when the daemon sent it ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }

cleanup() {
    set +e
    local n p
    for p in "${STOPPED[@]}"; do kill -CONT "$p" 2>/dev/null; done
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

. "$HERE/lib_raft_cache.sh"

# Two daemons in one Raft cluster, and a cache with a replica on each.
start_member 1 --raft-init
start_member 2 --raft-join 127.0.0.1:"$PB"
formed() { [ "$(voters 1)" = 2 ] && [ "$(voters 2)" = 2 ] && [ -n "$(leader 1)" ] && [ "$(leader 1)" = "$(leader 2)" ]; }
check 'wait_for 25 formed' "two daemons did not agree on two voters and one leader within 25 s"
out=$(as 1 cluster create cache c -p "$((CB / 10)){node}" --replicas 2 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ] && [ -z "$out" ]' "cluster create cache: exit $rc, output: $out"
one_primary() { local p; p=$(leading 1 2); [ -n "$p" ] && [ "$(count_of "$p")" = 1 ]; }
check 'wait_for 30 one_primary' "the cache does not have exactly one primary within 30 s"
P=$(leading 1 2)
check 'wait_for 30 "settled_on $P $(cstat "$P" cluster_epoch) 1 2"' "the replicas did not settle on node $P"
check '[ "$(takers before "$P")" = "$P" ]' "the primary on node $P does not take a write before anything is stopped"

worker=$(cstat "$P" pid)
daemon=$(cat "$T/$P.pid")
check '[ -n "$worker" ] && [ "$worker" != "$daemon" ]' "the primary's worker has no pid of its own: '$worker'"

# The worker stops reading; its daemon goes on sending for a second, then falls silent for two leases.
kill -STOP "$worker"; STOPPED+=("$worker")
sleep 1
kill -STOP "$daemon"; STOPPED+=("$daemon")
sleep 7
kill -CONT "$worker"
sleep 0.3
took=$(takers late "$P")
check '[ -z "$took" ]' "taken: the worker took a write 7 s after its daemon's last word, on a lease of 3 s"
# Its stats come through the daemon, so its own word for what it is is read off a client's connection.
said=$(cmd "$(target "$P")" "get probe-before-0" 2>&1 || true)
check '[[ "$said" == *"no cluster lease"* ]]' "role: a read of the worker 7 s after its daemon's last word answered: $said"

kill -CONT "$daemon"
STOPPED=()
check 'wait_for 40 one_primary' "back: with the daemon running again the cache has no single primary within 40 s"
NEW=$(leading 1 2)
check '[ "$(takers after "$NEW")" = "$NEW" ]' "back: the primary on node $NEW takes no write"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
