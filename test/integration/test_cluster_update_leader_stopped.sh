#!/usr/bin/env bash
# `socketley cluster update` answers once this node has applied the update, as `cluster create` does: a start passed
# to a leader that loses its place before committing it is sent again, not reported as done.
#
# What it catches:
#  lost      an update a follower passed to a stopped leader, answered with success while no node applies it
#  silent    the start that is applied still answering nothing (success is silent)
set -euo pipefail
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-update-stopped-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1368))
NODES=()

echo "=== Integration: an update passed to a leader that stops ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }

cleanup() {
    set +e
    local n
    for n in "${NODES[@]}"; do
        kill -CONT "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

start() {  # name ip port [join]
    local how=(--raft-init)
    [ -n "${4:-}" ] && how=(--raft-join "$4")
    node_start "$1" --raft-listen "$2:$3" "${how[@]}" --raft-insecure --raft-name "$1"
}
start a 127.0.0.1 $PB
start b 127.0.0.2 $((PB+1)) 127.0.0.1:$PB
start c 127.0.0.3 $((PB+2)) 127.0.0.1:$PB
if wait_for 30 '[ "$(voters a)" = 3 ] && [ "$(voters b)" = 3 ] && [ "$(voters c)" = 3 ]'; then ok; else bad "the three nodes never became voters"; fi
if wait_for 30 'leader_of a b c >/dev/null'; then ok; else bad "no leader was elected"; fi
lead=$(leader_of a b c)
asker=b; [ "$lead" = b ] && asker=c

# The leader stopped as it would be by a stall: the follower still names it and passes the update on to it.
kill -STOP "$(cat "$T/$lead.pid")"
out=$(as "$asker" cluster update --binary "$BIN" 2>&1) && rc=0 || rc=$?
if [ "$rc" = 0 ] && [ -z "$out" ]; then ok; else bad "cluster update --binary with the leader stopped: exit $rc, said: $out"; fi
# Answered once applied here, so the asker says the update at once, without a wait.
status=$(as "$asker" cluster update --status 2>&1)
if echo "$status" | has "update to"; then ok; else bad "the answered update is not this node's: $status"; fi
kill -CONT "$(cat "$T/$lead.pid")"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
