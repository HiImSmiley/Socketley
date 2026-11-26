#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# A daemon killed with -9 leaves its listeners to its io_uring, which the
# kernel tears down after the process is gone: for a moment its control socket
# still takes connections into a backlog nobody accepts, and its Raft port is
# still bound.  A daemon started again at once (a supervisor's restart, a test's
# node_start) took the first for a daemon of its own already serving and exited
# 0 without serving -- test_raft_cluster's "node p2 never came up", 8 restarts in
# 12 on the jetson -- and could find the second in use.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  plain daemon   a restart right after kill -9 that exits without serving
#  raft node      the same for a Raft member with its WAL and peer port, and a
#                 restarted member that does not rejoin as a follower
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-restart-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1760))
NODES=()
ROUNDS=${ROUNDS:-8}

echo "=== Integration: a daemon started again at once after kill -9 ==="

ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }

cleanup() {
    set +e
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

# Start $1 again with the rest of the flags and say whether it serves: its own "daemon started" and a ping answered.
again() {
    local n=$1; shift
    mkdir -p "$T/$n/home"
    local before; before=$(grep -c "daemon started" "$T/$n.log" 2>/dev/null || true)
    HOME="$T/$n/home" SOCKETLEY_SOCKET="$(sock "$n")" "$BIN" daemon "$@" >>"$T/$n.log" 2>&1 &
    echo $! >"$T/$n.pid"
    local i now
    for i in $(seq 1 100); do
        now=$(grep -c "daemon started" "$T/$n.log" 2>/dev/null || true)
        [ "${now:-0}" -gt "${before:-0}" ] && as "$n" ping >/dev/null 2>&1 && return 0
        kill -0 "$(cat "$T/$n.pid")" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}
kill9() { kill -9 "$(cat "$T/$1.pid")" 2>/dev/null || true; wait "$(cat "$T/$1.pid")" 2>/dev/null || true; }

# ─── a plain daemon ─────────────────────────────────────────────────────────
NODES+=(plain)
again plain || { echo "  FATAL: the first daemon never came up"; exit 2; }
down=0
for r in $(seq 1 "$ROUNDS"); do
    kill9 plain
    again plain || { down=$((down+1)); echo "    round $r: $(tail -1 "$T/plain.log")"; }
done
if [ "$down" = 0 ]; then ok; else bad "$down of $ROUNDS restarts right after kill -9 did not serve"; fi

# ─── a Raft member ──────────────────────────────────────────────────────────
node_start p1 --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name p1
node_start p2 --raft-listen 127.0.0.1:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name p2
if wait_for 20 "grep -q \"promoted to voter\" $T/p2.log"; then ok; else bad "p2 never became a voter"; fi
down=0
for r in $(seq 1 "$ROUNDS"); do
    kill9 p2
    again p2 --raft-listen 127.0.0.1:$((PB+1)) --raft-insecure --raft-name p2 \
        || { down=$((down+1)); echo "    round $r: $(tail -1 "$T/p2.log")"; }
done
if [ "$down" = 0 ]; then ok; else bad "$down of $ROUNDS restarts of a Raft member right after kill -9 did not serve"; fi
if wait_for 10 '[ "$(role p2)" = follower ] && [ "$(leader p2)" = "$(myid p1)" ]'; then ok
else bad "the restarted p2 did not rejoin as p1's follower (role $(role p2))"; fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
