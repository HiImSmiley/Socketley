#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# A runtime created with --replicas <n>..<max> is given one more replica by the
# leader once every replica has run at its --cpu for a while, and gives one
# back once none has.  Two daemons on the loopback, each in a delegated scope
# of its own so its runtimes have cgroups that throttle them; the windows are
# shortened through SOCKETLEY_RAFT_SCALE_UP_MS and SOCKETLEY_RAFT_SCALE_DOWN_MS.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  up      a replica held to its --cpu that the node never reports tight, or a
#          leader that never adds one; one added past the range's top
#  down    a replica kept once the load is gone, or one taken below the bottom
#  scale   cluster scale outside the range taken, which the snapshot refuses
set -euo pipefail
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
if ! command -v systemd-run >/dev/null || ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "  SKIP: no systemd user manager that delegates a scope (systemd-run --user --scope -p Delegate=yes)"
    exit 0
fi

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-autoscale-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 2240))
NODES=()
LOAD=""

echo "=== Integration: a ranged cluster runtime scales with its load ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }

cleanup() {
    set +e
    [ -n "$LOAD" ] && kill "$LOAD" 2>/dev/null
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

# A node in a delegated scope of its own, so `--cpu` holds its runtimes.
scoped_node() {
    local n=$1; shift
    mkdir -p "$T/$n/home"
    HOME="$T/$n/home" SOCKETLEY_SOCKET="$(sock "$n")" SOCKETLEY_RAFT_SCALE_UP_MS=2000 SOCKETLEY_RAFT_SCALE_DOWN_MS=4000 \
        systemd-run --user --scope -q -p Delegate=yes "$BIN" daemon "$@" >> "$T/$n.log" 2>&1 &
    echo $! > "$T/$n.pid"
    NODES+=("$n")
    wait_for 10 "has 'daemon started' '$T/$n.log'" || { echo "  FAIL: node $n never started: $(tail -3 "$T/$n.log")"; exit 1; }
}
holders() { as a cluster placement 2>/dev/null | awk -v n="$1" '$1 == n { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }' | xargs -n1 2>/dev/null | grep -vx -- - | sort | xargs; }
count() { holders "$1" | wc -w; }

scoped_node a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a --raft-capacity 2G,4
if ! has "each runtime runs in a cgroup of its own" "$T/a.log"; then
    echo "  SKIP: the scope gave the daemon no cgroup for its runtimes: $(grep 'cgroups' "$T/a.log" | head -1)"
    exit 0
fi
scoped_node b --raft-listen 127.0.0.2:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b --raft-capacity 2G,4
if wait_for 30 '[ "$(voters a)" = 2 ] && as a cluster nodes | has "^b "'; then ok; else bad "b never joined"; fi

P=$((PB+10))
as a cluster create server burn -p $P --bind "{node.addr}" --cpu 0.05 --replicas 1..2
if wait_for 15 '[ "$(count burn)" = 1 ]'; then ok; else bad "burn did not start with one replica: $(holders burn)"; fi
out=$(as a cluster scale burn 3 2>&1) && rc=0 || rc=$?
if [ "$rc" != 0 ] && has "between 1 and 2" <<<"$out"; then ok; else bad "a scale past the range was taken: exit $rc, $out"; fi

# Load on the one replica: four senders as fast as it reads, far past a twentieth of a core.
first=$(holders burn)
addr=127.0.0.1; [ "$first" = b ] && addr=127.0.0.2
python3 - "$addr" "$P" "$T/stop" <<'PY' &
import os, socket, sys, threading
host, port, stop = sys.argv[1], int(sys.argv[2]), sys.argv[3]
line = b"x" * 120 + b"\n"
def send():
    while not os.path.exists(stop):
        try:
            s = socket.create_connection((host, port), 2)
            while not os.path.exists(stop):
                s.sendall(line * 512)
        except OSError:
            pass
ts = [threading.Thread(target=send, daemon=True) for _ in range(4)]
[t.start() for t in ts]
[t.join() for t in ts]
PY
LOAD=$!
if wait_for 90 '[ "$(count burn)" = 2 ]'; then ok; else bad "a replica held to its --cpu got no second one: $(holders burn); $(as a cluster nodes)"; fi
sleep 8
if [ "$(count burn)" = 2 ]; then ok; else bad "the range's top of two was passed: $(holders burn)"; fi

touch "$T/stop"; kill "$LOAD" 2>/dev/null || true; wait "$LOAD" 2>/dev/null || true; LOAD=""
if wait_for 90 '[ "$(count burn)" = 1 ]'; then ok; else bad "the second replica stayed once the load was gone: $(holders burn)"; fi
sleep 10
if [ "$(count burn)" = 1 ]; then ok; else bad "the range's bottom of one was passed: $(holders burn)"; fi

echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ]
