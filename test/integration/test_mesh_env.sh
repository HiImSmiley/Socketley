#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a node created with no --to and no --join takes both from SOCKETLEY_MESH_TO and
# SOCKETLEY_MESH_JOIN of its daemon's environment, the way a container is told its network where it is started.
#
#   this namespace: coordination 203.0.113.1 -- bridge -- machine b 203.0.113.2 (environment set)
#                                                      -- machine c 203.0.113.3 (environment naming a dead address)
#
# What each check would catch:
#   * the environment not read: the node refused for want of --to, or never among the coordination's nodes
#   * the key written into the runtime's kept flags, where the environment was to be the one place that holds it
#   * the environment winning over a flag: a node given --to and --join that still dials what the environment names
#   * a node with neither flag nor environment started anyway, or refused without saying what it wants
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node joins from its daemon's environment ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }

echo "=== Integration: a mesh node joins from its daemon's environment ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshenv
PC=$((SL_PORT_BASE + 1960))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
unshare -n sleep 100000 &
NSC=$!
for _ in $(seq 1 50); do [ -e "/proc/$NSB/ns/net" ] && [ -e "/proc/$NSC/ns/net" ] && break; sleep 0.1; done
sleep 0.2
ip link add br0 type bridge
ip addr add 203.0.113.1/24 dev br0
ip link set br0 up
n=2
for ns in "$NSB" "$NSC"; do
    ip link add "v$n" type veth peer name e0 netns "/proc/$ns/ns/net"
    ip link set "v$n" master br0
    ip link set "v$n" up
    nsenter -t "$ns" -n -- ip link set lo up
    nsenter -t "$ns" -n -- ip addr add "203.0.113.$n/24" dev e0
    nsenter -t "$ns" -n -- ip link set e0 up
    n=$((n + 1))
done

TMPB=$(mktemp -d /tmp/socketley-meshenv-b-XXXXXX); mkdir -p "$TMPB/home"
TMPC=$(mktemp -d /tmp/socketley-meshenv-c-XXXXXX); mkdir -p "$TMPC/home"
bcli() { nsenter -t "$NSB" -n -- env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
ccli() { nsenter -t "$NSC" -n -- env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" "$BIN" "$@"; }
DPIDB=""; DPIDC=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    [ -n "$DPIDC" ] && kill "$DPIDC" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    daemon_sweep "$TMPC/daemon.sock" 2>/dev/null
    kill "$NSB" "$NSC" 2>/dev/null
    rm -rf "$TMPB" "$TMPC"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
check "the coordination hands out a key" '[[ "$K" == *.*.* ]]' "$K"

# Machine b: the environment names the coordination and the key.
nsenter -t "$NSB" -n -- env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" \
    SOCKETLEY_MESH_TO="http://203.0.113.1:$PC" SOCKETLEY_MESH_JOIN="$K" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
# Machine c: the environment names an address nothing answers at, and a key that is none.
nsenter -t "$NSC" -n -- env HOME="$TMPC/home" SOCKETLEY_SOCKET="$TMPC/daemon.sock" \
    SOCKETLEY_MESH_TO="http://203.0.113.99:$PC" SOCKETLEY_MESH_JOIN="no.such.key" "$BIN" daemon >>"$TMPC/daemon.log" 2>&1 &
DPIDC=$!
for _ in $(seq 1 100); do
    grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && grep -q "daemon started" "$TMPC/daemon.log" 2>/dev/null && break
    sleep 0.1
done

joined() {   # joined <name>: the coordination lists the node within ten seconds
    for _ in $(seq 1 100); do "$BIN" home show "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done
    return 1
}
out=$(bcli create mesh pod --mode node --hostname pod -s 2>&1); rc=$?
check "a node with no --to and no --join is created where the environment holds both" '[ "$rc" = 0 ]' "rc $rc: $out"
check "and joins the coordination the environment names" 'joined pod' "$("$BIN" home ls 2>&1); $(tail -5 "$TMPB/daemon.log")"
APOD=$("$BIN" home show pod 2>/dev/null | sed -n 's/^address: *//p' | head -1)
check "and has an address of the network" '[ -n "$APOD" ]' "$("$BIN" home show pod 2>&1)"
kept=$(grep -rl -- "$K" "$TMPB" 2>/dev/null | grep -v '/mesh/pod/' || true)
check "the key is in no kept flag of the runtime: the environment is the one place that holds it" '[ -z "$kept" ]' "$kept"
check "show names no --join for it" '! bcli show pod 2>&1 | grep -q -- "$K"' "$(bcli show pod 2>&1 | head -20)"

# A flag is what was asked for here; the environment is what is asked for where nothing was.
out=$(ccli create mesh flagged --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname flagged -s 2>&1); rc=$?
check "a node given --to and --join is created beside an environment naming others" '[ "$rc" = 0 ]' "rc $rc: $out"
check "and joins what its flags name, not what the environment does" 'joined flagged' "$("$BIN" home ls 2>&1); $(tail -5 "$TMPC/daemon.log")"

# No flag and no environment: the main daemon has neither.
out=$("$BIN" create mesh bare --mode node --hostname bare -s 2>&1); rc=$?
check "a node with neither is refused, told of the flag and of the variable" \
    '[ "$rc" -ne 0 ] && [[ "$out" == *"a node needs --to"* && "$out" == *"SOCKETLEY_MESH_TO"* ]]' "rc $rc: $out"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
