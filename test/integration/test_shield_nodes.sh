#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets, state directories and port window
# Integration test: two shields of --nodes, each with its own daemon in its own network namespace, and a client in a
# third. A ban at one is a ban at the other; an unban too; a node that was away is given what it missed; the other
# node's address is never banned.
#
# What each check would catch:
#   * a ban kept at the node that made it, so a scanner moves on to the next machine
#   * an unban that leaves the other node refusing
#   * a node that reconnects without the bans made while it was away
#   * a node's own address banned by a ban another node sent, which would cut the two apart
#   * a ban sent back and forth between the nodes without end
#   * a network's ban sent as what a narrower entry at its first address holds, a list's (so not at all) or a shorter
#     ban's (so with that one's time)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: shields of --nodes ==="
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
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: shields of --nodes ==="
ip link set lo up
daemon_isolate shieldnodes
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1960)); NP=$((SL_PORT_BASE + 1961)); SP=$((SL_PORT_BASE + 1962))
A=10.81.0.1; B=10.81.0.2

# B's namespace and the client's, each on a veth to a bridge here.
unshare -n sleep 100000 &
NSB=$!
unshare -n sleep 100000 &
NSC=$!
TMPB=$(mktemp -d /tmp/socketley-shieldb-XXXXXX)
mkdir -p "$TMPB/home"
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" "$NSC" 2>/dev/null
    wait "$NSB" "$NSC" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
sleep 0.2
ip link add sbr type bridge
ip addr add "$A/16" dev sbr
ip link set sbr up
ip link add snb0 type veth peer name snb1 netns "/proc/$NSB/ns/net"
ip link add snc0 type veth peer name snc1 netns "/proc/$NSC/ns/net"
for l in snb0 snc0; do ip link set "$l" master sbr; ip link set "$l" up; done
inb() { nsenter -t "$NSB" -n -- "$@"; }
inc() { nsenter -t "$NSC" -n -- "$@"; }
inb ip link set lo up; inb ip addr add "$B/16" dev snb1; inb ip link set snb1 up
inc ip link set lo up
for a in 10.81.0.3 10.81.0.4 10.81.0.5 10.81.0.7 10.81.0.9; do inc ip addr add "$a/16" dev snc1; done
inc ip link set snc1 up

for n in a b; do
    { echo "self $n"; echo "node a $A:$P $A:$NP"; echo "node b $B:$P $B:$NP"; echo "key shield nodesKeyForTheShieldTest0123"; } > "$T/nodes-$n"
done
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
grep -q "daemon started" "$TMPB/daemon.log" || { echo "  FATAL: the second daemon never came up"; tail -5 "$TMPB/daemon.log"; exit 2; }
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }

mkdir -p "$T/site"; echo hello > "$T/site/index.html"
echo 10.81.0.6 > "$T/drop-a.txt"
out=$("$BIN" create shield sh -p "$P" --nodes "$T/nodes-a" --blocklist "$T/drop-a.txt" -s 2>&1); check "shield a is made" "$out" ""
out=$(bcli create shield sh -p "$P" --nodes "$T/nodes-b" -s 2>&1); check "shield b is made" "$out" ""
"$BIN" create web site -p "$SP" --bind "$A" --root "$T/site" --shield sh -s >/dev/null 2>&1
bcli create web site -p "$SP" --bind "$B" --root "$T/site" --shield sh -s >/dev/null 2>&1
up=""; for _ in $(seq 1 100); do up=$("$BIN" stats sh 2>&1 | grep '^node b:'); [ "$up" = "node b:up" ] && break; sleep 0.1; done
check "a links to b" "$up" "node b:up"
# The link's first full exchange (each second's tick sends every ban once a link is up) done, so what follows must
# travel as a ban of its own.
sleep 2

get() { local o rc; o=$(inc curl -s -m 3 --interface "$1" "http://$2:$SP/index.html"); rc=$?; case $rc in 0) echo "$o" ;; 52|56) echo closed ;; *) echo "rc=$rc" ;; esac; }
until_is() { local r; for _ in $(seq 1 50); do r=$(get "$2" "$3"); [ "$r" = "$1" ] && break; sleep 0.1; done; echo "$r"; }
check "before a ban the client is served at b" "$(get 10.81.0.3 $B)" hello

"$BIN" sh ban 10.81.0.3 1h >/dev/null 2>&1
check "a ban at a is a ban at b" "$(until_is closed 10.81.0.3 $B)" closed
has "b says it came from a node" "$(bcli sh why 10.81.0.3 2>&1)" "banned as 10.81.0.3, node from a"
has "a counts one sent" "$("$BIN" stats sh 2>&1)" "^to_nodes:[1-9]"
sleep 1
check "and the ban is not sent back and forth" "$("$BIN" stats sh 2>&1 | sed -n 's/^from_nodes://p')" 0

"$BIN" sh unban 10.81.0.3 >/dev/null 2>&1
check "an unban at a lifts it at b" "$(until_is hello 10.81.0.3 $B)" hello

# A network banned by hand whose first address a's list names alone: b is told of the network.
"$BIN" sh ban 10.81.0.6/31 1h >/dev/null 2>&1
check "a network's ban reaches b past a list entry at its first address" "$(until_is closed 10.81.0.7 $B)" closed
# A network banned by hand over a 10-minute ban of its first address: b holds the network's hour, not the 10 minutes.
"$BIN" sh ban 10.81.0.8 10m >/dev/null 2>&1
"$BIN" sh ban 10.81.0.8/31 1h >/dev/null 2>&1
until_is closed 10.81.0.9 $B >/dev/null
has "b holds the network's own time" "$(bcli sh why 10.81.0.9 2>&1)" "banned as 10.81.0.8/31, node from a[^,]*, (59m|1h)"

has "b never bans a's address" "$(bcli sh ban $A 2>&1)" "never banned \(a node of --nodes\)"
# b away, a bans; b back, and given what it missed.
bcli stop sh >/dev/null 2>&1
sleep 0.5
"$BIN" sh ban 10.81.0.4 1h >/dev/null 2>&1
bcli start sh >/dev/null 2>&1
check "a node that was away is given the bans it missed" "$(until_is closed 10.81.0.4 $B)" closed
check "and only those: another address is served" "$(get 10.81.0.5 $B)" hello

[ "$FAIL" -gt 0 ] && { tail -6 "$SOCKETLEY_DLOG" | sed 's/^/    a: /'; tail -6 "$TMPB/daemon.log" | sed 's/^/    b: /'; }
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
