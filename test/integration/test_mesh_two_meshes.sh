#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: one machine in two mesh networks at once, each with its interface, its routes and its names, and a
# third whose range overlaps one of them refused, since two networks of one machine may not share addresses.
#
# What each check would catch:
#   * a second network taking the first's routes or rules: a ping in one going out the other's interface, or failing
#   * names of one network answered by the other's stub
#   * an overlapping range taken: the third node running, its routes over the first's
#   * the refusal breaking the network that was there: the first no longer reached
#   * a node that left still holding its range: a network with the same range refused after the first node is removed
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: one machine in two mesh networks ==="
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

echo "=== Integration: one machine in two mesh networks ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshtwo
P1=$((SL_PORT_BASE + 1966)); P2=$((SL_PORT_BASE + 1967)); P3=$((SL_PORT_BASE + 1968))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-mesh2-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh work --mode control -p "$P1" --bind 10.9.0.1 --stun 0 --prefixes 100.80.0.0/16,fd7a:115c:a1e0:80::/64 -s >/dev/null 2>&1
"$BIN" create mesh home --mode control -p "$P2" --bind 10.9.0.1 --stun 0 --prefixes 100.90.0.0/16,fd7a:115c:a1e0:90::/64 -s >/dev/null 2>&1
"$BIN" create mesh twin --mode control -p "$P3" --bind 10.9.0.1 --stun 0 --prefixes 100.80.0.0/16,fd7a:115c:a1e0:99::/64 -s >/dev/null 2>&1
for p in "$P1" "$P2" "$P3"; do for _ in $(seq 1 50); do ss -ltn "sport = :$p" | grep -q LISTEN && break; sleep 0.1; done; done
KW=$("$BIN" work key create --reusable 2>&1); KH=$("$BIN" home key create --reusable 2>&1); KT=$("$BIN" twin key create --reusable 2>&1)
running() { for _ in $(seq 1 100); do "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
# This machine in both, the other machine in both as well, with other ports.
"$BIN" create mesh w1 --mode node --to "http://10.9.0.1:$P1" --join "$KW" --hostname here -p 41701 --no-dns -s >/dev/null 2>&1
"$BIN" create mesh h1 --mode node --to "http://10.9.0.1:$P2" --join "$KH" --hostname here -p 41702 --no-dns -s >/dev/null 2>&1
bcli create mesh w2 --mode node --to "http://10.9.0.1:$P1" --join "$KW" --hostname there -p 41703 --no-dns -s >/dev/null 2>&1
bcli create mesh h2 --mode node --to "http://10.9.0.1:$P2" --join "$KH" --hostname there -p 41704 --no-dns -s >/dev/null 2>&1
running "$BIN" w1; r1=$?; running "$BIN" h1; r2=$?; running bcli w2; r3=$?; running bcli h2; r4=$?
check "one machine's two nodes, one in each network, both run" '[ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ $r3 -eq 0 ] && [ $r4 -eq 0 ]' \
    "$("$BIN" w1 peers 2>&1 | head -1); $("$BIN" h1 peers 2>&1 | head -1)"
addr() { "$@" peers | head -1 | awk '{print $6}'; }
AW1=$(addr "$BIN" w1); AH1=$(addr "$BIN" h1); AW2=$(addr bcli w2); AH2=$(addr bcli h2)
check "each has an address of its own network's range" '[[ "$AW1" == 100.80.* && "$AH1" == 100.90.* && "$AW2" == 100.80.* && "$AH2" == 100.90.* ]]' "$AW1 $AH1 $AW2 $AH2"
reaches() { for _ in $(seq 1 30); do ping -c 1 -W 1 "$1" >/dev/null 2>&1 && return 0; done; return 1; }
reaches "$AW2"; r=$?
check "the other machine is reached in the first network" '[ $r -eq 0 ]' "$("$BIN" w1 peers 2>&1)"
reaches "$AH2"; r=$?
check "and in the second" '[ $r -eq 0 ]' "$("$BIN" h1 peers 2>&1)"
check "each over its own interface" '[ "$(ip route get "$AW2" | grep -o "dev [^ ]*")" = "dev sl-w1" ] && [ "$(ip route get "$AH2" | grep -o "dev [^ ]*")" = "dev sl-h1" ]' \
    "$(ip route get "$AW2"); $(ip route get "$AH2")"
if command -v dig >/dev/null 2>&1; then
    for _ in $(seq 1 60); do
        [ -n "$(dig +short +time=1 +tries=1 "@$AW1" there.work.internal 2>/dev/null | grep -v '^;')" ] &&
            [ -n "$(dig +short +time=1 +tries=1 "@$AH1" there.home.internal 2>/dev/null | grep -v '^;')" ] && break
        sleep 0.2
    done
    check "each network's stub answers its own names and not the other's" \
        '[ "$(dig +short +time=2 +tries=1 "@$AW1" there.work.internal)" = "$AW2" ] && [ "$(dig +short +time=2 +tries=1 "@$AH1" there.home.internal)" = "$AH2" ] && [ -z "$(dig +short +time=2 +tries=1 "@$AW1" there.home.internal | grep -v "^;")" ]' \
        "$(dig +short +time=2 +tries=1 "@$AW1" there.work.internal); $(dig +short +time=2 +tries=1 "@$AH1" there.home.internal)"
fi

# ─── a third network whose range is the first's ───
"$BIN" create mesh t1 --mode node --to "http://10.9.0.1:$P3" --join "$KT" --hostname here -p 41705 --no-dns -s >/dev/null 2>&1
st=""
for _ in $(seq 1 100); do st=$("$BIN" t1 peers 2>/dev/null | head -1); [[ "$st" == *" refused "* ]] && break; sleep 0.1; done
check "a network whose range overlaps one this machine is in is refused, naming whose" '[[ "$st" == *" refused "*"overlaps that of w1"*"--prefixes"* ]]' "$st"
check "and takes no address or route of the range" '! ip -4 addr show dev sl-t1 2>/dev/null | grep -q "inet 100.80" && [ "$(ip route get "$AW2" | grep -o "dev [^ ]*")" = "dev sl-w1" ]' \
    "$(ip -4 addr show dev sl-t1 2>&1); $(ip route get "$AW2")"
reaches "$AW2"; r=$?
check "the network that was there is still reached" '[ $r -eq 0 ]' "$("$BIN" w1 peers 2>&1)"
# The first node leaves; the range is free for the third.
"$BIN" stop w1 >/dev/null 2>&1; "$BIN" remove w1 >/dev/null 2>&1
"$BIN" stop t1 >/dev/null 2>&1; "$BIN" start t1 >/dev/null 2>&1
running "$BIN" t1; r=$?
check "once the first node is gone the third takes the range" '[ $r -eq 0 ] && ip -4 addr show dev sl-t1 | grep -q "inet 100.80"' \
    "$("$BIN" t1 peers 2>&1 | head -1); $(ip -4 addr show dev sl-t1 2>&1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
