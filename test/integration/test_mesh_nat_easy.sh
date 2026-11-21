#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: two mesh nodes, each behind a NAT router of its own that masquerades (a mapping that keeps the
# port and does not depend on the far end, a filter that does: what most home routers are), find a direct way to each
# other by disco on their WireGuard ports, the relay carrying only the call-me-maybe that lets both ping at once.
#
# What each check would catch:
#   * disco not on the WireGuard port, or no hole punched: each node's path to the other is "direct", its endpoint the
#     other router's public address
#   * the coordination not passing on the address it sees a link come from: without it, neither knows where the other
#     is outside its NAT, and both stay on the relay
#   * pings through the direct way: and the relay's packet count stands still while they run
# SKIP without nft.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: mesh nodes behind two NATs find each other ==="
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

echo "=== Integration: mesh nodes behind two NATs find each other ==="
ip link set lo up
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is required"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshnat
PC=$((SL_PORT_BASE + 1980))
unset SOCKETLEY_CONFIG

# The sleeper's output goes elsewhere, or it holds the command substitution's pipe open and $(ns) never returns.
ns() { unshare -n sleep 100000 >/dev/null 2>&1 & echo $!; }
RA=$(ns); RB=$(ns); NA=$(ns); NB=$(ns)
sleep 0.3
inns() { local p=$1; shift; nsenter -t "$p" -n -- "$@"; }
for p in $RA $RB $NA $NB; do inns "$p" ip link set lo up; done
# The internet: this namespace, routing between the two routers' public networks.
ip link add wa0 type veth peer name wa1 netns "/proc/$RA/ns/net"
ip link add wb0 type veth peer name wb1 netns "/proc/$RB/ns/net"
ip addr add 192.0.2.1/24 dev wa0; ip link set wa0 up
ip addr add 198.51.100.1/24 dev wb0; ip link set wb0 up
echo 1 > /proc/sys/net/ipv4/ip_forward
# Each router: its public side, its LAN, and masquerade out of the public side.
nat() {   # router node pub-ip pub-gw lan-net
    local r=$1 n=$2 pub=$3 gw=$4 lan=$5 wan=$6
    ip link add "l$wan" netns "/proc/$r/ns/net" type veth peer name "n$wan" netns "/proc/$n/ns/net"
    inns "$r" ip addr add "$pub/24" dev "$wan"; inns "$r" ip link set "$wan" up
    inns "$r" ip route add default via "$gw"
    inns "$r" ip addr add "$lan.1/24" dev "l$wan"; inns "$r" ip link set "l$wan" up
    inns "$r" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
    inns "$r" nft add table ip nat
    inns "$r" nft add chain ip nat post '{ type nat hook postrouting priority 100 ; }'
    inns "$r" nft add rule ip nat post oifname "$wan" masquerade
    # What comes in unasked from the public side is dropped, as a home router does. Taken in by the router's own stack, a
    # far node's first ping would sit in conntrack under the tuple this node's mapping wants, and masquerade would give
    # the node another port: a mapping that depends on the far end, the hard NAT that disco without STUN cannot cross.
    inns "$r" nft add table inet filter
    inns "$r" nft add chain inet filter in '{ type filter hook input priority 0 ; policy accept ; }'
    inns "$r" nft add rule inet filter in iifname "$wan" ct state established,related accept
    inns "$r" nft add rule inet filter in iifname "$wan" drop
    inns "$n" ip addr add "$lan.2/24" dev "n$wan"; inns "$n" ip link set "n$wan" up
    inns "$n" ip route add default via "$lan.1"
}
nat "$RA" "$NA" 192.0.2.10 192.0.2.1 10.1.0 wa1
nat "$RB" "$NB" 198.51.100.10 198.51.100.1 10.2.0 wb1

TMPA=$(mktemp -d /tmp/socketley-meshna-XXXXXX); TMPB=$(mktemp -d /tmp/socketley-meshnb-XXXXXX)
mkdir -p "$TMPA/home" "$TMPB/home"
acli() { inns "$NA" env HOME="$TMPA/home" SOCKETLEY_SOCKET="$TMPA/daemon.sock" "$BIN" "$@"; }
bcli() { inns "$NB" env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DA=""; DB=""
cleanup() {
    [ -n "$DA" ] && kill "$DA" 2>/dev/null; [ -n "$DB" ] && kill "$DB" 2>/dev/null
    daemon_sweep "$TMPA/daemon.sock" 2>/dev/null; daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$RA" "$RB" "$NA" "$NB" 2>/dev/null
    rm -rf "$TMPA" "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inns "$NA" env HOME="$TMPA/home" SOCKETLEY_SOCKET="$TMPA/daemon.sock" "$BIN" daemon >>"$TMPA/log" 2>&1 & DA=$!
inns "$NB" env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/log" 2>&1 & DB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPA/log" "$TMPB/log" 2>/dev/null && [ -S "$TMPB/daemon.sock" ] && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 192.0.2.1 -s >/dev/null 2>&1
K=$("$BIN" home key create --reusable 2>&1)
acli create mesh a --mode node --to "http://192.0.2.1:$PC" --join "$K" --hostname a -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://192.0.2.1:$PC" --join "$K" --hostname b -s >/dev/null 2>&1
running() { for _ in $(seq 1 100); do "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
running acli a; r=$?; check "node a links from behind its NAT" '[ $r -eq 0 ]' "$(acli a peers 2>&1 | head -1); $(tail -3 "$TMPA/log")"
running bcli b; r=$?; check "node b links from behind its NAT" '[ $r -eq 0 ]' "$(bcli b peers 2>&1 | head -1)"
check "a node can look for direct ways (it has a raw socket)" '[ "$(acli stats a | sed -n "s/^disco://p")" = 1 ]' "$(acli stats a)"
AA=$(acli a peers | head -1 | awk '{print $6}')
AB=$(bcli b peers | head -1 | awk '{print $6}')

direct() {   # cli node peer-address public
    for _ in $(seq 1 300); do
        "$1" "$2" peers 2>/dev/null | grep "$3" | grep -q "direct.*$4" && return 0
        sleep 0.1
    done
    return 1
}
direct acli a "$AB" 198.51.100.10; r=$?; check "a finds a direct way to b, at b's router's public address" '[ $r -eq 0 ]' \
    "$(acli a peers 2>&1); $(acli stats a | grep -E 'disco|direct')"
direct bcli b "$AA" 192.0.2.10; r=$?; check "and b to a" '[ $r -eq 0 ]' "$(bcli b peers 2>&1); $(bcli stats b | grep -E 'disco|direct')"
# A worker's figures reach `stats` on its next report, so each reading waits a report out.
sleep 2
before=$("$BIN" stats home | sed -n 's/^relay_packets://p')
check "a ping between them goes through" 'inns "$NA" ping -c 5 -W 2 -I "$AA" "$AB" >/dev/null 2>&1' \
    "$(inns "$NA" ping -c 1 -W 2 -I "$AA" "$AB" 2>&1 | tail -2)"
sleep 2
after=$("$BIN" stats home | sed -n 's/^relay_packets://p')
check "and the relay carried none of it" '[ $((after - before)) -lt 5 ]' "relay_packets $before -> $after"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
