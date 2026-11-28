#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a node on the internet as it is (no NAT) and one behind a NAT that gives every flow another port
# find a direct way within seconds, before the birthday method: the hard side's ping reaches the open side from a port
# its NAT chose, and the open side pings that address back (Tailscale's peer-reflexive candidate), the one way the hard
# side's NAT lets in.
#
#   internet (this namespace): coordination and STUN on 203.0.113.1, its router RI on 203.0.113.254
#   node a (198.51.100.2, on the internet)       NAT b (192.0.2.2 | 192.168.2.1, random,fully-random) -- node b
#
# What each check would catch:
#   * a ping answered with a pong and nothing more: the open side never has a way to the hard one, and stays relayed
#   * the source address of a ping not taken as the peer's way: no pong comes back to the open side's pings
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: an open node and one behind a hard NAT ==="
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
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: an open node and one behind a hard NAT ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed for the NAT"; exit 0; }

daemon_isolate meshopenhard
PC=$((SL_PORT_BASE + 2280)); PS=$((SL_PORT_BASE + 2281))
unset SOCKETLEY_CONFIG
PIDS=()
ns() { unshare -n sleep 100000 & PIDS+=($!); sleep 0.2; }
ns; RI=${PIDS[0]}; ns; NA=${PIDS[1]}; ns; RB=${PIDS[2]}; ns; NB=${PIDS[3]}
in_() { local p=$1; shift; nsenter -t "$p" -n -- "$@"; }
ip link add w0 type veth peer name c0 netns "/proc/$RI/ns/net"
ip addr add 203.0.113.1/24 dev w0; ip link set w0 up
in_ "$RI" ip link set lo up; in_ "$RI" ip addr add 203.0.113.254/24 dev c0; in_ "$RI" ip link set c0 up
in_ "$RI" sysctl -qw net.ipv4.ip_forward=1
ip route add 198.51.100.0/24 via 203.0.113.254; ip route add 192.0.2.0/24 via 203.0.113.254
# a: on the internet as it is.
in_ "$RI" ip link add wa type veth peer name eth0 netns "/proc/$NA/ns/net"
in_ "$RI" ip addr add 198.51.100.1/24 dev wa; in_ "$RI" ip link set wa up
in_ "$NA" ip link set lo up; in_ "$NA" ip addr add 198.51.100.2/24 dev eth0; in_ "$NA" ip link set eth0 up
in_ "$NA" ip route add default via 198.51.100.1
# b: behind a NAT that gives every flow another port, and lets in only what answers a flow of its own.
in_ "$RI" ip link add wb type veth peer name wan netns "/proc/$RB/ns/net"
in_ "$RI" ip addr add 192.0.2.1/24 dev wb; in_ "$RI" ip link set wb up
in_ "$RB" ip link set lo up; in_ "$RB" ip addr add 192.0.2.2/24 dev wan; in_ "$RB" ip link set wan up
in_ "$RB" ip route add default via 192.0.2.1; in_ "$RB" sysctl -qw net.ipv4.ip_forward=1
in_ "$RB" ip link add lan type veth peer name eth0 netns "/proc/$NB/ns/net"
in_ "$RB" ip addr add 192.168.2.1/24 dev lan; in_ "$RB" ip link set lan up
in_ "$NB" ip link set lo up; in_ "$NB" ip addr add 192.168.2.2/24 dev eth0; in_ "$NB" ip link set eth0 up
in_ "$NB" ip route add default via 192.168.2.1
natted=1
in_ "$RB" nft -f - <<'EON' 2>/dev/null || natted=""
table ip nat {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" masquerade random,fully-random
    }
    chain in {
        type filter hook input priority 0; policy accept;
        iifname "wan" ct state established,related accept
        iifname "wan" drop
    }
}
EON
if [ -z "$natted" ]; then
    echo "  SKIP: no NAT in this kernel's nftables (nf_nat)"
    kill "${PIDS[@]}" 2>/dev/null
    exit 0
fi
TA=$(mktemp -d /tmp/socketley-meshoh-a-XXXXXX); TB=$(mktemp -d /tmp/socketley-meshoh-b-XXXXXX)
mkdir -p "$TA/home" "$TB/home"
acli() { in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" "$@"; }
bcli() { in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" "$@"; }
DA=""; DB=""
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        echo "  --- a"; grep -i "mesh a" "$TA/daemon.log" | tail -6; echo "  --- b"; grep -i "mesh b" "$TB/daemon.log" | tail -6
    fi
    [ -n "$DA" ] && kill "$DA" 2>/dev/null
    [ -n "$DB" ] && kill "$DB" 2>/dev/null
    daemon_sweep "$TA/daemon.sock" 2>/dev/null
    daemon_sweep "$TB/daemon.sock" 2>/dev/null
    kill "${PIDS[@]}" 2>/dev/null
    rm -rf "$TA" "$TB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" daemon >>"$TA/daemon.log" 2>&1 &
DA=$!
in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" daemon >>"$TB/daemon.log" 2>&1 &
DB=$!
until_ok 100 'grep -q "daemon started" "$TA/daemon.log" 2>/dev/null && grep -q "daemon started" "$TB/daemon.log" 2>/dev/null'

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 --stun "$PS" -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create --reusable 2>&1)
acli create mesh a --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname a -p 41685 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname b -p 41686 --no-dns -s >/dev/null 2>&1
AB=$("$BIN" home show b 2>/dev/null | sed -n 's/^address: *//p' | head -1)
direct() { acli a peers 2>/dev/null | grep -P "^b\t.*\tdirect\t" >/dev/null && bcli b peers 2>/dev/null | grep -P "^a\t.*\tdirect\t" >/dev/null; }
check "both sides find the direct way within twelve seconds, before the birthday method" 'until_ok 120 direct' \
    "a: $(acli a peers 2>&1 | tail -1); b: $(bcli b peers 2>&1 | tail -1); a: $(acli stats a | grep -E '^reflexive_pings|^disco_p' | tr '\n' ' ')"
check "the open side reached the hard one by pinging back where its ping came from" \
    '[ "$(acli stats a | sed -n s/^reflexive_pings://p)" -ge 1 ] && [ "$(acli stats a | sed -n s/^birthdays://p)" = 0 ]' \
    "$(acli stats a | grep -E '^reflexive_pings|^birthdays')"
check "and a ping goes across it" 'until_ok 100 "in_ $NA ping -c 1 -W 2 $AB >/dev/null 2>&1"' "$(acli a peers 2>&1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
