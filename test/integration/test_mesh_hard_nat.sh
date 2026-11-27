#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: the birthday method through a NAT that maps each destination its own way. Node a stands behind
# such a NAT (every flow another port: what a learns from STUN is no way in for b), node b behind one that keeps a
# port for every destination but lets in only who it sent to. Neither finds the other with pings and calls; after
# fifteen seconds a opens 256 mappings toward b and b sends 1024 probes at a's NAT, one of which meets a mapping (98 %
# by the numbers), and the two talk directly, a's WireGuard pinned to the port whose mapping it was.
#
#   this namespace: the coordination on 203.0.113.1 -- router of the internet (203.0.113.254, 198.51.100.1, 192.0.2.1)
#   NAT a (198.51.100.2 | 192.168.1.1, maps by destination) -- node a (192.168.1.2)
#   NAT b (192.0.2.2 | 192.168.2.1, keeps the port)         -- node b (192.168.2.2)
#
# The mapping pings go two hops (SOCKETLEY_MESH_PROBE_TTL=2 here, 3 unless set): past a's own NAT and gone at the
# internet's router, so b's NAT never sees them.
#
# What each check would catch:
#   * the pair found a way without the method: the NATs are not what the test says, and it proves nothing
#   * no probes, or probes from ports the far NAT has no mapping for: the pair stays on the relay
#   * a probe that met a mapping not taken as the way: pongs heard, no direct path
#   * WireGuard not pinned to the probe's port: a direct way found, and no handshake over it
#   * the probes tracked by conntrack, so the pin's first packet collides with one of them and takes another port
#   * mapping pings that reach the far NAT: it holds a flow for the address a probe has to leave from, and sends the
#     probe from another port, so no probe ever meets
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: the birthday method through a hard NAT ==="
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

echo "=== Integration: the birthday method through a hard NAT ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed for the NATs"; exit 0; }

daemon_isolate meshhardnat
PC=$((SL_PORT_BASE + 1890)); PS=$((SL_PORT_BASE + 1891))
unset SOCKETLEY_CONFIG
PIDS=()
ns() { unshare -n sleep 100000 & PIDS+=($!); sleep 0.2; }
ns; RA=${PIDS[0]}; ns; RB=${PIDS[1]}; ns; NA=${PIDS[2]}; ns; NB=${PIDS[3]}; ns; RI=${PIDS[4]}
in_() { local p=$1; shift; nsenter -t "$p" -n -- "$@"; }
ip link add w0 type veth peer name c0 netns "/proc/$RI/ns/net"
ip addr add 203.0.113.1/24 dev w0
ip link set w0 up
in_ "$RI" ip link set lo up
in_ "$RI" ip addr add 203.0.113.254/24 dev c0
in_ "$RI" ip link set c0 up
in_ "$RI" sysctl -qw net.ipv4.ip_forward=1
ip route add 198.51.100.0/24 via 203.0.113.254
ip route add 192.0.2.0/24 via 203.0.113.254
natted=1
site() {   # site <router pid> <node pid> <letter> <wan address> <internet's side> <lan prefix> <nat rule>
    local r=$1 h=$2 l=$3 wan=$4 gw=$5 lan=$6 rule=$7
    in_ "$RI" ip link add "w$l" type veth peer name wan netns "/proc/$r/ns/net"
    in_ "$RI" ip addr add "$gw/24" dev "w$l"
    in_ "$RI" ip link set "w$l" up
    in_ "$r" ip link set lo up
    in_ "$r" ip addr add "$wan/24" dev wan
    in_ "$r" ip link set wan up
    in_ "$r" ip route add default via "$gw"
    in_ "$r" ip link add lan type veth peer name eth0 netns "/proc/$h/ns/net"
    in_ "$r" ip addr add "$lan.1/24" dev lan
    in_ "$r" ip link set lan up
    in_ "$r" sysctl -qw net.ipv4.ip_forward=1
    in_ "$r" nft -f - <<EON 2>/dev/null || natted=""
table ip nat {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" $rule
    }
}
EON
    in_ "$h" ip link set lo up
    in_ "$h" ip addr add "$lan.2/24" dev eth0
    in_ "$h" ip link set eth0 up
    in_ "$h" ip route add default via "$lan.1"
}
# a: every flow another port. b: the port kept for every destination, only those it sent to let back in.
site "$RA" "$NA" a 198.51.100.2 198.51.100.1 192.168.1 "masquerade random"
site "$RB" "$NB" b 192.0.2.2 192.0.2.1 192.168.2 "snat to 192.0.2.2"
if [ -z "$natted" ]; then
    echo "  SKIP: no NAT in this kernel's nftables (nf_nat)"
    kill "${PIDS[@]}" 2>/dev/null
    exit 0
fi

TA=$(mktemp -d /tmp/socketley-meshhard-a-XXXXXX); TB=$(mktemp -d /tmp/socketley-meshhard-b-XXXXXX)
mkdir -p "$TA/home" "$TB/home"
acli() { in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" "$@"; }
bcli() { in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" "$@"; }
DA=""; DB=""
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        echo "  --- a"; grep -i "mesh a" "$TA/daemon.log" | tail -8; echo "  --- b"; grep -i "mesh b" "$TB/daemon.log" | tail -8
        in_ "$NA" nft list table inet socketley_mesh_a_pins 2>&1 | head -30
        echo "  --- a: $(acli stats a | grep -E '^birthday|^probes|^pins|^reflexive' | tr '\n' ' ')"
        echo "  --- b: $(bcli stats b | grep -E '^birthday|^probes|^pins|^reflexive' | tr '\n' ' ')"
        echo "  --- while the probes were out: ${FLOWS:-not seen}"
        echo "  --- host a's: $(in_ "$NA" cat /proc/net/nf_conntrack 2>/dev/null | wc -l), its nft: $(in_ "$NA" nft list ruleset 2>/dev/null | grep -c .)"
        echo "  --- host a's flows with b:"; in_ "$NA" cat /proc/net/nf_conntrack 2>/dev/null | grep '192.0.2.2' | grep -v UNREPLIED | cut -c1-200
        command -v wg >/dev/null && { echo "  --- a's interface:"; in_ "$NA" wg show sl-a; echo "  --- b's:"; in_ "$NB" wg show sl-b; }
        echo "  --- NAT a's flows of the pair:"; in_ "$RA" cat /proc/net/nf_conntrack 2>/dev/null | grep 'sport=41682\|dport=41682' | grep -v UNREPLIED | cut -c1-220
        echo "  --- NAT b's:"; in_ "$RB" cat /proc/net/nf_conntrack 2>/dev/null | grep 'sport=41682\|dport=41682' | grep -v UNREPLIED | cut -c1-220
        echo "  --- host b's:"; in_ "$NB" cat /proc/net/nf_conntrack 2>/dev/null | grep '41682' | grep -v UNREPLIED | cut -c1-220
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
in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" SOCKETLEY_MESH_PROBE_TTL=2 "$BIN" daemon >>"$TA/daemon.log" 2>&1 &
DA=$!
in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" SOCKETLEY_MESH_PROBE_TTL=2 "$BIN" daemon >>"$TB/daemon.log" 2>&1 &
DB=$!
until_ok 100 'grep -q "daemon started" "$TA/daemon.log" 2>/dev/null && grep -q "daemon started" "$TB/daemon.log" 2>/dev/null'

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 --stun "$PS" -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create --reusable 2>&1)
acli create mesh a --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname a -p 41681 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname b -p 41682 --no-dns -s >/dev/null 2>&1
check "both nodes join, and each knows where the internet sees it" \
    'until_ok 200 "acli stats a 2>/dev/null | grep -q \"^reflexive:198.51.100.2:\" && bcli stats b 2>/dev/null | grep -q \"^reflexive:192.0.2.2:41682\""' \
    "a: $(acli stats a 2>&1 | grep -E '^state|^reflexive'); b: $(bcli stats b 2>&1 | grep -E '^state|^reflexive')"
AB=$("$BIN" home show b 2>/dev/null | sed -n 's/^address: *//p' | head -1)
direct() { acli a peers 2>/dev/null | grep -P "^b\t.*\tdirect\t" >/dev/null && bcli b peers 2>/dev/null | grep -P "^a\t.*\tdirect\t" >/dev/null; }
# The first fifteen seconds are the ordinary pings and calls, which these NATs keep from finding a way.
sleep 12
check "for the first twelve seconds the pair has no direct way: the NATs are what they should be" '! direct' \
    "a: $(acli a peers 2>&1 | tail -1); b: $(bcli b peers 2>&1 | tail -1)"
# The NATs' flows while the probes are out, for a failure to say whether they left at all.
until_ok 200 '[ "$(acli stats a | sed -n s/^birthdays://p)" -ge 1 ]'
sleep 8
FLOWS="NAT a's flows toward b: $(in_ "$RA" cat /proc/net/nf_conntrack 2>/dev/null | grep -c 'dst=192.0.2.2'), NAT b's toward a: $(in_ "$RB" cat /proc/net/nf_conntrack 2>/dev/null | grep -c 'dst=198.51.100.2')"
check "then the birthday method finds one within a minute" 'until_ok 600 direct' \
    "a: $(acli a peers 2>&1 | tail -1) $(acli stats a | grep -E '^birthday|^pins'); b: $(bcli b peers 2>&1 | tail -1) $(bcli stats b | grep -E '^birthday|^pins')"
check "a's WireGuard is pinned to the port whose mapping met b's probe" '[ "$(acli stats a | sed -n s/^pins://p)" = 1 ]' \
    "$(acli stats a | grep -E '^birthday|^pins')"
check "and a ping goes across it with a handshake on the direct way" \
    'until_ok 150 "in_ $NA ping -c 1 -W 2 $AB >/dev/null 2>&1" && until_ok 400 "acli a peers | grep -qP \"^b\t.*\tdirect\t192\.0\.2\.2:41682\t[0-9]+s\""' \
    "$(acli a peers 2>&1)"
echo "  a: $(acli stats a | grep -E '^birthdays|^birthday_found|^pins' | tr '\n' ' ')  b: $(bcli stats b | grep -E '^birthdays|^birthday_found' | tr '\n' ' ')"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
