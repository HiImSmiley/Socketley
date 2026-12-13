#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a relay's UDP side (--udp-relay). Two nodes, each behind a NAT that gives every flow another port,
# find no way to each other; both can send UDP to the relay. The coordination gives the pair a session, two ports of
# the relay, and each node's kernel then sends its WireGuard packets to its port: no packet of theirs goes through a
# TCP link any more.
#
#   internet (this namespace): coordination and relay on 203.0.113.1
#   NAT a (203.0.113.2 | 192.168.1.1) -- node a (192.168.1.2)      NAT b (203.0.113.3 | 192.168.2.1) -- node b (192.168.2.2)
#
# What each check would catch:
#   * no session asked for or given: the pair stays on the TCP relay for good
#   * a session the relay does not carry: no handshake over it, or packets still counted on the TCP links
#   * a port that carries for anyone: a packet from another address forwarded to a node
#   * a bind anyone could send: one that is not sealed by the session's node taken as its address
#   * the relay gone and the pair with it: no way back to the TCP relay
#   * --udp-relay taken with a value that is no range, or at a node
#   * a session both nodes bound over IPv4 not handed to the kernel, or its packets not counted (run once more with
#     SOCKETLEY_MESH_UDP_KERNEL=0 for the process's way)
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh relay's UDP side ==="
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

echo "=== Integration: a mesh relay's UDP side ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed for the NATs"; exit 0; }

daemon_isolate meshudprelay
PC=$((SL_PORT_BASE + 1940)); PR=$((SL_PORT_BASE + 1941)); PS=$((SL_PORT_BASE + 1942))
U1=$((SL_PORT_BASE + 1944)); U2=$((SL_PORT_BASE + 1947))
unset SOCKETLEY_CONFIG
PIDS=()
ns() { unshare -n sleep 100000 & PIDS+=($!); sleep 0.2; }
ns; RA=${PIDS[0]}; ns; RB=${PIDS[1]}; ns; NA=${PIDS[2]}; ns; NB=${PIDS[3]}
in_() { local p=$1; shift; nsenter -t "$p" -n -- "$@"; }
ip link add w0 type bridge
ip addr add 203.0.113.1/24 dev w0
ip link set w0 up
natted=1
site() {   # site <router pid> <node pid> <letter> <wan address> <lan prefix>
    local r=$1 h=$2 l=$3 wan=$4 lan=$5
    ip link add "w$l" type veth peer name wan netns "/proc/$r/ns/net"
    ip link set "w$l" master w0
    ip link set "w$l" up
    in_ "$r" ip link set lo up
    in_ "$r" ip addr add "$wan/24" dev wan
    in_ "$r" ip link set wan up
    in_ "$r" ip link add lan type veth peer name eth0 netns "/proc/$h/ns/net"
    in_ "$r" ip addr add "$lan.1/24" dev lan
    in_ "$r" ip link set lan up
    in_ "$r" sysctl -qw net.ipv4.ip_forward=1
    # Every flow another port, as a NAT that maps by destination does: a port one peer learnt is no way in for another.
    in_ "$r" nft -f - <<'EOF' 2>/dev/null || natted=""
table ip nat {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" masquerade random
    }
}
EOF
    in_ "$h" ip link set lo up
    in_ "$h" ip addr add "$lan.2/24" dev eth0
    in_ "$h" ip link set eth0 up
    in_ "$h" ip route add default via "$lan.1"
}
site "$RA" "$NA" a 203.0.113.2 192.168.1
site "$RB" "$NB" b 203.0.113.3 192.168.2
if [ -z "$natted" ]; then
    echo "  SKIP: no NAT in this kernel's nftables (nf_nat)"
    kill "${PIDS[@]}" 2>/dev/null
    exit 0
fi

TA=$(mktemp -d /tmp/socketley-meshudp-a-XXXXXX); TB=$(mktemp -d /tmp/socketley-meshudp-b-XXXXXX)
mkdir -p "$TA/home" "$TB/home"
acli() { in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" "$@"; }
bcli() { in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" "$@"; }
DA=""; DB=""
cleanup() {
    [ -n "$DA" ] && kill "$DA" 2>/dev/null
    [ -n "$DB" ] && kill "$DB" 2>/dev/null
    daemon_sweep "$TA/daemon.sock" 2>/dev/null
    daemon_sweep "$TB/daemon.sock" 2>/dev/null
    kill "${PIDS[@]}" 2>/dev/null
    rm -rf "$TA" "$TB"
    daemon_stop
}
trap cleanup EXIT
# The relay's machine forwards IPv4, which the kernel's way of carrying a session needs.
echo 1 > /proc/sys/net/ipv4/ip_forward
daemon_start "$BIN"
in_ "$NA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" daemon >>"$TA/daemon.log" 2>&1 &
DA=$!
in_ "$NB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" daemon >>"$TB/daemon.log" 2>&1 &
DB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TA/daemon.log" 2>/dev/null && grep -q "daemon started" "$TB/daemon.log" 2>/dev/null && break; sleep 0.1; done
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p"; }

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 --stun "$PS" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
TO="http://203.0.113.1:$PC"
KR=$("$BIN" home key create 2>&1)
K=$("$BIN" home key create --reusable 2>&1)

out=$("$BIN" create mesh bad --mode relay --to "$TO" --join "$KR" -p "$PR" --bind 203.0.113.1 --udp-relay 41700 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--udp-relay that is no range is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--udp-relay takes the UDP ports"*"<first>-<last>"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode node --to "$TO" --join "$K" --udp-relay "$U1-$U2" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--udp-relay at a node is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--udp-relay is a relay"* ]]' "rc $rc: $out"

"$BIN" create mesh r1 --mode relay --to "$TO" --join "$KR" -p "$PR" --bind 203.0.113.1 --udp-relay "$U1-$U2" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(stat_of r1 state)" = linked ] && break; sleep 0.1; done
check "the relay says the ports it gives sessions on" '[ "$(stat_of r1 udp_relay)" = "$U1-$U2" ] && [ "$(stat_of r1 state)" = linked ]' \
    "$("$BIN" stats r1 2>&1 | grep -E "state|udp_relay|why"); home: $("$BIN" stats home 2>&1 | grep -E "^(total_connections|shed_)" | tr '\n' ' ')"

acli create mesh a --mode node --to "$TO" --join "$K" --hostname a -p 41695 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "$TO" --join "$K" --hostname b -p 41696 --no-dns -s >/dev/null 2>&1
addr_of() { "$1" "$2" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 150); do
    [ -n "$(addr_of acli a)" ] && [ "$(addr_of acli a)" != "-" ] && [ -n "$(addr_of bcli b)" ] && [ "$(addr_of bcli b)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of acli a); AB=$(addr_of bcli b)
for _ in $(seq 1 100); do acli a peers 2>/dev/null | grep -q "$AB" && break; sleep 0.1; done
check "the two nodes reach each other, first through a TCP link" 'in_ "$NA" ping -c 2 -W 3 "$AB" >/dev/null 2>&1' "$(acli a peers 2>&1)"

# ─── the session ───
way=""
for _ in $(seq 1 450); do
    acli a peers 2>/dev/null | grep -P "^b\t" | grep -q "udp-relay" && bcli b peers 2>/dev/null | grep -P "^a\t" | grep -q "udp-relay" && way=1 && break
    sleep 0.1
done
check "with no way of their own found, both are given a port of the relay and send there" '[ -n "$way" ]' \
    "a: $(acli a peers 2>&1 | grep -P '^b\t'); b: $(bcli b peers 2>&1 | grep -P '^a\t'); home: $("$BIN" stats home | grep -E 'udp_sessions|relays'); r1: $("$BIN" stats r1 | grep udp_ | tr '\n' ' '); a: $(acli stats a | grep -E 'udp_ways|disco|direct|home_relay' | tr '\n' ' ')"
# A node shows udp-relay once its WireGuard endpoint is the relay's port, and its bind reaches the relay after that.
for _ in $(seq 1 120); do [ "$(stat_of r1 udp_binds)" -ge 2 ] 2>/dev/null && break; sleep 0.1; done
check "the coordination and the relay hold one session, bound by both" \
    '[ "$(stat_of home udp_sessions)" = 1 ] && [ "$(stat_of r1 udp_sessions)" = 1 ] && [ "$(stat_of r1 udp_binds)" -ge 2 ]' \
    "$("$BIN" stats home | grep udp_sessions); $("$BIN" stats r1 | grep udp_ | tr '\n' ' ')"
pinged=""
for _ in $(seq 1 50); do in_ "$NA" ping -c 1 -W 1 "$AB" >/dev/null 2>&1 && pinged=1 && break; sleep 0.2; done
u0=$(stat_of r1 udp_packets); t0=$(stat_of r1 relay_packets); c0=$(stat_of home relay_packets)
in_ "$NA" ping -c 5 -W 2 "$AB" >/dev/null 2>&1; prc=$?
# The kernel's counters are read once a second.
for _ in $(seq 1 30); do [ $(($(stat_of r1 udp_packets) - u0)) -ge 10 ] && break; sleep 0.1; done
u1=$(stat_of r1 udp_packets); t1=$(stat_of r1 relay_packets); c1=$(stat_of home relay_packets)
# Ten packets of the pings; what a TCP link still carries meanwhile is disco's, which goes on looking for a direct way.
check "pings between them go over the relay's UDP ports, none of them over a TCP link" \
    '[ -n "$pinged" ] && [ "$prc" -eq 0 ] && [ $((u1 - u0)) -ge 10 ] && [ $((t1 - t0)) -lt 5 ] && [ $((c1 - c0)) -lt 5 ]' \
    "ping rc $prc; udp $u0 -> $u1, relay links $t0 -> $t1, coordination $c0 -> $c1; $(acli a peers 2>&1 | grep -P '^b\t')"

if [ "${SOCKETLEY_MESH_UDP_KERNEL:-1}" = 0 ]; then
    check "with SOCKETLEY_MESH_UDP_KERNEL=0 the process carries the session" '[ "$(stat_of r1 udp_kernel)" = off ]' "$("$BIN" stats r1 | grep udp_kernel)"
else
    check "the kernel carries the session, its counters in the relay's" \
        '[ "$(stat_of r1 udp_kernel)" = 1 ] && nft list table inet socketley_mesh_r1_udp 2>/dev/null | grep -q "dnat"' \
        "$("$BIN" stats r1 | grep udp_kernel); $(grep -i 'carries every' "$SOCKETLEY_TMPD/daemon.log" | tail -2)"
fi

# ─── who a port carries for ───
f0=$(stat_of r1 udp_foreign); x0=$(stat_of r1 udp_refused); n0=$(stat_of r1 udp_packets)
python3 - "$U1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
port = int(sys.argv[1])
for p in (port, port + 1):
    s.sendto(b"\x04" + bytes(40), ("203.0.113.1", p))
    # Shaped as a bind, sealed by nobody of the session.
    s.sendto("TS\U0001f4ac".encode() + bytes(32 + 24 + 16 + 29), ("203.0.113.1", p))
PY
sleep 0.5
f1=$(stat_of r1 udp_foreign); x1=$(stat_of r1 udp_refused); n1=$(stat_of r1 udp_packets)
check "a packet from another address is carried nowhere, and a bind nobody of the session sealed moves nothing" \
    '[ $((f1 - f0)) -eq 2 ] && [ $((x1 - x0)) -eq 2 ] && in_ "$NA" ping -c 2 -W 2 "$AB" >/dev/null 2>&1' \
    "foreign $f0 -> $f1, refused $x0 -> $x1, packets $n0 -> $n1"

# ─── the relay goes ───
"$BIN" stop r1 >/dev/null 2>&1
back=""
for _ in $(seq 1 150); do in_ "$NA" ping -c 1 -W 1 "$AB" >/dev/null 2>&1 && back=1 && break; sleep 0.2; done
check "with the relay gone the pair is back on the coordination's relay" \
    '[ -n "$back" ] && [ "$(stat_of home udp_sessions)" = 0 ] && acli a peers | grep -P "^b\t" | grep -qP "\trelay\t"' \
    "$(acli a peers 2>&1 | grep -P '^b\t'); $("$BIN" stats home | grep udp_sessions)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
