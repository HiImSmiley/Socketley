#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a coordination answers STUN on --stun, and a node behind a NAT learns from it the address and port
# the NAT gives its WireGuard port, which is the way in a peer beyond the NAT has. The NAT here maps every UDP flow
# to port 50000, so the address the coordination sees the node's link come from, with the WireGuard port, is no way in.
#
#   internet (this namespace): coordination 203.0.113.1, node "far" -- router 203.0.113.2 | 192.168.1.1 -- node "near"
#
# What each check would catch:
#   * no STUN answered: a binding request from a client gets no XOR-MAPPED-ADDRESS naming it
#   * an answer bigger than STUN allows for a request, or anything answered to a forged flood without limit
#   * a node that asks no STUN, or asks it from another port than WireGuard's: no reflexive 203.0.113.2:50000
#   * a reflexive address not handed on or not used: the far node with no direct way to near at 203.0.113.2:50000,
#     every packet through the relay
#   * --stun 0 not taken: a port still answered
#   * netcheck saying nothing a person can act on: no word on UDP, the address seen, the NAT or the peers' ways
#   * a NAT's behaviour not said: near not saying its port is changed, far not saying it is behind none
#   * an address the machine gains reported only with the next half minute's report, not when the kernel says so
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: STUN at a mesh coordination ==="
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

echo "=== Integration: STUN at a mesh coordination ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed for the NAT"; exit 0; }

daemon_isolate meshstun
PC=$((SL_PORT_BASE + 1995)); PS=$((SL_PORT_BASE + 1996))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSR=$!
sleep 0.2
unshare -n sleep 100000 &
NSN=$!
sleep 0.2
inr() { nsenter -t "$NSR" -n -- "$@"; }
inn() { nsenter -t "$NSN" -n -- "$@"; }
ip link add i0 type veth peer name w0 netns "/proc/$NSR/ns/net"
ip addr add 203.0.113.1/24 dev i0
ip link set i0 up
inr ip link set lo up
inr ip addr add 203.0.113.2/24 dev w0
inr ip link set w0 up
inr ip link add l0 type veth peer name l1 netns "/proc/$NSN/ns/net"
inr ip addr add 192.168.1.1/24 dev l0
inr ip link set l0 up
inr sysctl -qw net.ipv4.ip_forward=1
inn ip link set lo up
inn ip addr add 192.168.1.2/24 dev l1
inn ip link set l1 up
inn ip route add default via 192.168.1.1
if ! inr nft -f - <<'EOF' 2>/dev/null
table ip nat {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "w0" meta l4proto udp snat to 203.0.113.2:50000
        oifname "w0" masquerade
    }
}
EOF
then
    echo "  SKIP: no NAT in this kernel's nftables (nf_nat)"
    kill "$NSR" "$NSN" 2>/dev/null
    exit 0
fi

TMPB=$(mktemp -d /tmp/socketley-meshstun-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inn env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSR" "$NSN" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inn env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 --stun "$PS" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
check "the coordination says where it answers STUN" '[ "$("$BIN" stats home | sed -n "s/^stun://p")" = "$PS" ]' "$("$BIN" stats home 2>&1 | grep stun)"

# A client's binding request, as one from a NAT's inside would be asked.
ask() {   # ask <from address> <port> <count>: answers received, and what the last named
    python3 - "$1" "$2" "$3" <<'PY'
import os, socket, struct, sys
src, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(0.5)
sent = []
for _ in range(count):
    tx = os.urandom(12); sent.append(tx)
    s.sendto(struct.pack("!HHI", 1, 0, 0x2112A442) + tx, ("203.0.113.1", port))
got, last, size = 0, "-", 0
try:
    while True:
        d, _ = s.recvfrom(2048)
        got += 1; size = max(size, len(d))
        if d[8:20] in sent and d[20:22] == b"\x00\x20" and d[25] == 1:
            p = struct.unpack("!H", d[26:28])[0] ^ 0x2112
            a = bytes(x ^ y for x, y in zip(d[28:32], b"\x21\x12\xa4\x42"))
            last = "%s:%d" % (socket.inet_ntoa(a), p)
except socket.timeout:
    pass
print(got, last, size, s.getsockname()[1])
PY
}
read -r n last size sport <<<"$(ask 203.0.113.1 "$PS" 1)"
check "a binding request is answered with the address and port it came from" '[ "$n" = 1 ] && [ "$last" = "203.0.113.1:$sport" ]' \
    "answers $n, named $last, from port $sport"
check "and the answer is the 32 bytes of one XOR-MAPPED-ADDRESS, nothing more" '[ "$size" = 32 ]' "size $size"
read -r n last size sport <<<"$(ask 203.0.113.1 "$PS" 200)"
check "200 requests at once from one /24 are answered about forty times" '[ "$n" -ge 30 ] && [ "$n" -le 50 ]' "answers $n"
check "and the rest are counted" '[ "$("$BIN" stats home | sed -n "s/^stun_limited://p")" -ge 150 ]' "$("$BIN" stats home 2>&1 | grep stun)"

K1=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh far --mode node --to "http://203.0.113.1:$PC" --join "$K1" --hostname far -p 41642 -s >/dev/null 2>&1
bcli create mesh near --mode node --to "http://203.0.113.1:$PC" --join "$K1" --hostname near -p 41641 -s >/dev/null 2>&1
refl=""
for _ in $(seq 1 100); do refl=$(bcli stats near 2>/dev/null | sed -n 's/^reflexive://p'); [ -n "$refl" ] && [ "$refl" != none ] && break; sleep 0.1; done
check "the node behind the NAT learns what the NAT gives its WireGuard port" '[ "$refl" = "203.0.113.2:50000" ]' \
    "$refl; $(bcli stats near 2>&1 | grep -E 'stun|disco')"
direct=""
for _ in $(seq 1 150); do
    "$BIN" far peers 2>/dev/null | grep -P "^near\t.*\tdirect\t203\.0\.113\.2:50000\t" >/dev/null && direct=1 && break
    sleep 0.2
done
check "the far node, given it, finds the direct way through the NAT to it" '[ -n "$direct" ]' \
    "$("$BIN" far peers 2>&1); $("$BIN" stats far | grep -E 'direct|disco')"
# An address the machine behind the NAT gains is reported at once, not with the next half minute's report.
inn ip addr add 192.168.1.77/24 dev l1
seen77=""
for _ in $(seq 1 40); do "$BIN" home show near 2>/dev/null | grep -qx "endpoint: 192.168.1.77:41641" && seen77=1 && break; sleep 0.1; done
check "an address the node's machine gains is among its endpoints within four seconds" '[ -n "$seen77" ]' "$("$BIN" home show near 2>&1)"
check "show names what the NAT gives first" '[ "$("$BIN" home show near | grep ^endpoint: | head -1)" = "endpoint: 203.0.113.2:50000" ]' \
    "$("$BIN" home show near 2>&1)"
check "near says its NAT changes the port, and that one server address cannot tell more" \
    'bcli stats near | grep -q "^nat:mapping unknown, port changed (one server address"' "$(bcli stats near 2>&1 | grep nat)"
check "far, with no NAT, says so" '"$BIN" stats far | grep -q "^nat:mapping none, port kept"' "$("$BIN" stats far 2>&1 | grep nat)"
nc=$(bcli mesh netcheck --node near 2>&1)
check "mesh netcheck says what the node's network lets it do" \
    '[[ "$nc" == *"udp: yes, STUN answered"* && "$nc" == *"as the internet sees it: 203.0.113.2:50000"* && "$nc" == *"port changed"* && "$nc" == *"addresses: 192.168.1.2:41641"* && "$nc" == *"1 direct, 0 through the relay"* ]]' "$nc"
ANEAR=$(bcli near peers | head -1 | awk '{print $6}')
check "and a ping goes across it" 'ping -c 1 -W 3 "$ANEAR" >/dev/null 2>&1' "near at $ANEAR"

"$BIN" create mesh quiet --mode control -p "$((PC + 10))" --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$((PC + 10))" | grep -q LISTEN && break; sleep 0.1; done
check "--stun 0 answers on no port" '[ "$("$BIN" stats quiet | sed -n "s/^stun://p")" = off ]' "$("$BIN" stats quiet 2>&1 | grep stun)"
out=$("$BIN" create mesh taken --mode control -p "$((PC + 11))" --stun "$PS" -s 2>&1)
taken=""
for _ in $(seq 1 50); do grep -q "STUN's UDP port $PS is not to be had" "$SOCKETLEY_DLOG" && taken=1 && break; sleep 0.1; done
check "a --stun port taken is a refusal to start, saying so" '[ -n "$taken" ]' "$out; $(grep -E "taken|STUN" "$SOCKETLEY_DLOG" | tail -4); $("$BIN" stats taken 2>&1 | grep stun)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
