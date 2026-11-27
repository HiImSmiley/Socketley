#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, two daemons, sockets and a port window
# Integration test: a relay of its own in two shards (--shards 2) that ends TLS on its port (--tls) with the send key
# in the kernel. Both shards listen on the port; shard 0 joins the coordination, its sibling follows the members it
# writes; a packet between two nodes linked to different shards crosses the shard mesh.
#
#   this namespace: the coordination and the relay r1 on 10.9.0.1 (relay.example), node a      the other: node b
#   No UDP between the two nodes, so every packet between them is relayed.
#
# What each check would catch:
#   * --shards taken at a coordination or a node, or --tls at a node
#   * a sibling that makes a machine key of its own, or never listens: a node on it fails the relay's handshake
#   * a sibling that does not follow the members: a node linked to it is refused
#   * a packet for a node on the other shard dropped as unknown rather than carried over the shard mesh
#   * the relay's TLS broken, or its send key not in the kernel (/proc/net/tls_stat, where the kernel has TLS)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rmn true 2>/dev/null; then
        echo "=== Integration: a relay in shards ==="
        echo "  SKIP: no unprivileged mount and network namespace here"
        exit 0
    fi
    exec unshare -rmn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }

echo "=== Integration: a relay in shards ==="
ip link set lo up
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to close the direct way"; exit 0; }

daemon_isolate meshrelayshards
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 2250)); PR=$((SL_PORT_BASE + 2251))
unset SOCKETLEY_CONFIG
printf '127.0.0.1 localhost\n10.9.0.1 relay.example\n' > "$T/hosts"
mount --bind "$T/hosts" /etc/hosts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=relay.example \
    -addext "subjectAltName=DNS:relay.example" -keyout "$T/r.key" -out "$T/r.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$T/r.pem"
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
nft add table inet blockudp
nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
nft add rule inet blockudp in iifname vb0 udp dport 41697 drop
inb nft add table inet blockudp
inb nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
inb nft add rule inet blockudp in iifname vb1 udp dport 41698 drop
TMPB=$(mktemp -d /tmp/socketley-meshrs-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""; ECHO=""
cleanup() {
    [ "$FAIL" -gt 0 ] && grep -i "mesh\|shard" "$SOCKETLEY_DLOG" 2>/dev/null | grep -v "state directory" | tail -15
    [ -n "$ECHO" ] && kill "$ECHO" 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" SSL_CERT_FILE="$T/r.pem" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
# Each shard's lines, one after the other: the value of each, or their sum.
each() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | tr '\n' ' '; }
sum() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{s+=$2} END{print s+0}'; }

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
TO="http://10.9.0.1:$PC"
KR=$("$BIN" home key create 2>&1)
K=$("$BIN" home key create --reusable 2>&1)

out=$("$BIN" create mesh bad --mode control -p "$((PC + 9))" --shards 2 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--shards at a coordination is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--shards is a relay"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode node --to "$TO" --join "$K" --tls --cert "$T/r.pem" --key "$T/r.key" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--tls at a node is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--tls is a relay"* ]]' "rc $rc: $out"

"$BIN" create mesh r1 --mode relay --to "$TO" --join "$KR" -p "$PR" --domain relay.example --shards 2 \
    --tls --cert "$T/r.pem" --key "$T/r.key" -s >/dev/null 2>&1
for _ in $(seq 1 200); do [[ "$(each r1 state)" == *linked* ]] && [[ "$(each r1 state)" == *shard* ]] && break; sleep 0.1; done
check "shard 0 joins the coordination and its sibling listens beside it" \
    '[[ "$(each r1 state)" == *linked* ]] && [[ "$(each r1 state)" == *"shard "* ]] && [ "$(ss -ltn "sport = :$PR" | grep -c LISTEN)" -ge 2 ]' \
    "state: $(each r1 state); $(ss -ltn "sport = :$PR")"
check "and nodes are told it over TLS" '"$BIN" home relays | grep -qP "^r1\t.*\thttps://relay\.example:$PR\tlinked"' "$("$BIN" home relays 2>&1)"

"$BIN" create mesh a --mode node --to "$TO" --join "$K" --hostname a -p 41697 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "$TO" --join "$K" --hostname b -p 41698 --no-dns -s >/dev/null 2>&1
split=""
for try in $(seq 1 12); do
    for _ in $(seq 1 100); do [ "$(sum r1 relay_clients)" = 2 ] && break; sleep 0.1; done
    [ "$(each r1 relay_clients)" = "1 1 " ] && split=1 && break
    # Both on one shard: b links anew, from another port, until the kernel gives it the other.
    bcli stop b >/dev/null 2>&1; bcli start b >/dev/null 2>&1
done
check "each shard holds one of the two nodes' links" '[ -n "$split" ]' "relay_clients per shard: $(each r1 relay_clients); members: $(each r1 members); $("$BIN" mesh netcheck --node a 2>&1 | tr "\n" "|"); $("$BIN" home relays 2>&1)"

AA=$("$BIN" a peers | head -1 | awk '{print $6}')
AB=$(bcli b peers | head -1 | awk '{print $6}')
for _ in $(seq 1 100); do "$BIN" a peers 2>/dev/null | grep -q "$AB" && break; sleep 0.1; done
ping -c 2 -W 2 -I "$AA" "$AB" >/dev/null 2>&1
o0=$(sum r1 shard_out); i0=$(sum r1 shard_in)
ping -c 5 -W 2 -I "$AA" "$AB" >/dev/null 2>&1; prc=$?
o1=$(sum r1 shard_out); i1=$(sum r1 shard_in)
check "a ping between nodes on different shards crosses the shard mesh" \
    '[ "$prc" -eq 0 ] && [ $((o1 - o0)) -ge 10 ] && [ $((i1 - i0)) -ge 10 ]' \
    "ping rc $prc; out $o0 -> $o1, in $i0 -> $i1, lost $(each r1 shard_lost), unknown $(each r1 relay_unknown); $("$BIN" a peers 2>&1 | grep -P '^b\t')"
inb python3 -c '
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],7001)); s.listen(1)
c,_=s.accept()
while True:
    x=c.recv(65536)
    if not x: break
    c.sendall(x)
' "$AB" &
ECHO=$!
sleep 0.3
got=$(timeout 60 python3 - "$AB" <<'PY'
import socket, sys, os, threading
data = os.urandom(1000000)
s = socket.create_connection((sys.argv[1], 7001), timeout=20)
back = bytearray()
def rd():
    while len(back) < len(data):
        x = s.recv(65536)
        if not x: break
        back.extend(x)
t = threading.Thread(target=rd); t.start()
s.sendall(data); s.shutdown(socket.SHUT_WR); t.join()
print("same" if bytes(back) == data else "differs %d" % len(back))
PY
)
check "1 MB of TCP echoed across the shards over TLS comes back the same" '[ "$got" = same ]' "got: $got; lost $(each r1 shard_lost)"
if [ -r /proc/net/tls_stat ]; then
    tx=$(awk '$1=="TlsCurrTxSw"{print $2}' /proc/net/tls_stat)
    check "the relay's send keys are in the kernel" '[ "${tx:-0}" -ge 2 ]' "$(cat /proc/net/tls_stat)"
else
    echo "  (no /proc/net/tls_stat: this kernel has no TLS layer, the keys stay in the process)"
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
