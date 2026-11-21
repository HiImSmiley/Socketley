#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh runtime's relay over TLS through the entrance, the way to a peer when there is no other,
# as 443 is the one port every network lets out.
#
# What each check would catch:
#   * a node that cannot reach its coordination through the entrance: the coordination listens on loopback alone, the
#     other machine reaches it only as https://mesh.example.com through a TLS entrance, and links
#   * the node's TLS not verifying the coordination's name: a node pointed at the entrance under a name its certificate
#     does not hold never links
#   * the relay broken over TLS: pings and 2 MB of TCP between the nodes, which are no hubs, so every packet goes
#     through both links and the coordination
#   * a relay that carries for a node that is no longer in the network: once forgotten, nothing reaches it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rmn true 2>/dev/null; then
        echo "=== Integration: a mesh runtime's relay through the entrance ==="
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

echo "=== Integration: a mesh runtime's relay through the entrance ==="
ip link set lo up
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshrelay
T=$SOCKETLEY_TMPD
PE=$((SL_PORT_BASE + 1975))
PC=$((SL_PORT_BASE + 1976))
unset SOCKETLEY_CONFIG

# The coordination's names, this test's alone: a hosts file mounted over the machine's in this mount namespace.
printf '127.0.0.1 localhost\n10.9.0.1 mesh.example.com other.example.com\n' > "$T/hosts"
mount --bind "$T/hosts" /etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mesh.example.com \
    -addext "subjectAltName=DNS:mesh.example.com" -keyout "$T/e.key" -out "$T/e.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$T/e.pem"

unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
# No direct way between the machines for the nodes' WireGuard and disco, as on networks that let only 443 out.
nft add table inet blockudp
nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
nft add rule inet blockudp in iifname vb0 udp dport 41670 drop
inb nft add table inet blockudp
inb nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
inb nft add rule inet blockudp in iifname vb1 udp dport 41671 drop
TMPB=$(mktemp -d /tmp/socketley-meshrb-XXXXXX)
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
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" SSL_CERT_FILE="$T/e.pem" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create proxy ent -p "$PE" --tls --cert "$T/e.pem" --key "$T/e.key" -s >/dev/null 2>&1
# The entrance routes both names to it, the certificate holds one: only the node's TLS stands between the other and it.
"$BIN" create mesh home --mode control -p "$PC" --domain mesh.example.com,other.example.com -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
check "the coordination listens on loopback alone" '! ss -ltn "sport = :$PC" | grep -v "127.0.0.1:$PC\|\[::1\]:$PC" | grep -q LISTEN' \
    "$(ss -ltn "sport = :$PC")"
# The entrance takes a new runtime's name up on its next look at the daemon's map, so it is waited for.
for _ in $(seq 1 50); do
    info=$(curl -s --cacert "$T/e.pem" --resolve "mesh.example.com:$PE:10.9.0.1" "https://mesh.example.com:$PE/.mesh/info")
    [[ "$info" == *'"network":"home"'* ]] && break
    sleep 0.1
done
check "the entrance routes the coordination's name to it" '[[ "$info" == *"\"network\":\"home\""* ]]' "info: $info"

K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "https://mesh.example.com:$PE" --join "$K" --hostname a -p 41670 -s >/dev/null 2>&1
bcli create mesh b --mode node --to "https://mesh.example.com:$PE" --join "$K" --hostname b -p 41671 -s >/dev/null 2>&1
running() { for _ in $(seq 1 100); do "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
running "$BIN" a; r=$?; check "a node links through the TLS entrance" '[ $r -eq 0 ]' "$("$BIN" a peers 2>&1 | head -1)"
running bcli b; r=$?; check "a node on another machine links through it too" '[ $r -eq 0 ]' \
    "$(bcli b peers 2>&1 | head -1); $(grep mesh "$TMPB/daemon.log" | tail -3)"
AA=$("$BIN" a peers | head -1 | awk '{print $6}')
AB=$(bcli b peers | head -1 | awk '{print $6}')

"$BIN" create mesh wrong --mode node --to "https://other.example.com:$PE" --join "$K" --hostname wrong -p 41672 -s >/dev/null 2>&1
sleep 2
check "a node pointed at a name the certificate does not hold never links" '! "$BIN" wrong peers | head -1 | grep -q " running "' \
    "$("$BIN" wrong peers 2>&1 | head -1)"
"$BIN" remove wrong >/dev/null 2>&1

seen() { for _ in $(seq 1 100); do "$BIN" a peers 2>/dev/null | grep -q "$AB" && return 0; sleep 0.1; done; return 1; }
seen
check "a ping from a to b, both behind TLS, goes through the relay" 'ping -c 5 -W 2 -I "$AA" "$AB" >/dev/null 2>&1' \
    "$(ping -c 1 -W 2 -I "$AA" "$AB" 2>&1 | tail -2); $("$BIN" a peers 2>&1); $(bcli b peers 2>&1)"
check "a's path to b is the relay" '"$BIN" a peers | grep "$AB" | grep -q relay'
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
data = os.urandom(2000000)
s = socket.create_connection((sys.argv[1], 7001), timeout=20)
back = bytearray()
def rd():
    while True:
        x = s.recv(65536)
        if not x: break
        back.extend(x)
t = threading.Thread(target=rd); t.start()
s.sendall(data); s.shutdown(socket.SHUT_WR); t.join()
print("same" if bytes(back) == data else "differs %d" % len(back))
PY
)
kill $ECHO 2>/dev/null
check "2 MB of TCP echoed through the relay over TLS come back the same" '[ "$got" = same ]' "got: $got"
for _ in $(seq 1 50); do [ "$("$BIN" stats home | sed -n 's/^relay_packets://p')" -ge 1000 ] && break; sleep 0.1; done
rp=$("$BIN" stats home | sed -n 's/^relay_packets://p')
check "the coordination's relay carried them" '[ "${rp:-0}" -ge 1000 ]' "relay_packets=$rp"

"$BIN" home forget b >/dev/null 2>&1
sleep 1
check "a node forgotten is reached by nothing" '! ping -c 2 -W 1 -I "$AA" "$AB" >/dev/null 2>&1'

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
