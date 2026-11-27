#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a subnet router under a policy lets through to the range behind it what the rules say for those
# addresses, by source and port, and nothing because a source may reach the router itself.
#
#   this namespace: the coordination, node "client" (tag:client)      a namespace of its own: node "other" (tag:other)
#   router namespace: node "router" (tag:router), 192.168.10.1 -- LAN namespace: a device 192.168.10.50 that answers
#   on 8080 and 9090
#
# What each check would catch:
#   * a router that lets everything through to its range once a policy is in force
#   * a rule for a range's port not reaching the router's table: the port named not let through
#   * a rule about the router itself read as one about its range: who may reach the router's port reaching the LAN's
#   * a rule edited in not taken up, or one taken out staying
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a subnet router under a policy ==="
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

echo "=== Integration: a subnet router under a policy ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to look at the router's table"; exit 0; }

daemon_isolate meshroutedpolicy
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1870))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
R1=$!
sleep 0.2
unshare -n sleep 100000 &
LAN=$!
sleep 0.2
unshare -n sleep 100000 &
NSO=$!
sleep 0.2
in1() { nsenter -t "$R1" -n -- "$@"; }
inl() { nsenter -t "$LAN" -n -- "$@"; }
ino() { nsenter -t "$NSO" -n -- "$@"; }
ip link add wo type veth peer name e0 netns "/proc/$NSO/ns/net"
ip addr add 10.1.1.1/24 dev wo; ip link set wo up
ino ip link set lo up; ino ip addr add 10.1.1.2/24 dev e0; ino ip link set e0 up; ino ip route add default via 10.1.1.1
sysctl -qw net.ipv4.ip_forward=1
ip link add w1 type veth peer name e0 netns "/proc/$R1/ns/net"
ip addr add 10.1.0.1/24 dev w1; ip link set w1 up
in1 ip link set lo up; in1 ip addr add 10.1.0.2/24 dev e0; in1 ip link set e0 up; in1 ip route add default via 10.1.0.1
in1 ip link add lan0 type veth peer name p1 netns "/proc/$LAN/ns/net"
in1 ip addr add 192.168.10.1/24 dev lan0; in1 ip link set lan0 up
inl ip link set lo up; inl ip addr add 192.168.10.50/24 dev p1; inl ip link set p1 up

T1=$(mktemp -d /tmp/socketley-meshrp-XXXXXX); TO=$(mktemp -d /tmp/socketley-meshrp-XXXXXX)
mkdir -p "$T1/home" "$TO/home"
cli1() { in1 env HOME="$T1/home" SOCKETLEY_SOCKET="$T1/daemon.sock" "$BIN" "$@"; }
ocli() { ino env HOME="$TO/home" SOCKETLEY_SOCKET="$TO/daemon.sock" "$BIN" "$@"; }
D1=""; DO=""; SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    [ -n "$D1" ] && kill "$D1" 2>/dev/null
    [ -n "$DO" ] && kill "$DO" 2>/dev/null
    daemon_sweep "$T1/daemon.sock" 2>/dev/null
    daemon_sweep "$TO/daemon.sock" 2>/dev/null
    kill "$R1" "$LAN" "$NSO" 2>/dev/null
    rm -rf "$T1" "$TO"
    daemon_stop
}
trap cleanup EXIT
# The LAN's device: two ports, each answering with its own number.
nsenter -t "$LAN" -n -- python3 - <<'PY' &
import socketserver, threading
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(("port %d\n" % self.server.server_address[1]).encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
for port in (8080, 9090):
    threading.Thread(target=S(("0.0.0.0", port), H).serve_forever, daemon=True).start()
threading.Event().wait()
PY
SRV=$!
daemon_start "$BIN"
in1 env HOME="$T1/home" SOCKETLEY_SOCKET="$T1/daemon.sock" "$BIN" daemon >>"$T1/daemon.log" 2>&1 &
D1=$!
ino env HOME="$TO/home" SOCKETLEY_SOCKET="$TO/daemon.sock" "$BIN" daemon >>"$TO/daemon.log" 2>&1 &
DO=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$T1/daemon.log" 2>/dev/null && grep -q "daemon started" "$TO/daemon.log" 2>/dev/null && break; sleep 0.1; done

rules() {   # rules <lines of acls>: the policy file with them
    cat > "$T/rules.hujson" <<EOF
{
  "tagOwners": {"tag:client": [], "tag:other": [], "tag:router": []},
  "hosts": {"office": "192.168.10.0/24"},
  "acls": [
$1
  ]
}
EOF
}
rules '    {"action": "accept", "src": ["tag:client"], "dst": ["office:8080"]},
    {"action": "accept", "src": ["tag:other"], "dst": ["tag:router:9090"]},'
"$BIN" create mesh home --mode control -p "$PC" --bind 10.1.0.1 --stun 0 --acl "$T/rules.hujson" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
KC=$("$BIN" home key create --tags tag:client 2>&1)
KO=$("$BIN" home key create --tags tag:other 2>&1)
KR=$("$BIN" home key create --tags tag:router --preapproved 2>&1)
"$BIN" create mesh client --mode node --to "http://10.1.0.1:$PC" --join "$KC" --hostname client -p 41721 --accept-routes --no-dns -s >/dev/null 2>&1
ocli create mesh other --mode node --to "http://10.1.0.1:$PC" --join "$KO" --hostname other -p 41722 --accept-routes --no-dns -s >/dev/null 2>&1
cli1 create mesh router --mode node --to "http://10.1.0.1:$PC" --join "$KR" --hostname router -p 41723 --advertise-routes 192.168.10.0/24 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 150); do
    [ -n "$(addr_of "$BIN" client)" ] && [ "$(addr_of "$BIN" client)" != "-" ] && [ -n "$(addr_of ocli other)" ] && [ "$(addr_of ocli other)" != "-" ] &&
        [ -n "$(addr_of cli1 router)" ] && [ "$(addr_of cli1 router)" != "-" ] && break
    sleep 0.1
done
AC=$(addr_of "$BIN" client); AO=$(addr_of ocli other)
for _ in $(seq 1 100); do [ "$("$BIN" home routes 2>/dev/null | grep -c "approved.yes")" = 1 ] && break; sleep 0.1; done
# to <source address> <port>: what the LAN's device answers a connection from that node, empty when none is made
to() { local in=here; [ "$1" = "$AO" ] && in=ino; $in timeout 3 python3 -c '
import socket, sys
try:
    s = socket.create_connection(("192.168.10.50", int(sys.argv[2])), timeout=2, source_address=(sys.argv[1], 0))
    print(s.recv(64).decode().strip())
except Exception:
    pass' "$1" "$2" 2>/dev/null; }
here() { "$@"; }
until_to() { for _ in $(seq 1 "${4:-80}"); do [ "$(to "$1" "$2")" = "$3" ] && return 0; sleep 0.2; done; return 1; }

until_to "$AC" 8080 "port 8080"; r=$?
check "the port the rules name for the range is let through to the LAN's device" '[ $r -eq 0 ]' \
    "$(to "$AC" 8080); $("$BIN" client peers 2>&1); routes: $("$BIN" home routes 2>&1 | tr '\n' ';'); rules: $(ip rule | tr '\n' ';'); table: $(ip route show table all | grep sl-client | tr '\n' ';'); allowed: $(wg show sl-client allowed-ips 2>&1 | tr '\n' ';'); router: $(cli1 router peers 2>&1 | tr '\n' ';') $(in1 wg show sl-router allowed-ips 2>&1 | tr '\n' ';')"
check "another port of the same device is not" '[ -z "$(to "$AC" 9090)" ]' "$(to "$AC" 9090)"
check "a node the rules give nothing of the range reaches nothing of it" '[ -z "$(to "$AO" 8080)" ] && [ -z "$(to "$AO" 9090)" ]' \
    "8080: $(to "$AO" 8080), 9090: $(to "$AO" 9090)"
check "the router's table holds a set for the range" 'in1 nft list table inet socketley_mesh_router | grep -q "set r0"' \
    "$(in1 nft list table inet socketley_mesh_router 2>&1 | head -30)"

# ─── the rules change ───
rules '    {"action": "accept", "src": ["tag:client"], "dst": ["office:9090"]},
    {"action": "accept", "src": ["tag:other"], "dst": ["192.168.10.50:8080"]},'
until_to "$AC" 9090 "port 9090"; r=$?
check "a rule edited in is taken up: the new port goes through" '[ $r -eq 0 ]' "$(to "$AC" 9090); $("$BIN" home policy show 2>&1 | head -8)"
gone=""
for _ in $(seq 1 40); do [ -z "$(to "$AC" 8080)" ] && gone=1 && break; sleep 0.2; done
check "and the one taken out goes with it" '[ -n "$gone" ]' "$(to "$AC" 8080)"
until_to "$AO" 8080 "port 8080"; r=$?
check "a rule for one address of the range lets that address's port through, for whom it names" '[ $r -eq 0 ] && [ -z "$(to "$AO" 9090)" ]' \
    "8080: $(to "$AO" 8080), 9090: $(to "$AO" 9090)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
