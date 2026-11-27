#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a service with an address and a name of its own (socketley <mesh> service add), on a port of the
# node that hosts it: a rule names the service, not the node, and lets in that port at that address alone.
#
#   this namespace: the coordination, node "client" (tag:client)
#   the other: node "host" (tag:host), with something that answers on 8080 and on 9090 of every address
#
# What each check would catch:
#   * no address or name given to the service, or the host not holding the address
#   * a rule for the service read as one for its host: the host's own address reached, or another port of the service
#   * the service's name not answered by a node that may reach it
#   * a service taken away leaving its address on the host or its name in the network
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh service with an address of its own ==="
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

echo "=== Integration: a mesh service with an address of its own ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed, the rules are held in it"; exit 0; }
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is needed to ask for the service's name"; exit 0; }

daemon_isolate meshservice
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1860))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshsvc-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""; SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
nsenter -t "$NSB" -n -- python3 - <<'PY' &
import socketserver, threading
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(("port %d at %s\n" % (self.server.server_address[1], self.request.getsockname()[0])).encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
for port in (8080, 9090):
    threading.Thread(target=S(("0.0.0.0", port), H).serve_forever, daemon=True).start()
threading.Event().wait()
PY
SRV=$!
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

cat > "$T/rules.hujson" <<'EOF'
{
  "tagOwners": {"tag:client": [], "tag:host": [], "tag:app": []},
  "acls": [{"action": "accept", "src": ["tag:client"], "dst": ["tag:app:8080,9090"]}]
}
EOF
"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 --acl "$T/rules.hujson" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
KC=$("$BIN" home key create --tags tag:client 2>&1)
KH=$("$BIN" home key create --tags tag:host 2>&1)
"$BIN" create mesh client --mode node --to "http://10.9.0.1:$PC" --join "$KC" --hostname client -p 41731 --no-dns -s >/dev/null 2>&1
bcli create mesh host --mode node --to "http://10.9.0.1:$PC" --join "$KH" --hostname host -p 41732 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of "$BIN" client)" ] && [ "$(addr_of "$BIN" client)" != "-" ] && [ -n "$(addr_of bcli host)" ] && [ "$(addr_of bcli host)" != "-" ] && break
    sleep 0.1
done
AC=$(addr_of "$BIN" client); AH=$(addr_of bcli host)
# to <address> <port>: what answers a connection from the client there, empty when none is made
to() { timeout 3 python3 -c '
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
    print(s.recv(64).decode().strip())
except Exception:
    pass' "$1" "$2" 2>/dev/null; }

out=$("$BIN" home service add app --port 8080 2>&1); rc=$?
check "a service with no host is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"needs --host"* ]]' "rc $rc: $out"
out=$("$BIN" home service add app --host host 2>&1); rc=$?
check "and one with no port" '[ "$rc" -ne 0 ] && [[ "$out" == *"needs --port"* ]]' "rc $rc: $out"
AS=$("$BIN" home service add app --host host --port 8080 --tags tag:app 2>&1); rc=$?
check "service add gives the service an address of the network's" '[ "$rc" -eq 0 ] && [[ "$AS" == 100.* ]] && [ "$AS" != "$AH" ]' "rc $rc: $AS"
check "and lists it with its host and its port" '"$BIN" home service list | grep -qP "^app\t$AS\thost\t8080\ttag:app$"' "$("$BIN" home service list 2>&1)"
held=""
for _ in $(seq 1 60); do inb ip -4 addr show dev sl-host | grep -q "inet $AS/32" && held=1 && break; sleep 0.1; done
check "the host holds the service's address beside its own" '[ -n "$held" ]' "$(inb ip addr show dev sl-host 2>&1)"
got=""
for _ in $(seq 1 60); do got=$(to "$AS" 8080); [ -n "$got" ] && break; sleep 0.2; done
check "the client reaches the service at its own address, on its port" '[ "$got" = "port 8080 at $AS" ]' \
    "$got; $("$BIN" client peers 2>&1); $(inb nft list table inet socketley_mesh_host 2>&1 | tail -20)"
check "not on another port, though the rule names it: the service is its one port" '[ -z "$(to "$AS" 9090)" ]' "$(to "$AS" 9090)"
check "and not at the host's own address: the rule is the service's, not the host's" '[ -z "$(to "$AH" 8080)" ]' "$(to "$AH" 8080)"
name=$(dig +time=2 +tries=1 +short "@$AC" app.home.internal 2>/dev/null)
check "the service's name is answered with its address" '[ "$name" = "$AS" ]' "$name"

"$BIN" home service del app >/dev/null 2>&1
gone=""
for _ in $(seq 1 60); do ! inb ip -4 addr show dev sl-host | grep -q "inet $AS/32" && [ -z "$(dig +time=1 +tries=1 +short "@$AC" app.home.internal 2>/dev/null)" ] && gone=1 && break; sleep 0.1; done
check "a service taken away leaves no address on its host and no name" '[ -n "$gone" ] && [ "$("$BIN" home service list | wc -l)" = 1 ]' \
    "$(inb ip -4 addr show dev sl-host 2>&1 | tr '\n' ' '); $("$BIN" home service list 2>&1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
