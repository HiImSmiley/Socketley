#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: an app connector. The rules name an app by its domains and the nodes its names are reached
# through (nodeAttrs, Tailscale's shape); a node asks its own stub for the app's name, the connector resolves it, and
# the address it finds becomes a route through the connector, with no prefix written down by anybody.
#
#   internet (this namespace): the coordination, a nameserver that knows app.example, and the app at 198.51.100.7
#   connector's namespace: the node "gate" (tag:connector), which reaches the internet
#   user's namespace: the node "desk" (tag:user), which reaches the coordination and nothing else
#
# The app answers each connection with the address it came from.
#
# What each check would catch:
#   * an app's name not asked of its connector: no answer at a node that has no nameserver of its own
#   * the address the connector found not made a route: the app not reached from the user's node
#   * the connector not giving what it carries its own address: no answer finding the way back
#   * a name under a domain written `*.` not taken as the app's
#   * a name that is no app's sent to the connector too
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh app connector ==="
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

echo "=== Integration: a mesh app connector ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed, the connector's NAT is held in it"; exit 0; }
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is needed to ask for the app's name"; exit 0; }

daemon_isolate meshapp
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1850)); PD=$((SL_PORT_BASE + 1851)); PW=$((SL_PORT_BASE + 1852))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSG=$!
sleep 0.2
unshare -n sleep 100000 &
NSU=$!
sleep 0.2
ing() { nsenter -t "$NSG" -n -- "$@"; }
inu() { nsenter -t "$NSU" -n -- "$@"; }
ip link add inet0 type dummy; ip addr add 198.51.100.7/32 dev inet0; ip link set inet0 up
ip link add g0 type veth peer name e0 netns "/proc/$NSG/ns/net"
ip addr add 10.5.0.1/24 dev g0; ip link set g0 up
ip link add u0 type veth peer name e0 netns "/proc/$NSU/ns/net"
ip addr add 10.6.0.1/24 dev u0; ip link set u0 up
sysctl -qw net.ipv4.ip_forward=1
ing ip link set lo up; ing ip addr add 10.5.0.2/24 dev e0; ing ip link set e0 up; ing ip route add default via 10.5.0.1
# The user's machine knows the way to the coordination's network and to nothing beyond it.
inu ip link set lo up; inu ip addr add 10.6.0.2/24 dev e0; inu ip link set e0 up; inu ip route add 10.5.0.0/24 via 10.6.0.1

TG=$(mktemp -d /tmp/socketley-meshapp-g-XXXXXX); TU=$(mktemp -d /tmp/socketley-meshapp-u-XXXXXX)
mkdir -p "$TG/home" "$TU/home"
gcli() { ing env HOME="$TG/home" SOCKETLEY_SOCKET="$TG/daemon.sock" "$BIN" "$@"; }
ucli() { inu env HOME="$TU/home" SOCKETLEY_SOCKET="$TU/daemon.sock" "$BIN" "$@"; }
DG=""; DU=""; SITE=""; NAMES=""
cleanup() {
    [ -n "$SITE" ] && kill "$SITE" 2>/dev/null
    [ -n "$NAMES" ] && kill "$NAMES" 2>/dev/null
    [ -n "$DG" ] && kill "$DG" 2>/dev/null
    [ -n "$DU" ] && kill "$DU" 2>/dev/null
    daemon_sweep "$TG/daemon.sock" 2>/dev/null
    daemon_sweep "$TU/daemon.sock" 2>/dev/null
    kill "$NSG" "$NSU" 2>/dev/null
    rm -rf "$TG" "$TU"
    daemon_stop
}
trap cleanup EXIT
python3 - "$PW" <<'PY' &
import socketserver, sys
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall((self.client_address[0] + "\n").encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(("198.51.100.7", int(sys.argv[1])), H).serve_forever()
PY
SITE=$!
FAKEDNS_ADDR=10.5.0.1 python3 "$HERE/lib_fake_dns.py" "$PD" 0 normal app.example=198.51.100.7 deep.app.example=198.51.100.7 other.example=192.0.2.9 >/dev/null 2>&1 &
NAMES=$!
# The connector asks the internet's nameserver; the user's machine has none.
printf 'nameserver 10.5.0.1\noptions port:%s\n' "$PD" > "$TG/resolv.conf"
: > "$TU/resolv.conf"
daemon_start "$BIN"
ing env HOME="$TG/home" SOCKETLEY_SOCKET="$TG/daemon.sock" SOCKETLEY_RESOLV_CONF="$TG/resolv.conf" "$BIN" daemon >>"$TG/daemon.log" 2>&1 &
DG=$!
inu env HOME="$TU/home" SOCKETLEY_SOCKET="$TU/daemon.sock" SOCKETLEY_RESOLV_CONF="$TU/resolv.conf" "$BIN" daemon >>"$TU/daemon.log" 2>&1 &
DU=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TG/daemon.log" 2>/dev/null && grep -q "daemon started" "$TU/daemon.log" 2>/dev/null && break; sleep 0.1; done

cat > "$T/rules.hujson" <<'EOF'
{
  "tagOwners": {"tag:connector": [], "tag:user": []},
  "acls": [{"action": "accept", "src": ["tag:user"], "dst": ["autogroup:internet:*"]}],
  "nodeAttrs": [
    {"target": ["*"], "app": {"tailscale.com/app-connectors": [
      {"name": "app", "connectors": ["tag:connector"], "domains": ["app.example", "*.app.example"]}
    ]}}
  ]
}
EOF
"$BIN" create mesh home --mode control -p "$PC" --bind 10.5.0.1 --stun 0 --acl "$T/rules.hujson" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
KG=$("$BIN" home key create --tags tag:connector 2>&1)
KU=$("$BIN" home key create --tags tag:user 2>&1)
gcli create mesh gate --mode node --to "http://10.5.0.1:$PC" --join "$KG" --hostname gate -p 41741 --no-dns -s >/dev/null 2>&1
ucli create mesh desk --mode node --to "http://10.5.0.1:$PC" --join "$KU" --hostname desk -p 41742 --accept-routes --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 150); do
    [ -n "$(addr_of gcli gate)" ] && [ "$(addr_of gcli gate)" != "-" ] && [ -n "$(addr_of ucli desk)" ] && [ "$(addr_of ucli desk)" != "-" ] && break
    sleep 0.1
done
AG=$(addr_of gcli gate); AD=$(addr_of ucli desk)
for _ in $(seq 1 100); do ucli desk peers 2>/dev/null | grep -q "$AG" && inu ping -c 1 -W 1 "$AG" >/dev/null 2>&1 && break; sleep 0.1; done
ask() { inu dig +time=2 +tries=1 +short "@$AD" "$@" 2>/dev/null; }
seen() { inu timeout 3 bash -c "exec 3<>/dev/tcp/198.51.100.7/$PW && head -1 <&3" 2>/dev/null; }

check "before anybody asked for the app, its address is not reached from the user's node" '[ -z "$(seen)" ]' "$(seen)"
got=""
for _ in $(seq 1 60); do got=$(ask app.example); [ "$got" = 198.51.100.7 ] && break; sleep 0.2; done
check "the user's node, with no nameserver of its own, is answered the app's name: its connector resolved it" '[ "$got" = 198.51.100.7 ]' \
    "got '$got'; $(ucli desk peers 2>&1 | tr '\n' ';'); desk: $(ucli stats desk | grep dns_ | tr '\n' ' '); gate: $(gcli stats gate | grep dns_ | tr '\n' ' ')"
routed=""
for _ in $(seq 1 60); do "$BIN" home routes 2>/dev/null | grep -qP "^gate\t198\.51\.100\.7/32\tapproved\tyes$" && routed=1 && break; sleep 0.1; done
check "the address it found is a route through the connector, approved with no admin" '[ -n "$routed" ]' "$("$BIN" home routes 2>&1)"
from=""
for _ in $(seq 1 60); do from=$(seen); [ -n "$from" ] && break; sleep 0.2; done
check "and the app is reached from the user's node, coming from the connector's address" '[ "$from" = 10.5.0.2 ]' \
    "the app saw '$from'; $(inu ip route show table all 2>&1 | grep 198.51 | tr '\n' ';'); $(ing nft list ruleset 2>&1 | grep -c masquerade) masquerade; $(ing nft list table inet socketley_mesh_gate 2>&1 | tail -14)"
check "a name under a domain written with *. is the app's too" '[ "$(ask deep.app.example)" = 198.51.100.7 ]' "$(ask deep.app.example)"
check "a name that is no app's is not sent to the connector: the user's node, which has no nameserver, has no answer" \
    '! ask other.example | grep -qE "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$"' "$(ask other.example)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
