#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: two sites joined by their subnet routers, each a mesh node with --advertise-routes, --accept-routes
# and --no-snat, so a machine of one LAN reaches a machine of the other under its own address.
#
#   LAN a 10.81.0.0/24: host 10.81.0.2 -- router "ra" (10.81.0.1 | 203.0.113.11) -- the internet, coordination 203.0.113.1
#   LAN b 10.82.0.0/24: host 10.82.0.2 -- router "rb" (10.82.0.1 | 203.0.113.12) -- the same internet
#
# Neither host runs anything of the mesh; each LAN's router is its default gateway, which is where a site's own router
# would send the other site's prefix. The host of b answers each connection with the address it came from.
#
# What each check would catch:
#   * a route offered but not taken by the other router: no way from one LAN to the other
#   * --no-snat not honoured: the host of b seeing the router's address, not the host of a's
#   * the way back missing: a connection that never completes
#   * a router that takes routes without --accept-routes
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: two sites over a mesh ==="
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

echo "=== Integration: two sites over a mesh ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshsites
PC=$((SL_PORT_BASE + 1960)); PW=$((SL_PORT_BASE + 1961))
unset SOCKETLEY_CONFIG
PIDS=()
ns() { unshare -n sleep 100000 & PIDS+=($!); sleep 0.2; }
ns; RA=${PIDS[0]}; ns; RB=${PIDS[1]}; ns; HA=${PIDS[2]}; ns; HB=${PIDS[3]}
in_() { local p=$1; shift; nsenter -t "$p" -n -- "$@"; }
ip link add w0 type bridge
ip addr add 203.0.113.1/24 dev w0
ip link set w0 up
site() {   # site <router pid> <host pid> <letter> <wan address> <lan prefix>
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
    in_ "$h" ip link set lo up
    in_ "$h" ip addr add "$lan.2/24" dev eth0
    in_ "$h" ip link set eth0 up
    in_ "$h" ip route add default via "$lan.1"
}
site "$RA" "$HA" a 203.0.113.11 10.81.0
site "$RB" "$HB" b 203.0.113.12 10.82.0

nsenter -t "$HB" -n -- python3 - "$PW" <<'PY' &
import socketserver, sys
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall((self.client_address[0] + "\n").encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
PY
SITE=$!
seen() { in_ "$HA" timeout 3 bash -c "exec 3<>/dev/tcp/10.82.0.2/$PW && head -1 <&3" 2>/dev/null; }

TA=$(mktemp -d /tmp/socketley-meshsites-a-XXXXXX); TB=$(mktemp -d /tmp/socketley-meshsites-b-XXXXXX)
mkdir -p "$TA/home" "$TB/home"
acli() { in_ "$RA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" "$@"; }
bcli() { in_ "$RB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" "$@"; }
DA=""; DB=""
cleanup() {
    [ -n "$DA" ] && kill "$DA" 2>/dev/null
    [ -n "$DB" ] && kill "$DB" 2>/dev/null
    daemon_sweep "$TA/daemon.sock" 2>/dev/null
    daemon_sweep "$TB/daemon.sock" 2>/dev/null
    kill "$SITE" "${PIDS[@]}" 2>/dev/null
    rm -rf "$TA" "$TB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
in_ "$RA" env HOME="$TA/home" SOCKETLEY_SOCKET="$TA/daemon.sock" "$BIN" daemon >>"$TA/daemon.log" 2>&1 &
DA=$!
in_ "$RB" env HOME="$TB/home" SOCKETLEY_SOCKET="$TB/daemon.sock" "$BIN" daemon >>"$TB/daemon.log" 2>&1 &
DB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TA/daemon.log" 2>/dev/null && grep -q "daemon started" "$TB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh net --mode control -p "$PC" --bind 203.0.113.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" net key create --reusable --preapproved 2>&1)
acli create mesh ra --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname ra -p 41661 \
    --advertise-routes 10.81.0.0/24 --no-snat --no-dns -s >/dev/null 2>&1
bcli create mesh rb --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname rb -p 41662 \
    --advertise-routes 10.82.0.0/24 --accept-routes --no-snat --no-dns -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$("$BIN" net routes 2>/dev/null | grep -c "approved.yes")" = 2 ] && break; sleep 0.1; done
check "both routers' prefixes are approved, each their one router" '[ "$("$BIN" net routes | grep -cP "\tapproved\tyes$")" = 2 ]' "$("$BIN" net routes 2>&1)"
for _ in $(seq 1 50); do [ "$(bcli stats rb | sed -n 's/^routes_taken://p')" = 1 ] && break; sleep 0.1; done
sleep 1
check "ra, without --accept-routes, takes none: no way from its LAN to the other" \
    '[ "$(acli stats ra | sed -n "s/^routes_taken://p")" = 0 ] && [ -z "$(seen)" ]' "$(acli stats ra | grep routes_); saw $(seen)"

acli stop ra >/dev/null 2>&1
acli edit ra --accept-routes >/dev/null 2>&1
acli start ra >/dev/null 2>&1
got=""
for _ in $(seq 1 150); do got=$(seen); [ -n "$got" ] && break; sleep 0.1; done
check "with --accept-routes on both, a host of LAN a reaches a host of LAN b" '[ -n "$got" ]' \
    "$(acli stats ra | grep routes_); $(in_ "$RA" ip rule | tr '\n' ';'); $(in_ "$RA" ip route show table all | grep sl- | tr '\n' ';')"
check "which sees it under its own address, not a router's (--no-snat)" '[ "$got" = 10.81.0.2 ]' "$got"
check "and a ping goes there and back" 'in_ "$HA" ping -c 1 -W 3 10.82.0.2 >/dev/null 2>&1' ""
check "the other way too" 'in_ "$HB" ping -c 1 -W 3 10.81.0.2 >/dev/null 2>&1' ""
check "neither router holds a source NAT" '! in_ "$RA" nft list ruleset 2>/dev/null | grep -q masquerade && ! in_ "$RB" nft list ruleset 2>/dev/null | grep -q masquerade' \
    "$(in_ "$RA" nft list ruleset 2>&1 | grep -c masquerade)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
