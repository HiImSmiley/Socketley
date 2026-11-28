#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a subnet router. A LAN (192.168.10.0/24) lies behind two nodes that offer it; another node reaches
# a device of that LAN, which knows nothing of the mesh, once an admin approves the route and the node takes routes.
#
#   this namespace: the coordination, node "laptop" (--accept-routes) and node "plain" (takes none)
#   namespace R1: node "router" (--advertise-routes), namespace R2: node "spare" (the same route)
#   namespace LAN: a device at 192.168.10.50, a bridge to both routers
#
# What each check would catch:
#   * a route in use before an admin approved it, or by a node that was not told to take routes
#   * an approved route not carried: no ping to the LAN's device, or no route and rule for it in the node's table
#   * a router that does not rewrite the source: the device, which has no route back, never answers
#   * two routers handed one prefix at once, which WireGuard takes for one peer only
#   * a router that died keeping the prefix: no failover to the spare within half a minute
#   * a rejected route still carried
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh's subnet routers ==="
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

echo "=== Integration: a mesh's subnet routers ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to read the router's NAT back"; exit 0; }

daemon_isolate meshroutes
PC=$((SL_PORT_BASE + 1955))
unset SOCKETLEY_CONFIG
NS=()
mkns() { unshare -n sleep 100000 & NS+=("$!"); sleep 0.15; echo "${NS[-1]}" > "$SOCKETLEY_TMPD/ns.$1"; }
mkns r1; mkns r2; mkns lan
R1=$(cat "$SOCKETLEY_TMPD/ns.r1"); R2=$(cat "$SOCKETLEY_TMPD/ns.r2"); LAN=$(cat "$SOCKETLEY_TMPD/ns.lan")
in1() { nsenter -t "$R1" -n -- "$@"; }
in2() { nsenter -t "$R2" -n -- "$@"; }
inl() { nsenter -t "$LAN" -n -- "$@"; }
# The internet: a bridge here, this namespace's address on it, and a wire to each router.
ip link add inet0 type bridge; ip link set inet0 up; ip addr add 10.1.0.1/24 dev inet0
ip link add w1 type veth peer name e0 netns "/proc/$R1/ns/net"; ip link set w1 master inet0; ip link set w1 up
ip link add w2 type veth peer name e0 netns "/proc/$R2/ns/net"; ip link set w2 master inet0; ip link set w2 up
in1 ip link set lo up; in1 ip addr add 10.1.0.2/24 dev e0; in1 ip link set e0 up
in2 ip link set lo up; in2 ip addr add 10.1.0.3/24 dev e0; in2 ip link set e0 up
# The LAN: a bridge in its namespace, a port to each router and the device's address on the bridge itself.
inl ip link set lo up; inl ip link add br0 type bridge; inl ip link set br0 up; inl ip addr add 192.168.10.50/24 dev br0
in1 ip link add lan0 type veth peer name p1 netns "/proc/$LAN/ns/net"; in1 ip addr add 192.168.10.1/24 dev lan0; in1 ip link set lan0 up
in2 ip link add lan0 type veth peer name p2 netns "/proc/$LAN/ns/net"; in2 ip addr add 192.168.10.2/24 dev lan0; in2 ip link set lan0 up
inl ip link set p1 master br0; inl ip link set p1 up; inl ip link set p2 master br0; inl ip link set p2 up

T1=$(mktemp -d /tmp/socketley-meshr1-XXXXXX); T2=$(mktemp -d /tmp/socketley-meshr2-XXXXXX)
mkdir -p "$T1/home" "$T2/home"
cli1() { in1 env HOME="$T1/home" SOCKETLEY_SOCKET="$T1/daemon.sock" "$BIN" "$@"; }
cli2() { in2 env HOME="$T2/home" SOCKETLEY_SOCKET="$T2/daemon.sock" "$BIN" "$@"; }
D1=""; D2=""
cleanup() {
    [ -n "$D1" ] && kill "$D1" 2>/dev/null; [ -n "$D2" ] && kill "$D2" 2>/dev/null
    daemon_sweep "$T1/daemon.sock" 2>/dev/null; daemon_sweep "$T2/daemon.sock" 2>/dev/null
    kill "${NS[@]}" 2>/dev/null
    rm -rf "$T1" "$T2"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
in1 env HOME="$T1/home" SOCKETLEY_SOCKET="$T1/daemon.sock" "$BIN" daemon >>"$T1/daemon.log" 2>&1 & D1=$!
in2 env HOME="$T2/home" SOCKETLEY_SOCKET="$T2/daemon.sock" "$BIN" daemon >>"$T2/daemon.log" 2>&1 & D2=$!
for f in "$T1" "$T2"; do for _ in $(seq 1 100); do grep -q "daemon started" "$f/daemon.log" 2>/dev/null && break; sleep 0.1; done; done

"$BIN" create mesh home --mode control -p "$PC" --bind 10.1.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh laptop --mode node --to "http://10.1.0.1:$PC" --join "$K" --hostname laptop -p 41711 --accept-routes --no-dns -s >/dev/null 2>&1
"$BIN" create mesh plain --mode node --to "http://10.1.0.1:$PC" --join "$K" --hostname plain -p 41712 --no-dns -s >/dev/null 2>&1
out=$("$BIN" create mesh bad --mode node --to "http://10.1.0.1:$PC" --join "$K" --advertise-routes 0.0.0.0/0 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--advertise-routes takes no default route" '[ "$rc" -ne 0 ] && [[ "$out" == *"takes no default route"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode node --to "http://10.1.0.1:$PC" --join "$K" --no-snat 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--no-snat without a route to carry is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--no-snat is a router"* ]]' "rc $rc: $out"
cli1 create mesh router --mode node --to "http://10.1.0.1:$PC" --join "$K" --hostname router -p 41713 --advertise-routes 192.168.10.0/24 --no-dns -s >/dev/null 2>&1
running() { for _ in $(seq 1 150); do "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0; sleep 0.1; done; return 1; }
running "$BIN" laptop; r1=$?; running "$BIN" plain; r2=$?; running cli1 router; r3=$?
check "the nodes run, the router among them" '[ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ $r3 -eq 0 ]' "$("$BIN" laptop peers 2>&1 | head -1); $(cli1 router peers 2>&1 | head -1); $(tail -3 "$T1/daemon.log")"
reaches() { local secs=$1 to=$2 from=$3; for _ in $(seq 1 "$secs"); do ping -c 1 -W 1 -I "$from" "$to" >/dev/null 2>&1 && return 0; done; return 1; }
AL=$("$BIN" laptop peers | head -1 | awk '{print $6}'); AP=$("$BIN" plain peers | head -1 | awk '{print $6}')

# ─── offered, not yet approved ───
rt=$("$BIN" home routes 2>&1)
check "the route is listed as offered and pending" 'grep -qP "^router\t192.168.10.0/24\tpending\t-" <<<"$rt"' "$rt"
check "and is no way yet: the LAN's device is not reached" '! reaches 2 192.168.10.50 "$AL"' "$(ip route show table all | grep 192.168.10)"
out=$("$BIN" home routes router --approve 192.168.99.0/24 2>&1); rc=$?
check "a route the node does not offer cannot be approved" '[ "$rc" -ne 0 ] && [[ "$out" == *"offers no route 192.168.99.0/24"* ]]' "rc $rc: $out"

# ─── approved ───
out=$("$BIN" home routes router --approve 192.168.10.0/24 2>&1); rc=$?
check "an admin approves it" '[ "$rc" -eq 0 ]' "rc $rc: $out"
reaches 20 192.168.10.50 "$AL"; r=$?
check "the node that takes routes reaches the LAN's device, which knows no way back" '[ $r -eq 0 ]' \
    "$("$BIN" laptop peers 2>&1); $(ip route show table all | grep 192.168.10); $(ip rule | grep 192.168.10); $(in1 nft list ruleset 2>&1 | tail -12)"
check "by a route and a rule of its own table" 'ip route show table all | grep -q "192.168.10.0/24 dev sl-laptop" && ip rule | grep -q "to 192.168.10.0/24 lookup"' \
    "$(ip route show table all | grep 192.168.10); $(ip rule)"
check "the router gives what it carries its own address in the LAN" 'grep -q "iifname \"sl-router\" oifname != \"sl-router\" masquerade" <<<"$(in1 nft list table inet socketley_mesh_router_nat 2>&1)"' \
    "$(in1 nft list ruleset 2>&1)"
check "the node that was not told to take routes has none, and its allowed addresses hold no LAN" \
    '! ip route show table all | grep -q "192.168.10.0/24 dev sl-plain" && ! wg_dump sl-plain "$BIN" plain | cut -f4 | grep -q 192.168.10' "$(wg_dump sl-plain "$BIN" plain | cut -f1,4 2>&1)"
check "routes says who carries it" '"$BIN" home routes | grep -qP "^router\t192.168.10.0/24\tapproved\tyes"' "$("$BIN" home routes 2>&1)"
for _ in $(seq 1 50); do "$BIN" stats laptop | grep -q "^routes_taken:1" && break; sleep 0.2; done
check "and the node counts it" '"$BIN" stats laptop | grep -q "^routes_taken:1"' "$("$BIN" stats laptop | grep routes)"

# ─── a second router of the same prefix ───
cli2 create mesh spare --mode node --to "http://10.1.0.1:$PC" --join "$K" --hostname spare -p 41714 --advertise-routes 192.168.10.0/24 --no-dns -s >/dev/null 2>&1
running cli2 spare
"$BIN" home routes spare --approve all >/dev/null 2>&1
sleep 2
check "a second router of the prefix stands by: one peer holds it, the first" \
    '"$BIN" home routes | grep -qP "^spare\t192.168.10.0/24\tapproved\tstandby" && [ "$(wg_dump sl-laptop "$BIN" laptop | cut -f4 | grep -c 192.168.10.0/24)" -eq 1 ]' \
    "$("$BIN" home routes 2>&1); $(wg_dump sl-laptop "$BIN" laptop | cut -f1,4 2>&1)"
kill -9 "$D1" 2>/dev/null; daemon_sweep "$T1/daemon.sock" 2>/dev/null; D1=""
in1 ip link del sl-router 2>/dev/null
over=""
for _ in $(seq 1 45); do "$BIN" home routes | grep -qP "^spare\t192.168.10.0/24\tapproved\tyes" && over=1 && break; sleep 1; done
check "the router gone, the spare takes the prefix over within a minute" '[ -n "$over" ]' "$("$BIN" home routes 2>&1)"
reaches 30 192.168.10.50 "$AL"; r=$?
check "and the LAN's device is reached again, through it" '[ $r -eq 0 ]' "$("$BIN" laptop peers 2>&1); $(wg show sl-laptop allowed-ips 2>&1)"

# ─── rejected ───
"$BIN" home routes spare --reject all >/dev/null 2>&1
gone=""
for _ in $(seq 1 50); do ip route show table all | grep -q "192.168.10.0/24 dev sl-laptop" || { gone=1; break; }; sleep 0.2; done
check "a rejected route is taken out of the node's table, and its rule with it" '[ -n "$gone" ] && ! ip rule | grep -q "to 192.168.10.0/24 lookup"' \
    "$(ip route show table all | grep 192.168.10); $(ip rule)"
check "the audit log holds the offer, the approval and the rejection" \
    '"$BIN" home audit | grep -q "route.offer" && "$BIN" home audit | grep -q "route.approve" && "$BIN" home audit | grep -q "route.reject"' "$("$BIN" home audit 2>&1 | grep route)"

# ─── the network's names for the LAN's devices ───
# A resolver on the router that answers its LAN, with the mesh's members among its names (--recursion lan,mesh): a
# device that runs nothing of the mesh asks its router for a member by name.
if command -v dig >/dev/null 2>&1; then
    cli1 create dns names -p 53 --bind 192.168.10.1 --recursion lan,mesh --shards 1 -s >/dev/null 2>&1
    got=""
    for _ in $(seq 1 100); do got=$(inl dig +time=1 +tries=1 +short @192.168.10.1 laptop.home.internal 2>/dev/null); [ "$got" = "$AL" ] && break; sleep 0.2; done
    check "a device of the LAN asks the router's resolver for a member's name and is given its mesh address" '[ "$got" = "$AL" ]' \
        "got '$got', want $AL; $(grep -i "names\|dns" "$T1/daemon.log" | tail -3)"
    st=$(inl dig +time=2 +tries=1 @192.168.10.1 nosuch.home.internal 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
    check "and a name no member has is said not to be" '[ "$st" = NXDOMAIN ]' "$st"
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
