#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, two tailscaled, sockets and a port window
# Integration test: unchanged Tailscale clients at a mesh coordination. Two tailscaled, the oldest version served and
# the newest at hand, are told the coordination with --login-server and let in with a key `key create` printed; they
# reach each other and a node of socketley's own.
#
#   bridge 10.77.0.0/24: coordination .1 (this namespace), tailscaled t1 .21, tailscaled t2 .22, socketley node s .30
#
# The addresses are private ones because a Tailscale client told an http:// coordination dials port 443 beside it,
# and after its first connection only 443, unless the coordination is at a private or loopback address.
#
# The clients are not in the repository: TAILSCALE_DIRS names directories that each hold `tailscaled` and `tailscale`
# (a release's unpacked tarball), a colon between them, oldest first. Without it the test is skipped.
#
# What each check would catch:
#   * GET /key not answered with the key the handshake is made to: a client that never gets past "fetch control key"
#   * the handshake, the records or the HTTP/2 inside them wrong: `tailscale up` that times out
#   * a registration not taken through the admission a node's hello goes through: a client in with a bad key, or one
#     with a good key not among the coordination's nodes
#   * a map the client does not take: no address on its interface, no peer in `tailscale status`
#   * a peer's endpoints, keys or addresses wrong in the map: no ping between the clients
#   * a node of socketley's own and a client not told of each other alike: no ping between them
#   * a route a client offers not taken, or told to the others before an admin approved it
#   * `tailscale logout` not ending the node's key
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: Tailscale clients at a mesh coordination ==="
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

echo "=== Integration: Tailscale clients at a mesh coordination ==="
OLD=""; NEW=""
IFS=: read -r -a dirs <<<"${TAILSCALE_DIRS:-}"
for d in "${dirs[@]}"; do
    [ -x "$d/tailscaled" ] && [ -x "$d/tailscale" ] || continue
    [ -z "$OLD" ] && OLD=$d
    NEW=$d
done
if [ -z "$OLD" ]; then
    echo "  SKIP: TAILSCALE_DIRS names no directory with tailscaled and tailscale"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
if [ ! -c /dev/net/tun ]; then
    echo "  SKIP: no /dev/net/tun for tailscaled"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
echo "  clients: $("$OLD/tailscaled" --version 2>/dev/null | head -1) and $("$NEW/tailscaled" --version 2>/dev/null | head -1)"

daemon_isolate meshts
PC=$((SL_PORT_BASE + 1940))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge
ip addr add 10.77.0.1/24 dev br0
ip link set br0 up
declare -A NS TMPD
for who in t1 t2 s; do
    unshare -n sleep 100000 &
    NS[$who]=$!
done
for _ in $(seq 1 50); do
    up=1
    for who in t1 t2 s; do [ -e "/proc/${NS[$who]}/ns/net" ] || up=""; done
    [ -n "$up" ] && break
    sleep 0.1
done
sleep 0.3
for who in t1 t2 s; do
    case $who in t1) a=21 ;; t2) a=22 ;; s) a=30 ;; esac
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0
    ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "10.77.0.$a/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
    TMPD[$who]=$(mktemp -d "/tmp/socketley-meshts-$who-XXXXXX")
    mkdir -p "${TMPD[$who]}/home"
done
in_ns() { local who=$1; shift; nsenter -t "${NS[$who]}" -n -- "$@"; }
scli() { in_ns s env HOME="${TMPD[s]}/home" SOCKETLEY_SOCKET="${TMPD[s]}/daemon.sock" "$BIN" "$@"; }
ts() {   # ts <t1|t2> <args>: that client's tailscale
    local who=$1; shift
    local dir=$OLD; [ "$who" = t2 ] && dir=$NEW
    in_ns "$who" env HOME="${TMPD[$who]}/home" "$dir/tailscale" --socket="${TMPD[$who]}/ts.sock" "$@"
}
DPIDS=""; TPID1=""; TPID2=""
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        echo "  --- coordination"; grep -v "state directory" "$SOCKETLEY_DLOG" | tail -25
        for who in t1 t2; do echo "  --- $who"; tail -25 "${TMPD[$who]}/tailscaled.log" | cut -c1-300; done
    fi
    [ -n "$TPID1" ] && kill "$TPID1" 2>/dev/null
    [ -n "$TPID2" ] && kill "$TPID2" 2>/dev/null
    [ -n "$DPIDS" ] && kill "$DPIDS" 2>/dev/null
    daemon_sweep "${TMPD[s]}/daemon.sock" 2>/dev/null
    sleep 0.3
    for who in t1 t2 s; do kill "${NS[$who]}" 2>/dev/null; rm -rf "${TMPD[$who]}"; done
    daemon_stop
}
trap cleanup EXIT
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

# The relay here is reached without TLS, which a client takes only when told so; a real one stands behind an entrance.
SOCKETLEY_MESH_DERP_PLAIN=1 daemon_start "$BIN"
in_ns s env HOME="${TMPD[s]}/home" SOCKETLEY_SOCKET="${TMPD[s]}/daemon.sock" "$BIN" daemon >>"${TMPD[s]}/daemon.log" 2>&1 &
DPIDS=$!
"$BIN" create mesh home --mode control -p "$PC" --bind 10.77.0.1 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
URL="http://10.77.0.1:$PC"
K=$("$BIN" home key create --reusable 2>&1)
# A relay with a DERP front: a Tailscale client says it runs once it has a relay or a peer it reaches.
"$BIN" create mesh rl --mode relay --to "$URL" --join "$K" --hostname rl --region lab -p "$((PC + 1))" --bind 10.77.0.1 -s >/dev/null 2>&1
check "a relay joins the coordination" 'until_ok 100 "\"\$BIN\" home relays 2>/dev/null | grep -q rl"' "$("$BIN" home relays 2>&1)"

key=$(curl -s --max-time 5 "$URL/key?v=113")
check "GET /key names the key a client makes its handshake to" \
    '[[ "$key" =~ \"publicKey\":\"mkey:[0-9a-f]{64}\" ]] && [[ "$key" == *"\"legacyPublicKey\":\"mkey:0000"* ]]' "$key"

start_tailscaled() {   # start_tailscaled <t1|t2>
    local who=$1 dir=$OLD; [ "$who" = t2 ] && dir=$NEW
    in_ns "$who" env HOME="${TMPD[$who]}/home" TS_LOGS_DIR="${TMPD[$who]}" TS_DEBUG_USE_DERP_HTTP=1 "$dir/tailscaled" --state="${TMPD[$who]}/ts.state" \
        --statedir="${TMPD[$who]}/var" --socket="${TMPD[$who]}/ts.sock" --tun=ts0 --port=41641 --no-logs-no-support \
        >"${TMPD[$who]}/tailscaled.log" 2>&1 &
    [ "$who" = t1 ] && TPID1=$! || TPID2=$!
    until_ok 100 '[ -S "${TMPD['"$who"']}/ts.sock" ]'
}
start_tailscaled t1
start_tailscaled t2

out=$(ts t1 up --login-server="$URL" --authkey="not.a.key" --hostname=t1 --accept-dns=false --netfilter-mode=off --timeout=15s 2>&1); rc=$?
check "a client with a key that is none is not let in, and is told so" '[ "$rc" -ne 0 ] && ! "$BIN" home nodes | grep -qP "\tt1\t"' \
    "rc $rc: $out; $("$BIN" home nodes 2>&1)"
out=$(ts t1 up --login-server="$URL" --authkey="$K" --hostname=t1 --accept-dns=false --netfilter-mode=off --timeout=30s 2>&1); rc=$?
check "the oldest client served is let in with a key of the coordination" '[ "$rc" = 0 ]' "rc $rc: $out"
check "and is among its nodes, online" 'until_ok 100 "\"\$BIN\" home nodes | grep -qP \"^[0-9]+\tt1\t.*\tonline\""' "$("$BIN" home nodes 2>&1)"
A1=$("$BIN" home show t1 2>/dev/null | sed -n 's/^address: *//p' | head -1)
check "its interface has the address the coordination gave it" '[ -n "$A1" ] && [ "$(ts t1 ip -4 2>/dev/null)" = "$A1" ]' \
    "coordination: $A1; client: $(ts t1 ip -4 2>&1)"
out=$(ts t2 up --login-server="$URL" --authkey="$K" --hostname=t2 --accept-dns=false --netfilter-mode=off --timeout=30s 2>&1); rc=$?
check "the newest client is let in the same way" '[ "$rc" = 0 ]' "rc $rc: $out"
A2=$("$BIN" home show t2 2>/dev/null | sed -n 's/^address: *//p' | head -1)
check "each client holds a connection to the relay's DERP front" \
    'until_ok 100 "[ \"\$(\"\$BIN\" stats rl | sed -n \"s/^derp_clients://p\")\" -ge 2 ]"' "$("$BIN" stats rl 2>&1 | grep -i derp)"
check "each client is told of the other" \
    'until_ok 100 "ts t1 status 2>/dev/null | grep -q \"^$A2 \" && ts t2 status 2>/dev/null | grep -q \"^$A1 \""' \
    "t1: $(ts t1 status 2>&1 | head -5); t2: $(ts t2 status 2>&1 | head -5)"
check "a ping goes from the old client to the new one" 'until_ok 30 "in_ns t1 ping -c 1 -W 2 $A2 >/dev/null 2>&1"' \
    "$(ts t1 status 2>&1 | head -4); $(ts t1 ping --c 2 --timeout 2s "$A2" 2>&1 | tail -2)"
check "and back" 'until_ok 30 "in_ns t2 ping -c 1 -W 2 $A1 >/dev/null 2>&1"' "$(ts t2 status 2>&1 | head -4)"

# A node of socketley's own in the same network.
scli create mesh s --mode node --to "$URL" --join "$K" --hostname s --no-dns -s >/dev/null 2>&1
check "a node of socketley's own joins the same network" 'until_ok 100 "\"\$BIN\" home nodes | grep -qP \"^[0-9]+\ts\t.*\tonline\""' \
    "$("$BIN" home nodes 2>&1)"
AS=$("$BIN" home show s 2>/dev/null | sed -n 's/^address: *//p' | head -1)
check "the clients are told of it, and it of them" \
    'until_ok 100 "ts t1 status 2>/dev/null | grep -q \"^$AS \" && scli s peers 2>/dev/null | grep -q \"^t1\""' \
    "t1: $(ts t1 status 2>&1 | head -5); s: $(scli s peers 2>&1)"
check "a ping goes from socketley's node to a client" 'until_ok 30 "in_ns s ping -c 1 -W 2 $A1 >/dev/null 2>&1"' \
    "$(scli s peers 2>&1); $(ts t1 status 2>&1 | head -5)"
check "and from a client to socketley's node" 'until_ok 30 "in_ns t2 ping -c 1 -W 2 $AS >/dev/null 2>&1"' \
    "$(scli s peers 2>&1); $(ts t2 status 2>&1 | head -5)"

# A client that offers a route is a subnet router as a node of socketley's own is: offered, approved, then told.
ts t1 set --advertise-routes=192.168.50.0/24 >/dev/null 2>&1
check "a route a client offers waits at the coordination for an admin" \
    'until_ok 100 "\"\$BIN\" home routes | grep -qP \"^t1\t192.168.50.0/24\tpending\""' "$("$BIN" home routes 2>&1)"
check "and no other client is told it before" '! ts t2 status --json 2>/dev/null | grep -q "192.168.50.0/24"' \
    "$(ts t2 status --json 2>&1 | grep -B2 -A2 192.168.50 | head -8)"
"$BIN" home routes t1 --approve 192.168.50.0/24 >/dev/null 2>&1
check "approved, it is what the other client sends to this one" \
    'until_ok 100 "ts t2 status --json 2>/dev/null | grep -q \"192.168.50.0/24\""' "$("$BIN" home routes 2>&1); $(ts t2 status --json 2>&1 | grep -A6 AllowedIPs | head -16)"
check "and socketley's node, told to accept routes or not, lists the client as the way to it" \
    'until_ok 50 "\"\$BIN\" home routes | grep -qP \"^t1\t192.168.50.0/24\tapproved\tyes\""' "$("$BIN" home routes 2>&1)"

out=$(ts t2 logout 2>&1); rc=$?
check "tailscale logout ends the node's key at the coordination" \
    '[ "$rc" = 0 ] && until_ok 50 "\"\$BIN\" home nodes | grep -qP \"^[0-9]+\tt2\t.*\texpired\""' "rc $rc: $out; $("$BIN" home nodes 2>&1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
