#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, four daemons, sockets and a port window
# Integration test: an anycast address inside a mesh network. Two routers each run a resolver on 10.53.53.53 with
# --health, and their nodes offer that address with --anycast while the resolver says it is up; a client that takes
# routes asks 10.53.53.53 over the network and is answered by one of them, and by the other once the first resolver
# stops. Each resolver forwards to a stand-in (lib_fake_dns.py) that names its own machine in the answer, so the
# answer says which router it came from.
#
#   bridge 10.67.0.0/24: coordination .1 (this namespace), router r1 .2, router r2 .3, client c .4
#
# What each check would catch:
#   * --anycast not offering the address: no route to 10.53.53.53 at the client
#   * a resolver that is down still offered: the client's questions go where nothing answers
#   * a withdrawn offer not giving the address to the other router: no answer after the first resolver stops
#   * an offer not approved by the rules' autoApprovers, so anycast waits on an admin at every change
#   * a runtime named that does not write its health taken as up
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: an anycast address inside a mesh network ==="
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
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: an anycast address inside a mesh network ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v dig >/dev/null || { echo "  SKIP: dig is needed"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }

daemon_isolate meshanycast
PC=$((SL_PORT_BASE + 1910)); PF=$((SL_PORT_BASE + 1911))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge
ip addr add 10.67.0.1/24 dev br0
ip link set br0 up
declare -A NS TMPD DPID
for who in r1 r2 c; do unshare -n sleep 100000 & NS[$who]=$!; done
until_ok 50 '[ -e /proc/${NS[r1]}/ns/net ] && [ -e /proc/${NS[r2]}/ns/net ] && [ -e /proc/${NS[c]}/ns/net ]'
sleep 0.3
for who in r1 r2 c; do
    case $who in r1) n=2 ;; r2) n=3 ;; c) n=4 ;; esac
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0
    ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "10.67.0.$n/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
    TMPD[$who]=$(mktemp -d "/tmp/socketley-meshany-$who-XXXXXX")
    mkdir -p "${TMPD[$who]}/home"
    # The stand-in upstream signs nothing, and these namespaces reach no root to validate against.
    nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" \
        SOCKETLEY_DNS_TRUST_ANCHOR=none "$BIN" daemon >>"${TMPD[$who]}/daemon.log" 2>&1 &
    DPID[$who]=$!
done
cli() { local who=$1; shift; nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" "$@"; }
FAKE=""
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        for who in r1 r2 c; do echo "  --- $who"; grep -v "state directory" "${TMPD[$who]}/daemon.log" | grep -i "mesh\|dns" | tail -12; done
    fi
    [ -n "$FAKE" ] && kill $FAKE 2>/dev/null
    for who in r1 r2 c; do
        [ -n "${DPID[$who]}" ] && kill "${DPID[$who]}" 2>/dev/null
        daemon_sweep "${TMPD[$who]}/daemon.sock" 2>/dev/null
    done
    sleep 0.3
    for who in r1 r2 c; do kill "${NS[$who]}" 2>/dev/null; rm -rf "${TMPD[$who]}"; done
    daemon_stop
}
trap cleanup EXIT
for who in r1 r2 c; do until_ok 100 'grep -q "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null'; done
daemon_start "$BIN"

cat > "$SOCKETLEY_TMPD/rules.hujson" <<'EOP'
{
  "tagOwners": {"tag:dns": []},
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
  "autoApprovers": {"routes": {"10.53.53.53/32": ["tag:dns"]}}
}
EOP
"$BIN" create mesh home --mode control -p "$PC" --bind 10.67.0.1 --stun 0 --acl "$SOCKETLEY_TMPD/rules.hujson" -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
KD=$("$BIN" home key create --reusable --tags tag:dns 2>&1)
KC=$("$BIN" home key create 2>&1)

for who in r1 r2; do
    n=${who#r}
    nsenter -t "${NS[$who]}" -n -- ip addr add 10.53.53.53/32 dev lo
    nsenter -t "${NS[$who]}" -n -- python3 "$HERE/lib_fake_dns.py" "$PF" 0 normal "fleet.example=192.0.2.$n" >/dev/null 2>&1 &
    FAKE="$FAKE $!"
    cli "$who" create dns fleetdns -p 53 --bind 10.53.53.53 --recursion 10.0.0.0/8,100.64.0.0/10 --forward "127.0.0.1:$PF" \
        --health --shards 1 -s >/dev/null 2>&1
    cli "$who" create mesh "$who" --mode node --to "http://10.67.0.1:$PC" --join "$KD" --hostname "$who" --anycast fleetdns,nothere \
        --no-dns -s >/dev/null 2>&1
done
cli c create mesh c --mode node --to "http://10.67.0.1:$PC" --join "$KC" --hostname c --accept-routes --no-dns -s >/dev/null 2>&1

check "each router's resolver says it is up" \
    'until_ok 400 "[ \"\$(cli r1 stats fleetdns 2>/dev/null | sed -n s/^healthy://p)\" = 1 ] && [ \"\$(cli r2 stats fleetdns 2>/dev/null | sed -n s/^healthy://p)\" = 1 ]"' \
    "r1: $(cli r1 stats fleetdns 2>&1 | grep -i health); r2: $(cli r2 stats fleetdns 2>&1 | grep -i health)"
check "and each node offers 10.53.53.53 for it, approved by the rules" \
    'until_ok 100 "[ \"\$(\"\$BIN\" home routes 2>/dev/null | grep -cP \"^r[12]\t10\.53\.53\.53/32\tapproved\")\" = 2 ]"' "$("$BIN" home routes 2>&1)"
check "a runtime named that writes no health is said, and not offered" \
    'grep -q "nothere is no runtime of this daemon" "${TMPD[r1]}/daemon.log" && [ "$(cli r1 stats r1 | sed -n s/^anycast://p)" = 10.53.53.53/32 ]' \
    "$(grep anycast "${TMPD[r1]}/daemon.log" | tail -3); $(cli r1 stats r1 2>&1 | grep anycast)"
ask() { nsenter -t "${NS[c]}" -n -- dig +short +time=1 +tries=1 @10.53.53.53 fleet.example A 2>/dev/null | head -1; }
first=""
check "the client asks 10.53.53.53 over the network and one router answers" \
    'until_ok 100 "first=\$(ask); [ \"\$first\" = 192.0.2.1 ] || [ \"\$first\" = 192.0.2.2 ]"' \
    "answer '$(ask)'; $("$BIN" home routes 2>&1); $(nsenter -t "${NS[c]}" -n -- ip route show table all | grep 10.53)"
# The router that answered stops its resolver: the resolver says down, its node withdraws, the other takes over.
which=r${first##*.}; other=r1; [ "$which" = r1 ] && other=r2
cli "$which" stop fleetdns >/dev/null 2>&1
check "the router whose resolver stopped withdraws its offer" \
    'until_ok 100 "! \"\$BIN\" home routes 2>/dev/null | grep -qP \"^$which\t10\.53\.53\.53/32\""' "$("$BIN" home routes 2>&1)"
check "and the client is answered by the other within ten seconds" \
    'until_ok 100 "[ \"\$(ask)\" = 192.0.2.${other#r} ]"' "answer '$(ask)'; $("$BIN" home routes 2>&1)"
cli "$which" start fleetdns >/dev/null 2>&1
check "started again, its node offers the address again" \
    'until_ok 200 "[ \"\$(\"\$BIN\" home routes 2>/dev/null | grep -cP \"^r[12]\t10\.53\.53\.53/32\tapproved\")\" = 2 ]"' "$("$BIN" home routes 2>&1)"
check "and the client is answered all along" '[ -n "$(ask)" ]' "$("$BIN" home routes 2>&1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
