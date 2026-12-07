#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, four BIRDs, sockets and a port window
# Integration test: a fleet dns on an anycast address, announced by BIRD while its --health says up. Three machines
# form a fleet; `cluster create dns ... --replicas all --health` puts a resolver on 10.53.53.53 on each; on each
# machine BIRD announces 10.53.53.53/32 to the router by BGP, enabled and disabled by examples/dns/anycast-health.sh
# from the replica's health file. The router (this namespace) asks 10.53.53.53 and is answered by one machine; that
# machine is drained, its replica stops and says down, its route is withdrawn, and another machine answers. Each
# resolver forwards to a stand-in (lib_fake_dns.py) that names its own machine in the answer.
#
#   bridge 10.68.0.0/24: router .1 (this namespace), machines n1 .2, n2 .3, n3 .4
#
# What each check would catch:
#   * a dns of the fleet refused with --replicas all, or not placed on every node
#   * a replica's health file not where the script looks (state-dir/dns/<name>.resolver/health), so nothing announced
#   * a drained node keeping its --replicas all replica: its route stays, and its machine still answers
#   * a stopped replica not writing down first: the route stays where nothing answers
#   * undrain not bringing the replica back up and announced
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
if [ -z "${SL_IN_NETNS:-}" ]; then
    echo "=== Integration: a fleet dns on an anycast address, announced by BIRD ==="
    if ! unshare -rn true 2>/dev/null; then echo "  SKIP: no unprivileged network namespace here"; exit 0; fi
    BIRD=$(command -v bird || true); BIRDC=$(command -v birdc || true)
    [ -z "$BIRD" ] && [ -x /usr/sbin/bird ] && BIRD=/usr/sbin/bird
    [ -z "$BIRDC" ] && [ -x /usr/sbin/birdc ] && BIRDC=/usr/sbin/birdc
    if [ -z "$BIRD" ] || [ -z "$BIRDC" ] || ! "$BIRD" --version 2>&1 | grep -q 'BIRD version 2\|BIRD version 3'; then
        echo "  SKIP: BIRD 2 is needed (apt install bird2)"; exit 0
    fi
    command -v dig >/dev/null || { echo "  SKIP: dig is needed"; exit 0; }
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" BIRD="$BIRD" BIRDC="$BIRDC" bash "$0" "$@"
fi
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

ip link set lo up
daemon_isolate fleetanycast
PR=$((SL_PORT_BASE + 1940)); PF=$((SL_PORT_BASE + 1941))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge
ip addr add 10.68.0.1/24 dev br0
ip link set br0 up
ALL="n1 n2 n3"
declare -A NS TMPD DPID WATCH
for who in $ALL; do unshare -n sleep 100000 & NS[$who]=$!; done
until_ok 50 '[ -e /proc/${NS[n1]}/ns/net ] && [ -e /proc/${NS[n2]}/ns/net ] && [ -e /proc/${NS[n3]}/ns/net ]'
sleep 0.3
ROUTER=$(mktemp -d /tmp/socketley-fleetany-rt-XXXXXX)
FAKE=""
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        echo "  --- router"; "$BIRDC" -s "$ROUTER/bird.ctl" show protocols 2>&1 | tail -5
        for who in $ALL; do
            echo "  --- $who"; grep -v "state directory" "${TMPD[$who]}/daemon.log" | grep -i "cluster\|dns\|raft" | tail -8
            tail -3 "${TMPD[$who]}/watch.log" 2>/dev/null
        done
    fi
    [ -n "$FAKE" ] && kill $FAKE 2>/dev/null
    for who in $ALL; do
        [ -n "${WATCH[$who]:-}" ] && kill "${WATCH[$who]}" 2>/dev/null
        [ -f "${TMPD[$who]}/bird.pid" ] && kill "$(cat "${TMPD[$who]}/bird.pid")" 2>/dev/null
        [ -n "${DPID[$who]:-}" ] && kill "${DPID[$who]}" 2>/dev/null
        daemon_sweep "${TMPD[$who]}/daemon.sock" 2>/dev/null
    done
    [ -f "$ROUTER/bird.pid" ] && kill "$(cat "$ROUTER/bird.pid")" 2>/dev/null
    sleep 0.3
    for who in $ALL; do kill "${NS[$who]}" 2>/dev/null; rm -rf "${TMPD[$who]}"; done
    rm -rf "$ROUTER"
}
trap cleanup EXIT

# The router: a BGP session to each machine, what it learns installed in this namespace's table.
{
    echo "router id 10.68.0.1;"
    echo "protocol device { scan time 1; }"
    echo "protocol kernel { ipv4 { import none; export all; }; }"
    echo "template bgp machine { local 10.68.0.1 as 65000; ipv4 { import all; export none; }; connect retry time 1; hold time 3; keepalive time 1; }"
    for who in $ALL; do n=$(( ${who#n} + 1 )); echo "protocol bgp $who from machine { neighbor 10.68.0.$n as 6500$n; }"; done
} > "$ROUTER/bird.conf"
"$BIRD" -c "$ROUTER/bird.conf" -s "$ROUTER/bird.ctl" -P "$ROUTER/bird.pid" || { echo "  FATAL: the router's BIRD did not start"; exit 2; }

for who in $ALL; do
    n=$(( ${who#n} + 1 ))
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0
    ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "10.68.0.$n/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
    nsenter -t "${NS[$who]}" -n -- ip addr add 10.53.53.53/32 dev lo
    TMPD[$who]=$(mktemp -d "/tmp/socketley-fleetany-$who-XXXXXX")
    D=${TMPD[$who]}
    mkdir -p "$D/home" "$D/bin"
    # The machine's BIRD: the anycast prefix as a static route, sent to the router only while "anycast" is enabled.
    cat > "$D/bird.conf" <<EOB
router id 10.68.0.$n;
protocol device { scan time 1; }
protocol static anycast { ipv4; route 10.53.53.53/32 blackhole; disabled; }
protocol bgp edge {
    local 10.68.0.$n as 6500$n; neighbor 10.68.0.1 as 65000;
    ipv4 { import none; export where proto = "anycast"; };
    connect retry time 1; hold time 3; keepalive time 1;
}
EOB
    nsenter -t "${NS[$who]}" -n -- "$BIRD" -c "$D/bird.conf" -s "$D/bird.ctl" -P "$D/bird.pid" \
        || { echo "  FATAL: $who's BIRD did not start"; exit 2; }
    printf '#!/bin/sh\nexec "%s" -s "%s" "$@"\n' "$BIRDC" "$D/bird.ctl" > "$D/bin/birdc"
    chmod +x "$D/bin/birdc"
    nsenter -t "${NS[$who]}" -n -- python3 "$HERE/lib_fake_dns.py" "$PF" 0 normal "fleet.example=192.0.2.$n" >/dev/null 2>&1 &
    FAKE="$FAKE $!"
done
cli() { local who=$1; shift; nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" "$@"; }
daemon_of() {
    local who=$1; shift
    # The stand-in upstream signs nothing, and these namespaces reach no root to validate against.
    nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" \
        SOCKETLEY_DNS_TRUST_ANCHOR=none "$BIN" daemon --raft-name "$who" --raft-insecure "$@" >>"${TMPD[$who]}/daemon.log" 2>&1 &
    DPID[$who]=$!
    until_ok 100 'grep -q "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null'
}
daemon_of n1 --raft-listen "10.68.0.2:$PR" --raft-init
daemon_of n2 --raft-listen "10.68.0.3:$PR" --raft-join "10.68.0.2:$PR"
daemon_of n3 --raft-listen "10.68.0.4:$PR" --raft-join "10.68.0.2:$PR"
check "the three machines form a fleet" \
    'until_ok 300 "[ \"\$(cli n1 cluster nodes 2>/dev/null | grep -c \" up\")\" = 3 ]"' "$(cli n1 cluster nodes 2>&1)"

out=$(cli n1 cluster create dns fleetdns -p 53 --bind 10.53.53.53 --recursion 10.0.0.0/8 --forward "127.0.0.1:$PF" \
    --health --shards 1 --replicas all 2>&1); rc=$?
check "a fleet dns with --health is made on every node" '[ "$rc" = 0 ]' "exit $rc: $out"
health_of() { find "${TMPD[$1]}/home" -path '*/dns/fleetdns.resolver/health' 2>/dev/null | head -1; }
all_up() { local w f; for w in $ALL; do f=$(health_of "$w"); [ -n "$f" ] && [ "$(head -n1 "$f")" = up ] || return 1; done; }
check "each machine's replica says it is up in its health file" 'until_ok 600 all_up' \
    "$(for w in $ALL; do echo "$w: $(head -n1 "$(health_of $w)" 2>/dev/null) $(cli $w ls 2>&1 | grep fleetdns)"; done)"

# The example's loop on each machine, turning the replica's file into BIRD's announcement.
declare -A HF
for who in $ALL; do
    f=$(health_of "$who"); HF[$who]=$f
    PATH="${TMPD[$who]}/bin:$PATH" SOCKETLEY_STATE_DIR="${f%/dns/fleetdns.resolver/health}" \
        nsenter -t "${NS[$who]}" -n -- "$ROOT/examples/dns/anycast-health.sh" bird fleetdns 10.53.53.53/32 >"${TMPD[$who]}/watch.log" 2>&1 &
    WATCH[$who]=$!
done
# One line a path, each with the AS path of the machine it came from.
paths() { "$BIRDC" -s "$ROUTER/bird.ctl" show route 10.53.53.53/32 2>/dev/null | grep -c '\[AS650'; }
check "the router learns 10.53.53.53 from all three machines" 'until_ok 300 "[ \"\$(paths)\" = 3 ]"' \
    "$("$BIRDC" -s "$ROUTER/bird.ctl" show route 10.53.53.53/32 2>&1); $(cat "${TMPD[n1]}/watch.log")"
ask() { dig +short +time=1 +tries=1 @10.53.53.53 fleet.example A 2>/dev/null | head -1; }
first=""
check "asked at 10.53.53.53, one machine answers" \
    'until_ok 100 "first=\$(ask); case \"\$first\" in 192.0.2.[234]) true ;; *) false ;; esac"' \
    "answer '$(ask)'; $(ip route show 10.53.53.53)"
which=n$(( ${first##*.} - 1 ))

# The machine that answered is drained: its replica stops, says down, and the router is told by BGP.
cli n1 cluster drain "$which" >/dev/null 2>&1
# Its file says down, or is gone with the replica's directory: either way the script withdraws.
check "the drained machine's replica stops and is up no more" \
    'until_ok 300 "[ \"\$(head -n1 \"${HF[$which]}\" 2>/dev/null)\" != up ]"' \
    "$(head -3 "${HF[$which]}" 2>&1); $(cli "$which" ls 2>&1 | grep fleetdns)"
check "its route is withdrawn: the router keeps two" 'until_ok 300 "[ \"\$(paths)\" = 2 ]"' \
    "$("$BIRDC" -s "$ROUTER/bird.ctl" show route 10.53.53.53/32 2>&1); $(tail -2 "${TMPD[$which]}/watch.log")"
check "and another machine answers at 10.53.53.53" \
    'until_ok 100 "a=\$(ask); [ -n \"\$a\" ] && [ \"\$a\" != \"$first\" ]"' "answer '$(ask)' (the drained one gave $first)"

undrained=$(cli n1 cluster undrain "$which" 2>&1; echo "exit $?")
# Waited for first, so the failure says where it stands after the wait, not before it.
until_ok 600 "[ \"\$(head -n1 \"${HF[$which]}\" 2>/dev/null)\" = up ]"; back=$?
check "undrained, its replica is back and up" '[ "$back" = 0 ]' \
    "$(head -3 "${HF[$which]}" 2>&1); undrain: $undrained; $(cli n1 cluster placement 2>&1 | grep fleetdns); $(cli n1 cluster nodes 2>&1 | tr '\n' '|')"
check "and announced again: the router has three" 'until_ok 300 "[ \"\$(paths)\" = 3 ]"' \
    "$("$BIRDC" -s "$ROUTER/bird.ctl" show route 10.53.53.53/32 2>&1)"
check "and 10.53.53.53 answers all along" '[ -n "$(ask)" ]' "$(ip route show 10.53.53.53)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
