#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: the daemon's Raft over a mesh network. Two machines each run a mesh node; their daemons are
# started again with --raft-listen mesh:<node>:<port>, the second joining the first by its name in the network with
# --raft-join mesh:<peer>:<port>. No certificate is given: WireGuard is what authenticates and encrypts the links.
#
#   bridge 10.66.0.0/24: coordination .1 (this namespace), machine a .2, machine b .3, stranger .9
#
# What each check would catch:
#   * mesh:<node> not made the node's address: Raft bound nowhere a peer could dial, or refused
#   * a node that never joined a network taken anyway, so the daemon advertises an address it does not have
#   * --raft-join mesh:<peer> not found through the network's names: b never a member
#   * TLS still asked for, or --raft-insecure still needed, inside the network
#   * a machine outside the network let into the cluster's port
#   * Raft bound before the mesh interface is up refused, so a restart of the daemon loses the cluster
#   * {node.addr} of a fleet runtime not made the node's mesh address: the replica bound where the other machine
#     cannot reach it through the network
#   * a drain over the network not moving the replica: nothing answers on the other node's mesh address
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: the daemon's Raft over a mesh network ==="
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

echo "=== Integration: the daemon's Raft over a mesh network ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshraft
PC=$((SL_PORT_BASE + 1930)); PR=$((SL_PORT_BASE + 1931))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge
ip addr add 10.66.0.1/24 dev br0
ip link set br0 up
declare -A NS TMPD DPID
for who in a b x; do
    unshare -n sleep 100000 &
    NS[$who]=$!
done
until_ok 50 '[ -e /proc/${NS[a]}/ns/net ] && [ -e /proc/${NS[b]}/ns/net ] && [ -e /proc/${NS[x]}/ns/net ]'
sleep 0.3
for who in a b x; do
    case $who in a) n=2 ;; b) n=3 ;; x) n=9 ;; esac
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0
    ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "10.66.0.$n/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
    TMPD[$who]=$(mktemp -d "/tmp/socketley-meshraft-$who-XXXXXX")
    mkdir -p "${TMPD[$who]}/home"
    DPID[$who]=""
done
cli() { local who=$1; shift; nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" "$@"; }
daemon_of() {   # daemon_of <who> <flags...>: that machine's daemon, started (again) with these flags
    local who=$1; shift
    local before
    before=$(grep -c "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null || true)
    nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" \
        "$BIN" daemon "$@" >>"${TMPD[$who]}/daemon.log" 2>&1 &
    DPID[$who]=$!
    until_ok 100 '[ "$(grep -c "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null || true)" -gt "${before:-0}" ] || ! kill -0 ${DPID[$who]} 2>/dev/null'
}
stop_daemon() {
    local who=$1
    [ -n "${DPID[$who]}" ] && kill "${DPID[$who]}" 2>/dev/null
    until_ok 50 '! kill -0 ${DPID[$who]} 2>/dev/null'
    DPID[$who]=""
}
cleanup() {
    if [ "$FAIL" -gt 0 ]; then
        for who in a b; do echo "  --- $who"; grep -v "state directory" "${TMPD[$who]}/daemon.log" | grep -i "raft\|mesh" | tail -15; done
    fi
    for who in a b x; do
        [ -n "${DPID[$who]}" ] && kill "${DPID[$who]}" 2>/dev/null
        daemon_sweep "${TMPD[$who]}/daemon.sock" 2>/dev/null
    done
    sleep 0.3
    for who in a b x; do kill "${NS[$who]}" 2>/dev/null; rm -rf "${TMPD[$who]}"; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
"$BIN" create mesh home --mode control -p "$PC" --bind 10.66.0.1 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create --reusable 2>&1)

# A daemon asked for Raft on a mesh node that never joined is refused, and says what to do.
daemon_of a --raft-listen "mesh:a:$PR" --raft-init
check "Raft on a mesh node that never joined is refused, saying so" \
    '! kill -0 ${DPID[a]} 2>/dev/null && grep -q "no mesh node of that name has joined" "${TMPD[a]}/daemon.log"' \
    "$(tail -3 "${TMPD[a]}/daemon.log")"
out=$(env HOME="${TMPD[a]}/home" "$BIN" daemon --raft-listen "mesh:a:$PR" --raft-init --raft-insecure 2>&1); rc=$?
check "--raft-insecure inside a mesh network is refused, as having nothing to turn off" \
    '[ "$rc" -ne 0 ] && [[ "$out" == *"nothing to turn off"* ]]' "rc $rc: $out"

for who in a b; do
    daemon_of "$who"
    cli "$who" create mesh "$who" --mode node --to "http://10.66.0.1:$PC" --join "$K" --hostname "$who" -s >/dev/null 2>&1
done
check "both machines' nodes join the network" \
    'until_ok 150 "[ \"\$(\"\$BIN\" home nodes 2>/dev/null | grep -c online)\" = 2 ]"' "$("$BIN" home nodes 2>&1)"
A=$("$BIN" home show a 2>/dev/null | sed -n 's/^address: *//p' | head -1)

# The daemons start again with Raft on their nodes, before the nodes are up: the address is bound as it will be.
stop_daemon a
daemon_of a --raft-listen "mesh:a:$PR" --raft-init
check "a's daemon founds a cluster on its node's address, without a certificate" \
    'until_ok 100 "cli a cluster raft-status 2>/dev/null | grep -q \"^role: *leader\""' \
    "$(cli a cluster raft-status 2>&1 | head -12); $(grep -i raft "${TMPD[a]}/daemon.log" | tail -3)"
check "and Raft listens on that address and nowhere else" \
    'nsenter -t ${NS[a]} -n -- ss -ltn "sport = :$PR" | grep -q "$A:$PR" && ! nsenter -t ${NS[a]} -n -- ss -ltn "sport = :$PR" | grep -q "0.0.0.0:$PR\|10.66.0.2:$PR"' \
    "$(nsenter -t ${NS[a]} -n -- ss -ltn "sport = :$PR")"
check "the status says it runs inside the network" 'cli a cluster raft-status 2>/dev/null | grep -q "^mesh: *a;"' "$(cli a cluster raft-status 2>&1)"
stop_daemon b
daemon_of b --raft-listen "mesh:b:$PR" --raft-join "mesh:a:$PR"
check "b's daemon joins a's cluster by a's name in the network" \
    'until_ok 200 "[ \"\$(cli a cluster raft-status 2>/dev/null | awk \"/^voters:/ || /^learners:/\" | wc -w)\" -ge 3 ]"' \
    "$(cli a cluster raft-status 2>&1 | head -12); $(cli b cluster raft-status 2>&1 | head -8); $(grep -i raft "${TMPD[b]}/daemon.log" | tail -4)"
check "and both know who leads" \
    'until_ok 100 "[ -n \"\$(cli b cluster raft-status 2>/dev/null | sed -n \"s/^leader: *\\(.\\).*/\\1/p\" | grep -v n)\" ]"' \
    "$(cli b cluster raft-status 2>&1 | head -6)"

# A machine on the same wire that is no node of the network reaches the address, and is not let in.
nsenter -t "${NS[x]}" -n -- ip route add 100.64.0.0/10 via 10.66.0.2
nsenter -t "${NS[x]}" -n -- python3 - "$A" "$PR" <<'PY' >"${TMPD[x]}/stranger" 2>&1
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); s.sendall(b"\x01" * 64)
    print("answered" if s.recv(64) else "closed")
except Exception as e:
    print("refused", type(e).__name__)
PY
check "a machine outside the network gets nothing from the cluster's port" '! grep -q answered "${TMPD[x]}/stranger"' \
    "$(cat "${TMPD[x]}/stranger"); $(cli a cluster raft-status 2>&1 | grep mesh)"
echo "  the stranger: $(cat "${TMPD[x]}/stranger"); $(cli a cluster raft-status 2>/dev/null | grep '^mesh')"

# A fleet runtime over the network: its replica binds its node's mesh address and moves with a drain.
B=$("$BIN" home show b 2>/dev/null | sed -n 's/^address: *//p' | head -1)
PW=$((SL_PORT_BASE + 1932))
mkdir -p "${TMPD[a]}/www"; echo "fleet over mesh" > "${TMPD[a]}/www/a.txt"
out=$(cli a cluster create server mw -p "$PW" --bind "{node.addr}" --http "${TMPD[a]}/www" --replicas 1 2>&1); rc=$?
check "the fleet takes a runtime bound to {node.addr} over the network" '[ "$rc" = 0 ]' "exit $rc: $out"
holder() { cli a cluster placement 2>/dev/null | awk '$1 == "mw" { for (i = 6; i <= NF && $i !~ /^\(/; i++) printf "%s ", $i }' | xargs -n1 2>/dev/null | grep -vx -- - | sort | xargs; }
h=""
check "the fleet places the runtime on one of the two nodes" 'until_ok 150 "h=\$(holder); [ \"\$h\" = a ] || [ \"\$h\" = b ]"' "$(cli a cluster placement 2>&1)"
o=b; [ "$h" = b ] && o=a
addr_of() { [ "$1" = a ] && echo "$A" || echo "$B"; }
get() { nsenter -t "${NS[$1]}" -n -- curl -s -m 2 "http://$2:$PW/a.txt" 2>/dev/null; }
check "its replica answers on its node's mesh address, asked from the other machine through the network" \
    'until_ok 150 "[ \"\$(get $o $(addr_of $h))\" = \"fleet over mesh\" ]"' \
    "holder $h at $(addr_of $h): '$(get $o "$(addr_of $h)")'; $(nsenter -t "${NS[$h]}" -n -- ss -ltn "sport = :$PW")"
cli a cluster drain "$h" >/dev/null 2>&1
check "drained, the replica moves and answers on the other node's mesh address" \
    'until_ok 200 "[ \"\$(holder)\" = $o ] && [ \"\$(get $h $(addr_of $o))\" = \"fleet over mesh\" ]"' \
    "placement: $(cli a cluster placement 2>&1 | grep '^mw'); answer '$(get "$h" "$(addr_of $o)")'"
check "and nothing serves it on the drained node any more" \
    'until_ok 100 "! nsenter -t ${NS[$h]} -n -- ss -ltn \"sport = :$PW\" | grep -q LISTEN"' \
    "$(nsenter -t "${NS[$h]}" -n -- ss -ltn "sport = :$PW")"
cli a cluster undrain "$h" >/dev/null 2>&1

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
