#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, five daemons, sockets and a port window
# Integration test: three coordinations of one network. The second and third join the first with a key made for that,
# the three keep the network in a log of their own, and when the one that leads is gone another answers the nodes
# within seconds, with everything the first one knew.
#
#   bridge 203.0.113.0/24: coordination a .1 (this namespace), b .2, c .3, node n .10, node m .11
#
# What each check would catch:
#   * a key made for nodes letting a coordination in, and with it the network's key handed to a stranger
#   * a key made for a coordination letting a node in
#   * a coordination that follows answering nodes or taking changes, so two of them give out addresses
#   * the network not in the others' log: after the leader is gone, a node nobody knows, or a key nobody takes
#   * a node that stays with a coordination that is gone, or with one that follows, and hears of no change again
#   * the rules an admin set at the leader not at the others
#   * a coordination that comes back leading with what it held, over what the others decided since
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: three coordinations of one mesh network ==="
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

echo "=== Integration: three coordinations of one mesh network ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshha
PC=$((SL_PORT_BASE + 1950))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge
ip addr add 203.0.113.1/24 dev br0
ip link set br0 up
declare -A NS TMPD DPID
last=2
for who in b c n m; do
    unshare -n sleep 100000 &
    NS[$who]=$!
done
for _ in $(seq 1 50); do
    up=1
    for who in b c n m; do [ -e "/proc/${NS[$who]}/ns/net" ] || up=""; done
    [ -n "$up" ] && break
    sleep 0.1
done
sleep 0.3
for who in b c n m; do
    case $who in b) a=2 ;; c) a=3 ;; n) a=10 ;; m) a=11 ;; esac
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0
    ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "203.0.113.$a/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
    TMPD[$who]=$(mktemp -d "/tmp/socketley-meshha-$who-XXXXXX")
    mkdir -p "${TMPD[$who]}/home"
    DPID[$who]=""
done
cli() {   # cli <who> <args>: the socketley of that machine
    local who=$1; shift
    if [ "$who" = a ]; then "$BIN" "$@"; return; fi
    nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" "$@"
}
cleanup() {
    # What each machine said, where a check failed.
    if [ "$FAIL" -gt 0 ]; then
        echo "  --- a"; grep -v "state directory" "$SOCKETLEY_DLOG" | tail -40
        for who in b c n m; do echo "  --- $who"; tail -40 "${TMPD[$who]}/daemon.log"; done
    fi
    for who in b c n m; do
        [ -n "${DPID[$who]}" ] && kill "${DPID[$who]}" 2>/dev/null
        daemon_sweep "${TMPD[$who]}/daemon.sock" 2>/dev/null
        kill "${NS[$who]}" 2>/dev/null
        rm -rf "${TMPD[$who]}"
    done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
for who in b c n m; do
    nsenter -t "${NS[$who]}" -n -- env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" daemon \
        >>"${TMPD[$who]}/daemon.log" 2>&1 &
    DPID[$who]=$!
done
for _ in $(seq 1 100); do
    up=1
    for who in b c n m; do grep -q "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null || up=""; done
    [ -n "$up" ] && break
    sleep 0.1
done
URL() { echo "http://203.0.113.$1:$PC"; }
until_ok() {   # until_ok <tenths> <command>: true once the command is, within that many tenths of a second
    local n=$1; shift
    for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done
    return 1
}
leader_of() { cli "$1" home coordinations 2>/dev/null | awk -F'\t' '$5 == "leader" {print $1}'; }

cli a create mesh home --mode control -p "$PC" --bind 203.0.113.1 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
check "a coordination alone says so" '[[ "$(cli a home coordinations 2>&1)" == *"the network'"'"'s only one"* ]]' "$(cli a home coordinations 2>&1)"
KN=$(cli a home key create --reusable 2>&1)
KC=$(cli a home key create --control --reusable 2>&1)
check "key create --control hands out a key" '[[ "$KC" == *.*.* ]]' "$KC"

# A key for nodes lets no coordination in: the one that tries stays out, and is told why.
cli b create mesh wrong --mode control -p "$((PC + 1))" --bind 203.0.113.2 --to "$(URL 1)" --join "$KN" -s >/dev/null 2>&1
check "a coordination with a node's key is not let in, and the first one says why" \
    'until_ok 50 "grep -q \"a coordination joins with a key made by\" \"\$SOCKETLEY_DLOG\""' "$(tail -5 "$SOCKETLEY_DLOG")"
check "and it holds no key of the network" '! find "${TMPD[b]}" -path "*mesh/wrong/control.key" | grep -q .' "$(find "${TMPD[b]}" -path '*mesh/wrong*')"
cli b remove wrong >/dev/null 2>&1
# A key for coordinations lets no node in.
cli n create mesh bad --mode node --to "$(URL 1)" --join "$KC" --hostname bad -s >/dev/null 2>&1
check "a node with a coordination's key is refused" 'until_ok 50 "cli n stats bad 2>/dev/null | grep -q \"^state:refused\""' \
    "$(cli n stats bad 2>&1 | grep -E '^state|^why')"
cli n remove bad >/dev/null 2>&1

out=$(cli b create mesh home --mode control -p "$PC" --bind 203.0.113.2 --to "$(URL 1)" --join "$KC" -s 2>&1); rc=$?
check "a second coordination is created with --to and --join" '[ "$rc" = 0 ]' "rc $rc: $out"
check "and votes within ten seconds" 'until_ok 100 "cli a home coordinations 2>/dev/null | grep -qP \"^2\t$(URL 2)\tvoter\tup\t\""' \
    "$(cli a home coordinations 2>&1); $(tail -6 "${TMPD[b]}/daemon.log")"
cli c create mesh home --mode control -p "$PC" --bind 203.0.113.3 --to "$(URL 1)" --join "$KC" -s >/dev/null 2>&1
check "and a third" 'until_ok 100 "cli a home coordinations 2>/dev/null | grep -qP \"^3\t$(URL 3)\tvoter\tup\t\""' \
    "$(cli a home coordinations 2>&1); $(tail -6 "${TMPD[c]}/daemon.log")"
check "the first leads, and the others say so" \
    'until_ok 50 "[ \"\$(leader_of a)\" = 1 ] && [ \"\$(leader_of b)\" = 1 ] && [ \"\$(leader_of c)\" = 1 ]"' \
    "a: $(cli a home coordinations 2>&1); b: $(cli b home coordinations 2>&1); c: $(cli c home coordinations 2>&1)"
out=$(cli b home key create 2>&1); rc=$?
check "a coordination that follows takes no change, and names the one that does" \
    '[ "$rc" -ne 0 ] && [[ "$out" == *"follows $(URL 1)"* ]]' "rc $rc: $out"

# A node joins at the one that leads; one that asks a follower is sent on.
cli n create mesh n --mode node --to "$(URL 2)" --join "$KN" --hostname n -s >/dev/null 2>&1
check "a node that dials a follower is sent to the one that leads, and joins there" \
    'until_ok 150 "cli a home nodes 2>/dev/null | grep -qP \"^[0-9]+\tn\t.*\tonline\""' "$(cli a home nodes 2>&1); $(cli n stats n 2>&1 | grep -E '^state|^why')"
cat > "$SOCKETLEY_TMPD/policy.hujson" <<'EOP'
{ "acls": [ { "action": "accept", "src": ["*"], "dst": ["*:*"] } ] }
EOP
out=$(cli a home policy set "$SOCKETLEY_TMPD/policy.hujson" 2>&1)
check "the rules set at the leader are kept by the others within five seconds" \
    'until_ok 50 "find \"${TMPD[b]}\" \"${TMPD[c]}\" -path \"*mesh/home/policy.hujson\" | wc -l | grep -qx 2"' \
    "$out; $(find "${TMPD[b]}" "${TMPD[c]}" -path '*mesh/home/*' | tr '\n' ' ')"

# The one that leads is gone.
kill -9 "$SOCKETLEY_DPID" 2>/dev/null
T0=$(date +%s)
new=""
for _ in $(seq 1 100); do
    lb=$(leader_of b); lc=$(leader_of c)
    if [ -n "$lb" ] && [ "$lb" != 1 ] && [ "$lb" = "$lc" ]; then new=$lb; break; fi
    sleep 0.1
done
check "with the leader gone, the other two agree on a new one within ten seconds" '[ -n "$new" ]' \
    "b: $(cli b home coordinations 2>&1); c: $(cli c home coordinations 2>&1)"
L=b; F=c; [ "$new" = 3 ] && { L=c; F=b; }
check "the new one knows the node the old one let in, and the node is linked to it within twenty seconds" \
    'until_ok 200 "cli $L home nodes 2>/dev/null | grep -qP \"^[0-9]+\tn\t.*\tonline\""' \
    "$(cli $L home nodes 2>&1); $(cli n stats n 2>&1 | grep -E '^state|^why'); $(tail -4 "${TMPD[n]}/daemon.log")"
echo "  the node was with the new coordination $(( $(date +%s) - T0 )) s after the old one was killed"
# Changes go on: the key the first one made lets a second node in, at whichever coordination it asks.
cli m create mesh m --mode node --to "$(URL $([ "$F" = b ] && echo 2 || echo 3))" --join "$KN" --hostname m -s >/dev/null 2>&1
check "a key the old leader made lets a node in at the new one" \
    'until_ok 150 "cli $L home nodes 2>/dev/null | grep -qP \"^[0-9]+\tm\t.*\tonline\""' "$(cli $L home nodes 2>&1); $(cli m stats m 2>&1 | grep -E '^state|^why')"
AM=$(cli $L home show m 2>/dev/null | sed -n 's/^address: *//p' | head -1)
check "and the node that was there before hears of it: a ping goes from n to m" \
    'until_ok 100 "nsenter -t ${NS[n]} -n -- ping -c 1 -W 1 $AM >/dev/null 2>&1"' "m at $AM; $(cli n n peers 2>&1)"
out=$(cli $L home key create 2>&1); rc=$?
check "the new leader takes changes" '[ "$rc" = 0 ] && [[ "$out" == *.*.* ]]' "rc $rc: $out"

# The old leader comes back: it follows, and holds what was decided without it.
daemon_start "$BIN"
check "the old leader, back, follows the new one" 'until_ok 150 "[ \"\$(leader_of a)\" = $new ]"' "$(cli a home coordinations 2>&1); $(tail -5 "$SOCKETLEY_DLOG")"
check "and holds the node that joined while it was gone" \
    'until_ok 50 "grep -rqs \" m \" \$(find \"$SOCKETLEY_TMPD\" -path \"*mesh/home/registry*\")"' \
    "$(find "$SOCKETLEY_TMPD" -path '*mesh/home/*' | tr '\n' ' ')"
out=$(cli a home nodes 2>&1); rc=$?
check "and answers no question about the nodes itself" '[ "$rc" -ne 0 ] && [[ "$out" == *"follows"* ]]' "rc $rc: $out"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
