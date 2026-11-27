#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, four daemons, sockets and a port window
# Integration test: two exit nodes, and a laptop told both (--exit-node e1,e2) that leaves through the nearer one and,
# when that one is gone, through the other. e1's link is made 40 ms longer, so the laptop's disco measures it farther.
# The site answers each connection with the address it came from: e1's or e2's on the site's network.
#
#   net 10.70.0.0/24: coordination .1 (this namespace), e1 .2, e2 .3, laptop .4
#   web 198.51.100.0/24: e1 .11, e2 .12, the site .7 -- the laptop has no way there but an exit node
#
# What each check would catch:
#   * a list of exit nodes refused, or only its first name taken
#   * the farther exit node used while a nearer one is there
#   * the laptop staying with an exit node that is gone: no answer from the site
#   * two exit nodes about as near taking turns (the laptop moves only for a fifth and two milliseconds)
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: the nearer of two exit nodes ==="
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

echo "=== Integration: the nearer of two exit nodes ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshexitchoice
PC=$((SL_PORT_BASE + 1880)); PW=$((SL_PORT_BASE + 1881))
unset SOCKETLEY_CONFIG
ip link add net type bridge; ip addr add 10.70.0.1/24 dev net; ip link set net up
declare -A NS TMPD DPID
for who in e1 e2 lap site; do unshare -n sleep 100000 & NS[$who]=$!; done
until_ok 50 '[ -e /proc/${NS[e1]}/ns/net ] && [ -e /proc/${NS[e2]}/ns/net ] && [ -e /proc/${NS[lap]}/ns/net ] && [ -e /proc/${NS[site]}/ns/net ]'
sleep 0.3
in_() { local w=$1; shift; nsenter -t "${NS[$w]}" -n -- "$@"; }
for who in e1 e2 lap site; do in_ "$who" ip link set lo up; done
in_ site ip link add web type bridge; in_ site ip addr add 198.51.100.7/24 dev web; in_ site ip link set web up
n=2
for who in e1 e2 lap; do
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master net; ip link set "v$who" up
    in_ "$who" ip addr add "10.70.0.$n/24" dev e0; in_ "$who" ip link set e0 up
    if [ "$who" != lap ]; then
        in_ site ip link add "w$who" type veth peer name w0 netns "/proc/${NS[$who]}/ns/net"
        in_ site ip link set "w$who" master web; in_ site ip link set "w$who" up
        in_ "$who" ip addr add "198.51.100.$((n + 9))/24" dev w0; in_ "$who" ip link set w0 up
    fi
    TMPD[$who]=$(mktemp -d "/tmp/socketley-meshxc-$who-XXXXXX"); mkdir -p "${TMPD[$who]}/home"
    n=$((n + 1))
done
# A strict reverse-path filter drops what an exit node sends back (test_mesh_exit_node.sh checks the node says so).
in_ lap sysctl -qw net.ipv4.conf.all.rp_filter=2
# e1 is 40 ms farther: what the laptop's pings measure.
delayed=""
in_ e1 tc qdisc add dev e0 root netem delay 40ms 2>/dev/null && delayed=1
in_ site python3 - "$PW" >/dev/null 2>&1 <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("198.51.100.7", int(sys.argv[1]))); s.listen(16)
while True:
    c, a = s.accept(); c.sendall((a[0] + "\n").encode()); c.close()
PY
SITE=$!
cli() { local w=$1; shift; in_ "$w" env HOME="${TMPD[$w]}/home" SOCKETLEY_SOCKET="${TMPD[$w]}/daemon.sock" "$BIN" "$@"; }
cleanup() {
    [ "$FAIL" -gt 0 ] && { echo "  --- lap"; grep -i "exit" "${TMPD[lap]}/daemon.log" | tail -6; cli lap lap peers 2>&1 | tail -3; }
    kill "$SITE" 2>/dev/null
    for who in e1 e2 lap; do
        [ -n "${DPID[$who]:-}" ] && kill "${DPID[$who]}" 2>/dev/null
        daemon_sweep "${TMPD[$who]}/daemon.sock" 2>/dev/null
    done
    sleep 0.3
    for who in e1 e2 lap site; do kill "${NS[$who]}" 2>/dev/null; done
    for who in e1 e2 lap; do rm -rf "${TMPD[$who]}"; done
    daemon_stop
}
trap cleanup EXIT
for who in e1 e2 lap; do
    in_ "$who" env HOME="${TMPD[$who]}/home" SOCKETLEY_SOCKET="${TMPD[$who]}/daemon.sock" "$BIN" daemon >>"${TMPD[$who]}/daemon.log" 2>&1 &
    DPID[$who]=$!
done
for who in e1 e2 lap; do until_ok 100 'grep -q "daemon started" "${TMPD[$who]}/daemon.log" 2>/dev/null'; done
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/rules.hujson" <<'EOP'
{ "tagOwners": {"tag:exit": []}, "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
  "autoApprovers": {"exitNode": ["tag:exit"]} }
EOP
"$BIN" create mesh home --mode control -p "$PC" --bind 10.70.0.1 --stun 0 --acl "$SOCKETLEY_TMPD/rules.hujson" -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
KE=$("$BIN" home key create --reusable --tags tag:exit 2>&1)
K=$("$BIN" home key create 2>&1)
for who in e1 e2; do
    cli "$who" create mesh "$who" --mode node --to "http://10.70.0.1:$PC" --join "$KE" --hostname "$who" --advertise-exit-node --no-dns -s >/dev/null 2>&1
done
cli lap create mesh lap --mode node --to "http://10.70.0.1:$PC" --join "$K" --hostname lap --exit-node e1,e2 --no-dns -s >/dev/null 2>&1
seen() { in_ lap timeout 3 bash -c "exec 3<>/dev/tcp/198.51.100.7/$PW && head -1 <&3" 2>/dev/null; }

check "both exit nodes are approved by the rules" \
    'until_ok 150 "[ \"\$(\"\$BIN\" home routes 2>/dev/null | grep -cP \"^e[12]\t0\.0\.0\.0/0\tapproved\")\" = 2 ]"' "$("$BIN" home routes 2>&1)"
check "the laptop takes a list of two and goes through one of them" \
    'until_ok 200 "[ \"\$(seen)\" = 198.51.100.11 ] || [ \"\$(seen)\" = 198.51.100.12 ]"' \
    "site saw '$(seen)'; $(cli lap stats lap 2>&1 | grep -E '^exit')"
if [ -n "$delayed" ]; then
    check "the nearer one: e2, e1 being 40 ms farther" 'until_ok 300 "[ \"\$(seen)\" = 198.51.100.12 ]"' \
        "site saw '$(seen)'; $(cli lap stats lap 2>&1 | grep -E '^exit'); $(grep 'exit node' "${TMPD[lap]}/daemon.log" | tail -2)"
    check "and the stats say it" '[ "$(cli lap stats lap | sed -n "s/^exit_node://p")" = e2 ]' "$(cli lap stats lap 2>&1 | grep -E '^exit')"
else
    echo "  (no netem in this kernel: the choice by distance is not checked, the move to the other is)"
fi
# The one in use goes: the laptop is answered through the other within twenty seconds.
was=$(seen); gone=e2; other=198.51.100.11; [ "$was" = 198.51.100.11 ] && { gone=e1; other=198.51.100.12; }
cli "$gone" stop "$gone" >/dev/null 2>&1
check "the exit node in use gone, the laptop goes through the other" 'until_ok 300 "[ \"\$(seen)\" = $other ]"' \
    "site saw '$(seen)'; $(cli lap stats lap 2>&1 | grep -E '^exit'); $("$BIN" home nodes 2>&1 | tail -4)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
