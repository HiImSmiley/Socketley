#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a node whose WireGuard runs in this process (the default: a TUN with the segmentation offloads,
# WireGuard's protocol in the node) against a node on the kernel's (--kernel-wireguard), and two nodes in
# this process against each other. The kernel's peer is what proves the protocol: a handshake it takes, transport it
# opens, keepalives it answers.
#
#   this namespace: the coordination on 10.9.0.1      a (10.9.0.2, userspace)   b (10.9.0.3, kernel, or userspace)
#
# What each check would catch:
#   * a handshake the kernel's WireGuard refuses (IKpsk2, mac1, the construction): no ping between them
#   * transport the kernel cannot open, or one it sends this side cannot: pings one way only
#   * a TSO segment cut wrong, or a GRO join the kernel's TCP refuses: 4 MB of TCP not echoed whole
#   * disco not reaching the node through the shared socket: the path stays on the relay
#   * the peers verb blind to the userspace sessions: no handshake age and no bytes
#   * a TUN read that never waits (the ring's recv on a TUN): the idle node takes a core
#   * an interface of the node's name left by the kernel's WireGuard keeping the TUN from being opened
#   * wireguard-go (an unchanged tailscaled, where TAILSCALE_DIRS names one) refusing what this side sends
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: WireGuard in the process against the kernel's ==="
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
# tree_ticks <pid>: the clock ticks (user + system) of a process and every process below it.
tree_ticks() {
    python3 - "$1" <<'PY'
import os, sys
kids, ticks = {}, {}
for p in os.listdir('/proc'):
    if not p.isdigit(): continue
    try: f = open('/proc/%s/stat' % p).read().rsplit(')', 1)[1].split()
    except OSError: continue
    kids.setdefault(int(f[1]), []).append(int(p)); ticks[int(p)] = int(f[11]) + int(f[12])
todo, n = [int(sys.argv[1])], 0
while todo:
    q = todo.pop(); n += ticks.get(q, 0); todo += kids.get(q, [])
print(n)
PY
}

echo "=== Integration: WireGuard in the process against the kernel's ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
[ -c /dev/net/tun ] || { echo "  SKIP: no /dev/net/tun"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }

daemon_isolate meshuser
PC=$((SL_PORT_BASE + 2290))
unset SOCKETLEY_CONFIG
ip link add br0 type bridge; ip addr add 10.9.0.1/24 dev br0; ip link set br0 up
declare -A NS TD DP
for who in a b; do unshare -n sleep 100000 & NS[$who]=$!; done
until_ok 50 '[ -e /proc/${NS[a]}/ns/net ] && [ -e /proc/${NS[b]}/ns/net ]'
sleep 0.2
for who in a b; do
    n=2; [ $who = b ] && n=3
    ip link add "v$who" type veth peer name e0 netns "/proc/${NS[$who]}/ns/net"
    ip link set "v$who" master br0; ip link set "v$who" up
    nsenter -t "${NS[$who]}" -n -- ip link set lo up
    nsenter -t "${NS[$who]}" -n -- ip addr add "10.9.0.$n/24" dev e0
    nsenter -t "${NS[$who]}" -n -- ip link set e0 up
done
in_() { local w=$1; shift; nsenter -t "${NS[$w]}" -n -- "$@"; }
cli() { local w=$1; shift; in_ "$w" env HOME="${TD[$w]}/home" SOCKETLEY_SOCKET="${TD[$w]}/d.sock" "$BIN" "$@"; }
start_node() {   # start_node <a|b> <kernel|user>
    local w=$1 how=()
    [ "$2" = kernel ] && how=(--kernel-wireguard)
    TD[$w]=$(mktemp -d "/tmp/socketley-meshuser-$w-XXXXXX"); mkdir -p "${TD[$w]}/home"
    in_ "$w" env HOME="${TD[$w]}/home" SOCKETLEY_SOCKET="${TD[$w]}/d.sock" "$BIN" daemon >> "${TD[$w]}/daemon.log" 2>&1 &
    DP[$w]=$!
    until_ok 100 'grep -q "daemon started" "${TD[$w]}/daemon.log" 2>/dev/null'
    cli "$w" create mesh "$w" --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname "$w" -p 41690 --no-dns \
        "${how[@]}" -s >/dev/null 2>&1
}
stop_nodes() {
    for w in a b; do
        [ -n "${DP[$w]:-}" ] && kill "${DP[$w]}" 2>/dev/null
        [ -n "${TD[$w]:-}" ] && daemon_sweep "${TD[$w]}/d.sock" 2>/dev/null
    done
    sleep 0.5
    for w in a b; do [ -n "${TD[$w]:-}" ] && rm -rf "${TD[$w]}"; DP[$w]=""; TD[$w]=""; done
    "$BIN" home forget a >/dev/null 2>&1; "$BIN" home forget b >/dev/null 2>&1
}
cleanup() {
    if [ "$FAIL" -gt 0 ]; then for w in a b; do [ -n "${TD[$w]:-}" ] && { echo "  --- $w"; grep -i "mesh\|error" "${TD[$w]}/daemon.log" | tail -6; }; done; fi
    stop_nodes
    for w in a b; do kill "${NS[$w]}" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT
# The relay below is reached without TLS, which a Tailscale client takes only when told so.
SOCKETLEY_MESH_DERP_PLAIN=1 daemon_start "$BIN"
"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create --reusable 2>&1)

pair() {   # pair <label> <b's datapath>
    local label=$1
    start_node a user; start_node b "$2"
    local AB AA
    until_ok 150 '[ -n "$("$BIN" home show b 2>/dev/null | sed -n "s/^address: *//p")" ] && [ -n "$("$BIN" home show a 2>/dev/null | sed -n "s/^address: *//p")" ]'
    AA=$("$BIN" home show a | sed -n 's/^address: *//p' | head -1); AB=$("$BIN" home show b | sed -n 's/^address: *//p' | head -1)
    check "$label: a node in the process has its TUN" 'in_ a ip -br link show sl-a 2>/dev/null | grep -q sl-a' "$(in_ a ip -br link 2>&1)"
    check "$label: a reaches b and b reaches a" \
        'until_ok 150 "in_ a ping -c 1 -W 1 $AB >/dev/null 2>&1" && until_ok 50 "in_ b ping -c 1 -W 1 $AA >/dev/null 2>&1"' \
        "a: $(cli a a peers 2>&1 | tail -1); b: $(cli b b peers 2>&1 | tail -1); $(cli a stats a | grep -E 'handshake|disco' | tr '\n' ' ')"
    check "$label: the path between them is direct, found by disco on the shared socket" \
        'until_ok 150 "cli a a peers | grep -P \"^b\t.*\tdirect\t\" >/dev/null"' "$(cli a a peers 2>&1)"
    # A TUN read the ring answers at once (its read is a recv, ENOTSOCK on a TUN) spins the node: idle, it sleeps.
    local t0 t1
    t0=$(tree_ticks "${DP[a]}"); sleep 2; t1=$(tree_ticks "${DP[a]}")
    check "$label: a node in the process idles without spinning" '[ $((t1 - t0)) -lt $(( $(getconf CLK_TCK) / 2 )) ]' \
        "a's daemon took $((t1 - t0)) ticks in 2 s of no traffic"
    check "$label: a's peers verb has the handshake and the bytes" \
        'cli a a peers | grep -P "^b\t" | awk -F"\t" "{exit !(\$5 ~ /s$/ && \$6 > 0 && \$7 > 0)}"' "$(cli a a peers 2>&1)"
    in_ b python3 -c '
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],7001)); s.listen(1)
c,_=s.accept()
while True:
    x=c.recv(65536)
    if not x: break
    c.sendall(x)
' "$AB" &
    local echo=$!
    sleep 0.3
    local got
    got=$(in_ a timeout 60 python3 - "$AB" <<'PY'
import socket, sys, os, threading
data = os.urandom(4000000)
s = socket.create_connection((sys.argv[1], 7001), timeout=20)
back = bytearray()
def rd():
    while len(back) < len(data):
        x = s.recv(65536)
        if not x: break
        back.extend(x)
t = threading.Thread(target=rd); t.start()
s.sendall(data); s.shutdown(socket.SHUT_WR); t.join()
print("same" if bytes(back) == data else "differs %d" % len(back))
PY
)
    kill $echo 2>/dev/null
    [ "$FAIL" -gt 0 ] && for w in a b; do echo "  --- $label, $w: $(grep -i "error\|warn\|userspace" "${TD[$w]}/daemon.log" | tail -4 | tr '\n' '|')"; done
    check "$label: 4 MB of TCP echoed through the tunnel come back the same" '[ "$got" = same ]' "got: $got; $(cli a stats a | grep -E '^user_' | tr '\n' ' ')"
    stop_nodes
}
pair "userspace against the kernel's WireGuard" kernel
# b's interface from the kernel's WireGuard is still there: the userspace node takes the name over.
pair "userspace against userspace, b switched from the kernel's" user

# ─── against wireguard-go: an unchanged tailscaled in b's namespace ───
TSD=""
IFS=: read -r -a dirs <<<"${TAILSCALE_DIRS:-}"
for d in "${dirs[@]}"; do [ -x "$d/tailscaled" ] && [ -x "$d/tailscale" ] && TSD=$d; done
if [ -z "$TSD" ]; then
    echo "  (no tailscaled: TAILSCALE_DIRS names none, so wireguard-go is not checked here)"
else
    KR=$("$BIN" home key create 2>&1)
    "$BIN" create mesh rl --mode relay --to "http://10.9.0.1:$PC" --join "$KR" --region lab -p "$((PC + 1))" --bind 10.9.0.1 -s >/dev/null 2>&1
    TT=$(mktemp -d /tmp/socketley-meshuser-ts-XXXXXX)
    in_ b env HOME="$TT" TS_DEBUG_USE_DERP_HTTP=1 "$TSD/tailscaled" --state="$TT/state" --statedir="$TT" --socket="$TT/s" \
        --tun=ts0 --port=41691 --no-logs-no-support > "$TT/log" 2>&1 &
    TSP=$!
    until_ok 100 '[ -S "$TT/s" ]'
    in_ b "$TSD/tailscale" --socket="$TT/s" up --login-server="http://10.9.0.1:$PC" --authkey="$K" --hostname=t \
        --accept-dns=false --netfilter-mode=off --timeout=30s >/dev/null 2>&1
    start_node a user
    until_ok 150 '[ -n "$("$BIN" home show t 2>/dev/null | sed -n "s/^address: *//p")" ] && [ -n "$("$BIN" home show a 2>/dev/null | sed -n "s/^address: *//p")" ]'
    AT=$("$BIN" home show t | sed -n 's/^address: *//p' | head -1); AA=$("$BIN" home show a | sed -n 's/^address: *//p' | head -1)
    check "against tailscaled: a reaches it and it reaches a" \
        'until_ok 300 "in_ a ping -c 1 -W 1 $AT >/dev/null 2>&1" && until_ok 100 "in_ b ping -c 1 -W 1 $AA >/dev/null 2>&1"' \
        "a: $(cli a a peers 2>&1 | tail -2); t: $(in_ b "$TSD/tailscale" --socket="$TT/s" status 2>&1 | head -3); $(cli a stats a | grep -E '^user_hand|^user_bad|^user_undec' | tr '\n' ' ')"
    check "against tailscaled: the path is direct" 'until_ok 300 "cli a a peers | grep -P \"^t\t.*\tdirect\t\" >/dev/null"' "$(cli a a peers 2>&1)"
    in_ b python3 -c '
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],7001)); s.listen(1)
c,_=s.accept()
while True:
    x=c.recv(65536)
    if not x: break
    c.sendall(x)
' "$AT" &
    ECHO=$!
    sleep 0.3
    got=$(in_ a timeout 60 python3 - "$AT" <<'PY'
import socket, sys, os, threading
data = os.urandom(4000000)
s = socket.create_connection((sys.argv[1], 7001), timeout=20)
back = bytearray()
def rd():
    while len(back) < len(data):
        x = s.recv(65536)
        if not x: break
        back.extend(x)
t = threading.Thread(target=rd); t.start()
s.sendall(data); s.shutdown(socket.SHUT_WR); t.join()
print("same" if bytes(back) == data else "differs %d" % len(back))
PY
)
    kill $ECHO 2>/dev/null
    check "against tailscaled: 4 MB of TCP echoed come back the same" '[ "$got" = same ]' "got: $got"
    in_ b "$TSD/tailscale" --socket="$TT/s" logout >/dev/null 2>&1
    kill $TSP 2>/dev/null; wait $TSP 2>/dev/null
    rm -rf "$TT"
fi

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
