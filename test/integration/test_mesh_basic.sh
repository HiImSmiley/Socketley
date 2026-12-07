#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh runtime's coordination and two nodes, each node's daemon in a network namespace of its own
# joined by a veth pair, as two machines on one LAN are.
#
# What each check would catch:
#   * a node that never links, or links and programs nothing: the interface sl-<name> with its address, the route to
#     the network's range in its table and the rule that sends the range there, read back from the kernel with ip(8)
#   * a netmap that does not reach the other node: each node's peers name the other, with its address
#   * the relay broken anywhere (the node's loopback shim, its link, the coordination's hand-on, the far shim): a ping
#     from one node's mesh address to the other's, which with neither a hub goes through the relay alone, and the
#     coordination's relay counters rising with it
#   * TCP over the network: an echo through the tunnel, bytes compared
#   * a hub reached directly: with --hub, the other node's kernel sends to the hub's own address, not a loopback shim
#   * a credential of another network taken: a node whose credential names another key never links
#   * a one-time key taken twice: the second node to use it is refused, and says so
#   * a node's peers not in /metrics by name: no bytes, path or handshake age for the peer pinged
#   * disco over IPv4 alone: with IPv4 closed to a peer's WireGuard port, no direct way to it over IPv6
#   * a worker's death ending what the network carried: a TCP connection open across it broken, or the interface's
#     peers changed by the worker that took it over
#   * a node that dies taking the network with it: kill -9 of its worker leaves the interface and its peers, and the
#     worker that comes back takes it over with no peer changed; a ping goes through after
#   * a stranger trying handshakes without end: past ten refusals its address is answered 429 before any key work,
#     a token guessed at /.mesh/join is barred the same, and a node from another address links all the while
#   * stop leaving what it made: after stop, no interface, no rule
#   * who an address is not told: the whois file, `mesh whois` of a peer and of nobody, `mesh status`, `mesh ping`
# A node needs CAP_NET_ADMIN, which root in a user namespace of its own has in the network namespaces it makes.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh runtime's network ==="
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

echo "=== Integration: a mesh runtime's network ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshbasic
PC=$((SL_PORT_BASE + 1960)); PM=$((SL_PORT_BASE + 1961))
unset SOCKETLEY_CONFIG

# The second machine: a network namespace held open by a sleeper, a veth pair to it, and a daemon of its own.
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0
# A second address of this machine, a stranger's, that floods the coordination below.
ip addr add 10.9.0.3/24 dev vb0
ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb1
inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshb-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
grep -q "daemon started" "$TMPB/daemon.log" || { echo "  FATAL: the second daemon never came up"; tail -5 "$TMPB/daemon.log"; exit 2; }

# ─── the coordination ───
"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 -s >/dev/null 2>&1
st=$("$BIN" stats home 2>&1)
check "a coordination starts" '[[ "$st" == *"prefix4:100."* ]]' "stats: $st"
P4=$(sed -n 's/^prefix4://p' <<<"$st")
KA=$("$BIN" home key create --reusable 2>&1)
check "a pre-auth key is <id>.<secret>.<key>" '[[ "$KA" =~ ^k[0-9a-f]{12}\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$ ]]' "key: $KA"
KONCE=$("$BIN" home key create 2>&1)

# ─── node a on the coordination's machine, node b on the other ───
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$KA" --hostname a -p 41641 -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$KONCE" --hostname b -p 41642 -s >/dev/null 2>&1
running() {  # cli node
    for _ in $(seq 1 100); do
        "$@" peers 2>/dev/null | head -1 | grep -q " running " && return 0
        sleep 0.1
    done
    return 1
}
running "$BIN" a; r=$?; check "node a links and registers" '[ $r -eq 0 ]' "$("$BIN" a peers 2>&1 | head -1); $(grep -i mesh "$SOCKETLEY_DLOG" | tail -3)"
running bcli b; r=$?; check "node b links over http:// to another machine and registers" '[ $r -eq 0 ]' \
    "$(bcli b peers 2>&1 | head -1); $(grep -i mesh "$TMPB/daemon.log" | tail -3)"
AA=$("$BIN" a peers | head -1 | awk '{print $6}')
AB=$(bcli b peers | head -1 | awk '{print $6}')
check "each node has an address of the network's range" '[[ "$AA" == ${P4%.*.*}.* && "$AB" == ${P4%.*.*}.* && "$AA" != "$AB" ]]' "a=$AA b=$AB range=$P4"
check "node a's interface holds its address" 'ip -4 addr show dev sl-a | grep -q "inet $AA/32"' "$(ip addr show dev sl-a 2>&1)"
check "node a's table routes the range over its interface" 'ip route show table all | grep -q "${P4} dev sl-a"' "$(ip route show table all | grep sl-a)"
for _ in $(seq 1 50); do ip rule | grep -q "to ${P4} lookup" && break; sleep 0.1; done
check "a rule sends the range to that table" 'ip rule | grep -q "to ${P4} lookup"' "$(ip rule)"

# A ping through within `secs` seconds: after an interface is made again, WireGuard on the other side holds a session
# the new one does not know until its next handshake, which comes within 15 s of unanswered data.
reaches() {  # secs from-addr to-addr [nsenter-prefix...]
    local secs=$1 from=$2 to=$3; shift 3
    for _ in $(seq 1 "$secs"); do "$@" ping -c 1 -W 1 -I "$from" "$to" >/dev/null 2>&1 && return 0; done
    return 1
}
seen() {  # cli node addr
    local cli=$1 node=$2 want=$3
    for _ in $(seq 1 100); do
        $cli "$node" peers 2>/dev/null | grep -q "$want" && return 0
        sleep 0.1
    done
    return 1
}
seen "$BIN" a "$AB"; r=$?; check "node a's netmap names node b" '[ $r -eq 0 ]' "$("$BIN" a peers 2>&1)"
seen bcli b "$AA"; r=$?; check "node b's netmap names node a" '[ $r -eq 0 ]' "$(bcli b peers 2>&1)"

# ─── who an address is, for this machine's runtimes and for a person ───
WF=$(find "$SOCKETLEY_TMPD" -path '*mesh/a/whois' 2>/dev/null | head -1)
check "node a's whois file names node b's address" 'grep -q "^$AB b " "$WF"' "file ${WF:-none}: $(cat "$WF" 2>&1)"
w=$("$BIN" mesh whois "$AB" --node a 2>&1)
check "mesh whois of b's address names b" '[[ "$w" == "b	$AB	"* && "$w" == *"	node" ]]' "$w"
w=$("$BIN" mesh whois 100.127.255.254 --node a 2>&1); rc=$?
check "and of an address nobody has says so" '[ $rc -ne 0 ] && [[ "$w" == "no member of the network"* ]]' "rc $rc: $w"
st=$("$BIN" mesh status --node a 2>&1)
check "mesh status says the link, the policy and the firewall" '[[ "$st" == *"# linked yes, policy none, every peer let in"* && "$st" == *"# firewall none in the way"* ]]' "$st"

# ─── the relay: neither is a hub and direct UDP between the machines is dropped, so the relay is the one way ───
nft add table inet blockudp
nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
nft add rule inet blockudp in iifname vb0 udp dport 41641 drop
inb nft add table inet blockudp
inb nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
inb nft add rule inet blockudp in iifname vb1 udp dport 41642 drop
# The relay is taken once the direct handshake has failed, which beside a parallel suite outlasts three pings.
for _ in $(seq 1 15); do ping -c 1 -W 2 -I "$AA" "$AB" >/dev/null 2>&1 && break; done
check "a ping from a to b goes through the relay" 'ping -c 3 -W 2 -I "$AA" "$AB" >/dev/null 2>&1' \
    "$(ping -c 1 -W 2 -I "$AA" "$AB" 2>&1 | tail -2); $("$BIN" a peers 2>&1)"
check "and from b to a" 'inb ping -c 3 -W 2 -I "$AB" "$AA" >/dev/null 2>&1'
check "b's path to a is the relay" 'bcli b peers | grep "$AA" | grep -q relay' "$(bcli b peers 2>&1)"
rp=$("$BIN" stats home | sed -n 's/^relay_packets://p')
check "the coordination's relay counted the packets" '[ "${rp:-0}" -ge 6 ]' "relay_packets=$rp"
pg=$("$BIN" mesh ping b --node a 2>&1)
check "mesh ping finds b, through the relay while UDP between them is dropped" '[[ "$pg" == "pong from b ($AB) via the relay in "*" ms" ]]' "$pg"

inb python3 -c '
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],7000)); s.listen(1)
c,_=s.accept(); d=b""
while True:
    x=c.recv(65536)
    if not x: break
    c.sendall(x)
' "$AB" &
ECHO=$!
sleep 0.3
got=$(python3 - "$AB" <<'PY'
import socket, sys, os
data = os.urandom(200000)
s = socket.create_connection((sys.argv[1], 7000), timeout=10)
s.sendall(data); s.shutdown(socket.SHUT_WR)
back = b""
while True:
    x = s.recv(65536)
    if not x: break
    back += x
print("same" if back == data else "differs %d" % len(back))
PY
)
kill $ECHO 2>/dev/null
check "TCP over the network: 200000 bytes echoed through the relay come back the same" '[ "$got" = same ]' "got: $got"

# ─── a credential of another network, and a one-time key taken twice ───
FAKE="${KA%.*}.$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
"$BIN" create mesh c --mode node --to "http://10.9.0.1:$PC" --join "$FAKE" --hostname c -p 41643 -s >/dev/null 2>&1
sleep 2
check "a node whose credential pins another key never links" '! "$BIN" c peers | head -1 | grep -q " running "' \
    "$("$BIN" c peers 2>&1 | head -1)"
check "the coordination counted a handshake that was not one of its network's" \
    '[ "$("$BIN" stats home | sed -n "s/^handshakes_failed://p")" -ge 1 ]'
"$BIN" remove c >/dev/null 2>&1
"$BIN" create mesh d --mode node --to "http://10.9.0.1:$PC" --join "$KONCE" --hostname d -p 41644 -s >/dev/null 2>&1
sleep 2
check "a one-time key used twice is refused" '"$BIN" d peers | head -1 | grep -q " refused "' "$("$BIN" d peers 2>&1 | head -1)"
check "and it says why" 'grep -q "was used, revoked or expired" "$SOCKETLEY_DLOG"'
"$BIN" remove d >/dev/null 2>&1

# ─── a direct way over IPv6, where IPv4 is closed to WireGuard ───
# The addresses come while the nodes run, so they are reported as the kernel tells of them.
nft delete table inet blockudp; inb nft delete table inet blockudp
ip addr add fd00:9::1/64 dev vb0 nodad
inb ip addr add fd00:9::2/64 dev vb1 nodad
inb nft add table inet v4block
inb nft add chain inet v4block in '{ type filter hook input priority -200 ; }'
inb nft add rule inet v4block in meta nfproto ipv4 udp dport 41642 drop
v6way=""
for _ in $(seq 1 60); do
    "$BIN" a peers 2>/dev/null | grep -P "^b\t.*\tdirect\t\[fd00:9::2\]:41642\t" >/dev/null && v6way=1 && break
    sleep 1
done
check "with IPv4 closed to b's WireGuard port, a finds the way to b over IPv6" '[ -n "$v6way" ]' \
    "$("$BIN" a peers 2>&1 | tr '\n' '|'); $("$BIN" stats a | grep -E 'disco|direct' | tr '\n' ' '); $("$BIN" home show b 2>&1 | grep endpoint | tr '\n' ' '); $(grep -i 'raw\|direct' "$SOCKETLEY_DLOG" | tail -3)"
reaches 10 "$AA" "$AB"; r=$?
check "and a ping goes across it" '[ $r -eq 0 ]' "$(wg show sl-a endpoints 2>&1)"
inb nft delete table inet v4block
# What /metrics says of the peer the pings went to: its bytes and how it is reached, by its name.
M=""
for _ in $(seq 1 40); do
    M=$(curl -s -m 5 "http://127.0.0.1:$PM/metrics")
    grep -q 'socketley_mesh_peer_rx_bytes_total{name="a",peer="b"} [1-9]' <<<"$M" && break
    sleep 0.5
done
check "/metrics gives a peer's bytes and its path by the peer's name" \
    'grep -q "socketley_mesh_peer_rx_bytes_total{name=\"a\",peer=\"b\"} [1-9]" <<<"$M" && grep -q "socketley_mesh_peer_tx_bytes_total{name=\"a\",peer=\"b\"} [1-9]" <<<"$M" && grep -q "socketley_mesh_peer_path{name=\"a\",peer=\"b\"} 1" <<<"$M" && grep -q "socketley_mesh_peer_handshake_age_seconds{name=\"a\",peer=\"b\"}" <<<"$M"' \
    "$(grep 'mesh_peer' <<<"$M" | head -8)"

# ─── a hub is reached directly ───
bcli stop b >/dev/null 2>&1
bcli edit b --hub 10.9.0.2:41642 >/dev/null 2>&1
bcli start b >/dev/null 2>&1
running bcli b
direct() { for _ in $(seq 1 100); do "$BIN" a peers 2>/dev/null | grep "$AB" | grep -q "10.9.0.2:41642" && return 0; sleep 0.1; done; return 1; }
direct; r=$?; check "a hub is reached at the address it names, not through the relay" '[ $r -eq 0 ]' "$("$BIN" a peers 2>&1)"
reaches 30 "$AA" "$AB"; r=$?
check "a ping to the hub goes through directly" '[ $r -eq 0 ] && ping -c 3 -W 2 -I "$AA" "$AB" >/dev/null 2>&1' \
    "$("$BIN" a peers 2>&1); $(bcli b peers 2>&1); $(wg show sl-a 2>&1); $(inb wg show sl-b 2>&1)"

# ─── a flood of handshakes that are not the network's ───
codes=$(for _ in $(seq 1 30); do
    curl -s -o /dev/null -w '%{http_code}\n' --interface 10.9.0.3 -H 'Upgrade: socketley-mesh/1' -H 'Connection: Upgrade' \
        -H "Mesh-Handshake: $(head -c 120 /dev/urandom | base64 -w0)" "http://10.9.0.1:$PC/.mesh"
done | sort | uniq -c | tr -s ' ' | tr '\n' ';')
check "forged handshakes are refused, and past ten the address is barred before any key work" \
    '[[ "$codes" == *" 10 401;"* && "$codes" == *" 20 429;"* ]]' "codes: $codes"
# Once the per-second budget has filled again, so the answer is the bar's.
sleep 4
code=$(curl -s -o /dev/null -w '%{http_code}' --interface 10.9.0.3 -X POST -H 'Authorization: Bearer x.y.z' \
    "http://10.9.0.1:$PC/.mesh/join")
check "a barred address is barred at /.mesh/join as well" '[ "$code" = 429 ]' "code $code"
# A worker's figures reach `stats` on its next report, so they are waited for.
for _ in $(seq 1 50); do [ "$("$BIN" stats home | sed -n "s/^barred://p")" -ge 20 ] && break; sleep 0.1; done
check "the coordination counts what it barred" '[ "$("$BIN" stats home | sed -n "s/^barred://p")" -ge 20 ]' \
    "$("$BIN" stats home 2>&1 | tr '\n' ' ')"
check "and says it once, not thirty times" '[ "$(grep -c "refused a handshake that is not one of this network.s from 10.9.0.3" "$SOCKETLEY_DLOG")" -eq 1 ]' \
    "$(grep "refused" "$SOCKETLEY_DLOG" | tail -5)"
bcli stop b >/dev/null 2>&1; bcli start b >/dev/null 2>&1
running bcli b; r=$?; check "a node from another address links during the flood" '[ $r -eq 0 ]' "$(bcli b peers 2>&1 | head -1)"

# ─── a worker that dies leaves the network, and its successor takes it over ───
before=$(ip -o link show sl-a 2>/dev/null | awk '{print $1}')
WPID=$("$BIN" stats a 2>/dev/null | sed -n 's/^pid://p')
# A TCP connection over the network, open before the worker dies and written to after its successor is there.
inb python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 7100)); s.listen(1)
c, _ = s.accept()
while True:
    x = c.recv(65536)
    if not x: break
    c.sendall(x)' "$AB" &
ECHO2=$!
sleep 0.3
rm -f "$TMPB/go" "$TMPB/held"
python3 - "$AB" "$TMPB" > "$TMPB/held.out" 2>&1 <<'PY' &
import os, socket, sys, time
s = socket.create_connection((sys.argv[1], 7100), timeout=20); s.settimeout(40)
s.sendall(b"before"); assert s.recv(16) == b"before"
open(sys.argv[2] + "/held", "w").close()
while not os.path.exists(sys.argv[2] + "/go"): time.sleep(0.1)
s.sendall(b"after the worker"); print("same" if s.recv(64) == b"after the worker" else "differs")
PY
HELD=$!
for _ in $(seq 1 100); do [ -e "$TMPB/held" ] && break; sleep 0.1; done
peers_before=$(wg_dump sl-a "$BIN" a | awk '{print $1, $4}' | sort)
# The kernel's interface outlives the worker that made it; socketley's TUN goes with its worker and comes back with the
# next, whose peers then make new sessions.
KERNEL=""; "$BIN" stats a 2>/dev/null | grep -q '^datapath:kernel' && KERNEL=1
if [ -n "$WPID" ]; then
    kill -9 "$WPID"
    sleep 0.3
    if [ -n "$KERNEL" ]; then
        check "the interface outlives its worker" 'ip link show sl-a >/dev/null 2>&1'
        running "$BIN" a
        after=$(ip -o link show sl-a 2>/dev/null | awk '{print $1}')
        check "the worker that came back took the same interface over" '[ -n "$before" ] && [ "$before" = "$after" ]' \
            "before=$before after=$after"
    else
        running "$BIN" a
        back=""
        for _ in $(seq 1 50); do ip link show sl-a >/dev/null 2>&1 && back=1 && break; sleep 0.1; done
        check "the worker that came back has the interface again" '[ -n "$back" ]' "$(ip -br link)"
    fi
    reaches 30 "$AA" "$AB"; r=$?
    check "and the network carries packets after it" '[ $r -eq 0 ]' \
        "$("$BIN" a peers 2>&1); $(wg show sl-a 2>&1)"
    # wireguard-tools is what reads them out; a machine without it is not asked.
    # The worker that came back holds them once the coordination's netmap is in, a moment after it runs.
    for _ in $(seq 1 100); do [ "$(wg_dump sl-a "$BIN" a | awk '{print $1, $4}' | sort)" = "$peers_before" ] && break; sleep 0.1; done
    check "with the peers and allowed addresses the interface had" '[ -n "$peers_before" ] && [ "$(wg_dump sl-a "$BIN" a | awk "{print \$1, \$4}" | sort)" = "$peers_before" ]' \
        "$peers_before / $(wg_dump sl-a "$BIN" a 2>&1 | awk '{print $1, $4}'); $("$BIN" a wireguard 2>&1; echo "rc $?")"
    touch "$TMPB/go"
    wait "$HELD" 2>/dev/null
    check "a TCP connection open before the worker died carries data after" '[ "$(cat "$TMPB/held.out")" = same ]' "$(cat "$TMPB/held.out")"
    kill "$ECHO2" 2>/dev/null
else
    bad "the node's worker is found" "stats names no pid for a"
fi

# ─── stop takes away what it made ───
"$BIN" stop a >/dev/null 2>&1
gone() { for _ in $(seq 1 50); do ip link show sl-a >/dev/null 2>&1 || return 0; sleep 0.1; done; return 1; }
gone; r=$?; check "stop takes the interface away" '[ $r -eq 0 ]'
check "and the rule" '! ip rule | grep -q "to ${P4} lookup"' "$(ip rule)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
