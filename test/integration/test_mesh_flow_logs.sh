#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh node with --flow-logs writes down who it spoke with over the network -- peer, direction,
# protocol, port, connections and bytes, a line a period -- into the log a metrics runtime keeps.
#
#   this namespace: the coordination, node a with --flow-logs, a metrics runtime that keeps logs
#   the other: node b (10.9.0.2), which sends a hundred kilobytes to a port of a
#
# What each check would catch:
#   * no line for a connection that came in over the network, or one that names the wrong peer, port or direction
#   * a connection this node began not logged as going out
#   * bytes not counted where the kernel counts them
#   * a connection that never touched the network logged as a flow of it
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node's flow logs ==="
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

echo "=== Integration: a mesh node's flow logs ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed, connection tracking is asked for through it"; exit 0; }

daemon_isolate meshflows
PC=$((SL_PORT_BASE + 1840)); PM=$((SL_PORT_BASE + 1841))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshfl-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""; SRV=""; SRVB=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    [ -n "$SRVB" ] && kill "$SRVB" 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
# Flows are said every two seconds here, not once a minute.
SOCKETLEY_MESH_FLOW_S=2 daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
"$BIN" create metrics m -p "$PM" --every 1s --logs -s >/dev/null 2>&1
"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname a -p 41751 --flow-logs --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname b -p 41752 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of "$BIN" a)" ] && [ "$(addr_of "$BIN" a)" != "-" ] && [ -n "$(addr_of bcli b)" ] && [ "$(addr_of bcli b)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of "$BIN" a); AB=$(addr_of bcli b)
for _ in $(seq 1 100); do inb ping -c 1 -W 1 "$AA" >/dev/null 2>&1 && break; sleep 0.1; done
out=$("$BIN" create mesh bad --mode control -p $((PC + 5)) --flow-logs 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--flow-logs at a coordination is refused: a node's flows are a node's" '[ "$rc" -ne 0 ] && [[ "$out" == *"are a node"* ]]' "rc $rc: $out"

# A sink on each node: it takes what comes and says how much.
sink='
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 7001)); s.listen(4)
while True:
    c, _ = s.accept()
    while c.recv(65536): pass
    c.close()'
python3 -c "$sink" "$AA" &
SRV=$!
nsenter -t "$NSB" -n -- python3 -c "$sink" "$AB" &
SRVB=$!
sleep 0.4
send_from_b() { inb python3 -c '
import socket, sys
s = socket.create_connection((sys.argv[1], 7001), timeout=5); s.sendall(b"x" * 100000); s.close()' "$AA"; }
send_from_a() { python3 -c '
import socket, sys
s = socket.create_connection((sys.argv[1], 7001), timeout=5); s.sendall(b"x" * 100000); s.close()' "$AB"; }
# The kernel says a connection ended once it lets go of it, two minutes after a TCP close unless told otherwise: here
# it is told a second, where this namespace may say so.
quick=""
for f in tcp_timeout_time_wait tcp_timeout_close tcp_timeout_fin_wait tcp_timeout_last_ack; do
    sysctl -qw "net.netfilter.nf_conntrack_$f=1" 2>/dev/null && quick=1
done
send_from_b; send_from_b
send_from_a
# One that never touches the network: this machine's own loopback.
python3 -c "$sink" 127.0.0.1 2>/dev/null &
LOOP=$!
sleep 0.3
python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 7001), timeout=5); s.sendall(b"y" * 5000); s.close()' 2>/dev/null
kill "$LOOP" 2>/dev/null

L() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$PM/loki/api/v1/query_range"; }
lines() { L '{name="a"} |= "flow {"' | python3 -c '
import json, sys
try:
    for s in json.load(sys.stdin)["data"]["result"]:
        for _, line in s["values"]:
            print(line[line.index("flow {") + 5:])
except Exception:
    pass'; }
inflow=""
# The kernel lets go of an ended connection when its collector next passes, which is up to a minute after it ended.
for _ in $(seq 1 $([ -n "$quick" ] && echo 500 || echo 1000)); do inflow=$(lines | grep '"peer":"b","direction":"in","proto":"tcp","port":7001' | head -1); [ -n "$inflow" ] && lines | grep -q '"direction":"out"' && break; sleep 0.2; done
check "what the peer sent in is logged with the peer's name, the direction, the protocol and the port asked for" '[ -n "$inflow" ]' \
    "$(lines | head -6); $("$BIN" stats a | grep flows); $(nft list table inet socketley_mesh_a_flows 2>&1 | head -8); $(grep -i "flow" "$SOCKETLEY_DLOG" | tail -3)"
total=$(lines | grep '"peer":"b","direction":"in","proto":"tcp","port":7001' | python3 -c '
import json, sys
c = r = 0
for l in sys.stdin:
    j = json.loads(l); c += j["connections"]; r += j["bytes_received"]
print(c, r)')
read -r conns received <<<"${total:-0 0}"
check "the two connections are counted" '[ "$conns" = 2 ]' "$total; $(lines | tr '\n' ';')"
if [ "$(cat /proc/sys/net/netfilter/nf_conntrack_acct 2>/dev/null)" = 1 ]; then
    check "and the bytes they brought, where the kernel counts them" '[ "$received" -ge 200000 ]' "$total"
fi
check "a connection this node began is logged as going out" 'lines | grep -q "\"peer\":\"b\",\"direction\":\"out\",\"proto\":\"tcp\",\"port\":7001,\"connections\":1"' "$(lines | tr '\n' ';')"
check "a connection that never touched the network is no flow of it" '! lines | grep -q "127.0.0.1"' "$(lines | grep 127.0.0.1)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
