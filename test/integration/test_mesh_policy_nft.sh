#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh's policy (Tailscale's HuJSON) held by the receiving node in nftables. Two nodes, each with
# its daemon in a network namespace of its own: web (tag:web) and client (tag:client). The rule lets the client reach
# the web node's TCP port 8080 and nothing else, and the checks are connections as a user makes them.
#
# What each check would catch:
#   * no policy enforced at all: the client reaching the web node's port 9090
#   * enforcement that cuts what the rule allows: no connection to 8080, or no ping where a rule lets the client in
#   * a policy that lets the far direction in too: the web node reaching the client's port
#   * the table not as the plan sets it: no table inet socketley_mesh_<node>, its chain not on prerouting, no sets
#   * a change that needs a restart: 9090 let in by a new policy without restarting anything
#   * a broken file or failing tests replacing the rules in force: both refused, and 8080 still let in, 9090 not
#   * a policy cleared leaving its table: every port reached again, and no table left
#   * `policy test` explaining nothing: the rule that allows, or that none does
#   * a foreign firewall that drops mesh traffic left unsaid: the node names its chain and the command that helps
# A node needs CAP_NET_ADMIN, which root in a user namespace of its own has in the network namespaces it makes.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh's policy in nftables ==="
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

echo "=== Integration: a mesh's policy in nftables ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to read the table back"; exit 0; }

daemon_isolate meshpolicy
PC=$((SL_PORT_BASE + 1965))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0
ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
inb ip addr add 10.9.0.2/24 dev vb1
inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshp-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""; LP=""
cleanup() {
    [ -n "$LP" ] && kill $LP 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 -s >/dev/null 2>&1
KW=$("$BIN" home key create --tags tag:web 2>&1)
KC=$("$BIN" home key create --tags tag:client 2>&1)
"$BIN" create mesh web --mode node --to "http://10.9.0.1:$PC" --join "$KW" --hostname web -p 41641 -s >/dev/null 2>&1
bcli create mesh client --mode node --to "http://10.9.0.1:$PC" --join "$KC" --hostname client -p 41642 -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    "$BIN" web peers 2>/dev/null | head -1 | grep -q " running " && bcli client peers 2>/dev/null | head -1 | grep -q " running " && break
    sleep 0.1
done
AW=$("$BIN" web peers | head -1 | awk '{print $6}')
AC=$(bcli client peers | head -1 | awk '{print $6}')
check "both nodes have their addresses" '[ -n "$AW" ] && [ -n "$AC" ]' "web=$AW client=$AC"

# Listeners on the web node's mesh address, and one on the client's.
python3 -c '
import socket, sys, threading
def serve(addr, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port)); s.listen(64)
    while True:
        c, _ = s.accept(); c.sendall(b"hi"); c.close()
for p in (8080, 9090):
    threading.Thread(target=serve, args=(sys.argv[1], p), daemon=True).start()
threading.Event().wait()' "$AW" &
LP=$!
inb python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 7070)); s.listen(8)
while True:
    c, _ = s.accept(); c.sendall(b"hi"); c.close()' "$AC" &
LP="$LP $!"
sleep 0.5
# Reaches within `secs` seconds: a connection that answers, from the namespace given.
tcp() { local secs=$1 host=$2 port=$3; shift 3
    for _ in $(seq 1 "$secs"); do "$@" timeout 2 python3 -c "import socket,sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5); assert s.recv(2)==b'hi'" "$host" "$port" 2>/dev/null && return 0; sleep 0.5; done
    return 1; }
until_filter() { for _ in $(seq 1 100); do [ "$("$BIN" stats web 2>/dev/null | sed -n 's/^filter://p')" = "$1" ] && return 0; sleep 0.1; done; return 1; }

check "with no policy the client reaches the web node's 8080 and 9090" 'tcp 20 "$AW" 8080 inb && tcp 4 "$AW" 9090 inb' ""

cat > "$TMPB/p1.hujson" <<'EOF'
{
  // the client sees the web node's service and nothing else
  "acls": [
    {"action": "accept", "src": ["tag:client"], "dst": ["tag:web:8080"], "proto": "tcp"},
  ],
  "tagOwners": {"tag:web": [], "tag:client": []},
  "tests": [{"src": "tag:client", "accept": ["tag:web:8080"], "deny": ["tag:web:9090"]}],
}
EOF
out=$("$BIN" home policy set "$TMPB/p1.hujson" 2>&1)
check "a policy is set" '[ "$out" = "the policy is in force" ]' "$out"
until_filter policy; r=$?
check "and held by the web node" '[ $r -eq 0 ]' "$("$BIN" stats web 2>&1 | grep filter)"
check "the client reaches 8080" 'tcp 10 "$AW" 8080 inb' ""
check "and not 9090" '! tcp 2 "$AW" 9090 inb' ""
check "a ping goes where a rule lets the client in" 'inb ping -c 1 -W 2 -I "$AC" "$AW" >/dev/null 2>&1' ""
check "the web node does not reach the client" '! tcp 2 "$AC" 7070' ""
t=$(nft list table inet socketley_mesh_web 2>&1)
check "the table is on prerouting at mangle with both sets and its drop" '[[ "$t" == *"hook prerouting priority mangle"* && "$t" == *"set allow4"* && "$t" == *"set allow6"* && "$t" == *"iifname \"sl-web\" drop"* && "$t" == *"$AC . tcp . 8080"* ]]' "$t"
ex=$("$BIN" home policy test tag:client tag:web:8080 2>&1); ex2=$("$BIN" home policy test tag:client tag:web:22 2>&1)
check "policy test names the rule, or that none lets it" '[ "$ex" = "allowed by acls[0]" ] && [ "$ex2" = "denied: no rule lets it" ]' "$ex / $ex2"

# A change takes effect without a restart.
sed -e 's/"tag:web:8080"\]/"tag:web:8080", "tag:web:9090"]/' -e 's/, "deny": \["tag:web:9090"\]//' "$TMPB/p1.hujson" > "$TMPB/p2.hujson"
out=$("$BIN" home policy set "$TMPB/p2.hujson" 2>&1)
check "a second policy is set" '[ "$out" = "the policy is in force" ]' "$out"
check "9090 is let in with no restart" 'tcp 20 "$AW" 9090 inb' ""

# A broken file and a file whose tests fail leave the rules in force.
printf '{"acls": [{"action": "accept" "src": ["*"]}]}\n' > "$TMPB/broken.hujson"
out=$("$BIN" home policy set "$TMPB/broken.hujson" 2>&1)
check "a broken file is refused with its line and column" '[[ "$out" == "line 1, column 31: "* ]]' "$out"
cat > "$TMPB/failing.hujson" <<'EOF'
{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}], "tests": [{"src": "tag:client", "deny": ["tag:web:22"]}]}
EOF
out=$("$BIN" home policy set "$TMPB/failing.hujson" 2>&1)
check "a file whose test fails is refused, naming the test and the rule" '[ "$out" = "tests[0]: tag:client should not reach tag:web:22, and acls[0] lets it" ]' "$out"
check "the rules before them still hold: 9090 in" 'tcp 4 "$AW" 9090 inb' ""
check "and the web node still does not reach the client" '! tcp 2 "$AC" 7070' ""

out=$("$BIN" home policy clear 2>&1)
check "the policy is cleared" '[[ "$out" == "no policy is in force"* ]]' "$out"
until_filter open; r=$?
check "the web node lets everything in again" '[ $r -eq 0 ]' "$("$BIN" stats web 2>&1 | grep filter)"
check "the table is gone" '! nft list table inet socketley_mesh_web >/dev/null 2>&1' "$(nft list tables 2>&1)"
check "and the web node reaches the client again" 'tcp 20 "$AC" 7070' ""

# A foreign firewall whose input chain drops by default holds mesh traffic back: the node says which and what to do.
inb nft add table inet fw
inb nft add chain inet fw input '{ type filter hook input priority 0 ; policy drop ; }'
bcli stop client >/dev/null 2>&1; bcli start client >/dev/null 2>&1
fw=""
for _ in $(seq 1 100); do fw=$(bcli stats client 2>/dev/null | sed -n 's/^firewall://p'); [ -n "$fw" ] && [ "$fw" != none ] && break; sleep 0.1; done
check "a foreign chain that drops by default is named, with what lets the interface in" '[[ "$fw" == "inet fw input (input) drops by default: let sl-client in there"* && "$fw" == *"ufw allow in on sl-client"* ]]' "$fw"
check "and the web node, with no such chain, says none" '[ "$("$BIN" stats web 2>/dev/null | sed -n "s/^firewall://p")" = none ]' "$("$BIN" stats web 2>&1 | grep firewall)"

echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
