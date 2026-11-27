#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh relay of its own (--mode relay). It joins the coordination with a pre-auth key, is told the
# network's nodes, and carries packets between those that link to it; each node chooses the relay it listens at and
# says so, and a packet for a peer goes to that peer's relay.
#
#   this namespace: the coordination and the relay r1 on 10.9.0.1, node a      the other: node b (10.9.0.2)
#   No UDP between the two nodes, so every packet between them is relayed.
#
# What each check would catch:
#   * a relay that does not join, or is not listed with its region and address
#   * nodes not told of the relay, or not choosing it: packets still through the coordination
#   * the relay carrying nothing, or for a machine that is no node of the network
#   * a relay gone and the network with it: no fall back to the coordination's own relay, and no way back to the relay
#     when it returns
#   * a relay that comes back as another: a second name in the list after its restart
#   * a node forgotten at the coordination still carried for by the relay
#   * a relay let in on a used key, or flags of a node taken by a relay
#   * the DERP front silent, or greeting without the relay's key: what derpprobe and a DERP client begin with
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh relay of its own ==="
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

echo "=== Integration: a mesh relay of its own ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to close the direct way"; exit 0; }

daemon_isolate meshrelaymode
PC=$((SL_PORT_BASE + 1950)); PR=$((SL_PORT_BASE + 1951)); PR2=$((SL_PORT_BASE + 1952))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
nft add table inet blockudp
nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
nft add rule inet blockudp in iifname vb0 udp dport 41690 drop
inb nft add table inet blockudp
inb nft add chain inet blockudp in '{ type filter hook input priority 0 ; }'
inb nft add rule inet blockudp in iifname vb1 udp dport 41691 drop
TMPB=$(mktemp -d /tmp/socketley-meshrm-XXXXXX)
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
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p"; }
until_stat() { for _ in $(seq 1 "${4:-150}"); do [ "$(stat_of "$1" "$2")" = "$3" ] && return 0; sleep 0.1; done; return 1; }

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
TO="http://10.9.0.1:$PC"
KR=$("$BIN" home key create 2>&1)
K=$("$BIN" home key create --reusable 2>&1)

# ─── what a relay takes ───
out=$("$BIN" create mesh bad --mode relay --to "$TO" --join "$KR" -p "$PR" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "a relay with no address nodes could reach it at is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"needs --domain"*"or --bind"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode relay --to "$TO" --join "$KR" -p "$PR" --bind 10.9.0.1 --tags tag:x 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "a node's flag at a relay is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"a relay takes --to, --join, --region"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode node --to "$TO" --join "$K" --region fra 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--region at a node is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--region is a relay"* ]]' "rc $rc: $out"

# ─── it joins ───
"$BIN" create mesh r1 --mode relay --to "$TO" --join "$KR" -p "$PR" --bind 10.9.0.1 --region fra -s >/dev/null 2>&1
until_stat r1 state linked; r=$?
check "a relay joins the coordination with a pre-auth key" '[ $r -eq 0 ]' "$("$BIN" stats r1 2>&1 | head -6); $(grep -i relay "$SOCKETLEY_DLOG" | tail -3)"
list=$("$BIN" home relays 2>&1)
check "and is listed with its region and where nodes reach it" 'grep -qP "^r1\tfra\thttp://10\.9\.0\.1:$PR\tlinked\t0$" <<<"$list"' "$list"
check "its joining is in the audit log" '"$BIN" home audit | grep -q "relay.join"' "$("$BIN" home audit 2>&1 | tail -2)"
"$BIN" create mesh r2 --mode relay --to "$TO" --join "$KR" -p "$PR2" --bind 10.9.0.1 -s >/dev/null 2>&1
why=""
for _ in $(seq 1 50); do why=$(stat_of r2 why); [ -n "$why" ] && break; sleep 0.1; done
check "a second relay on the key the first spent is refused" '[[ "$why" == *"pre-auth key"* ]] && [ "$("$BIN" home relays | wc -l)" = 2 ]' \
    "$why; $("$BIN" home relays 2>&1)"
"$BIN" remove r2 >/dev/null 2>&1

# ─── nodes choose it ───
"$BIN" create mesh a --mode node --to "$TO" --join "$K" --hostname a -p 41690 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "$TO" --join "$K" --hostname b -p 41691 --no-dns -s >/dev/null 2>&1
bstat() { bcli stats b 2>/dev/null | sed -n "s/^$1://p"; }
until_stat a home_relay r1 200; r=$?
for _ in $(seq 1 200); do [ "$(bstat home_relay)" = r1 ] && break; sleep 0.1; done
check "both nodes take the relay as the one they listen at" '[ $r -eq 0 ] && [ "$(bstat home_relay)" = r1 ]' \
    "a: $(stat_of a home_relay), b: $(bstat home_relay); $("$BIN" stats r1 | grep -E "members|relay_"); $("$BIN" mesh netcheck --node a 2>&1 | grep relay)"
for _ in $(seq 1 50); do "$BIN" home relays | grep -qP "\tlinked\t2$" && break; sleep 0.1; done
check "the coordination knows, and the relay was told the nodes" \
    '"$BIN" home relays | grep -qP "^r1\t.*\tlinked\t2$" && [ "$(stat_of r1 members)" = 2 ] && [ "$(stat_of r1 relay_clients)" = 2 ]' \
    "$("$BIN" home relays 2>&1); $("$BIN" stats r1 | grep -E "members|relay_clients")"
nc=$("$BIN" mesh netcheck --node a 2>&1)
check "netcheck names the relay, how long it took to link, and that it is the node's home" \
    'grep -qP "^relay r1 \(fra\) http://10\.9\.0\.1:$PR: linked in [0-9]+ ms, this node.s home$" <<<"$nc"' "$nc"

AA=$("$BIN" a peers | head -1 | awk '{print $6}')
AB=$(bcli b peers | head -1 | awk '{print $6}')
for _ in $(seq 1 100); do "$BIN" a peers 2>/dev/null | grep -q "$AB" && break; sleep 0.1; done
ping -c 2 -W 2 -I "$AA" "$AB" >/dev/null 2>&1
c0=$(stat_of home relay_packets); r0=$(stat_of r1 relay_packets)
ping -c 5 -W 2 -I "$AA" "$AB" >/dev/null 2>&1; prc=$?
c1=$(stat_of home relay_packets); r1n=$(stat_of r1 relay_packets)
check "a ping between the nodes goes through the relay, none of it through the coordination" \
    '[ "$prc" -eq 0 ] && [ $((r1n - r0)) -ge 10 ] && [ $((c1 - c0)) -eq 0 ]' \
    "ping rc $prc; relay $r0 -> $r1n, coordination $c0 -> $c1; $("$BIN" a peers 2>&1)"

# ─── who it does not carry for ───
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Upgrade: socketley-mesh/1' -H 'Connection: Upgrade' -H 'Mesh-Handshake: AAAA' "http://10.9.0.1:$PR/.mesh/relay")
check "a handshake that is none of the network's is refused" '[ "$code" = 401 ]' "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://10.9.0.1:$PR/.mesh/info")
check "and the relay answers nothing else" '[ "$code" = 404 ]' "$code"

# ─── DERP, the relay's second front ───
code=$(curl -s -o /dev/null -w '%{http_code}' "http://10.9.0.1:$PR/derp/probe")
code2=$(curl -s -o /dev/null -w '%{http_code}' "http://10.9.0.1:$PR/derp/latency-check")
check "DERP's probe and latency paths answer" '[ "$code" = 200 ] && [ "$code2" = 200 ]' "$code $code2"
derp=$(python3 - "$PR" <<'PY'
import socket, sys
def greet(fast):
    s = socket.create_connection(("10.9.0.1", int(sys.argv[1])), timeout=3)
    s.sendall(b"GET /derp HTTP/1.1\r\nHost: relay\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n" +
              (b"Derp-Fast-Start: 1\r\n" if fast else b"") + b"\r\n")
    want = 45 if fast else None
    buf = b""
    while True:
        if fast and len(buf) >= 45: break
        if not fast and b"\r\n\r\n" in buf and len(buf.split(b"\r\n\r\n", 1)[1]) >= 45: break
        d = s.recv(4096)
        if not d: break
        buf += d
    return s, buf
s, buf = greet(False)
head, rest = buf.split(b"\r\n\r\n", 1)
lines = head.decode().split("\r\n")
hdr = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:]}
answered = lines[0].startswith("HTTP/1.1 101") and hdr.get("upgrade") == "DERP" and hdr.get("derp-version") == "2"
keyed = (rest[0] == 1 and int.from_bytes(rest[1:5], "big") == 40 and rest[5:13] == "DERP\U0001f511".encode()
         and rest[13:45].hex() == hdr.get("derp-public-key"))
# A client whose info is in no box of this relay's is let go.
s.sendall(bytes([2]) + (32 + 24 + 30).to_bytes(4, "big") + bytes(86))
try:
    closed = s.recv(100) == b""
except Exception:
    closed = False
f, fbuf = greet(True)
fast = fbuf[:1] == b"\x01" and fbuf[5:13] == "DERP\U0001f511".encode()
print(answered, keyed, closed, fast)
PY
)
check "DERP: the upgrade names the version and the relay's key, the first frame holds that key, a client with no box of its own is let go, and a fast start gets the frame with no answer before it" \
    '[ "$derp" = "True True True True" ]' "$derp; $("$BIN" stats r1 | grep derp)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Upgrade: websocket' -H 'Connection: Upgrade' "http://10.9.0.1:$PR/derp")
check "DERP without its upgrade is told so" '[ "$code" = 426 ]' "$code"

# ─── the relay goes, and comes back ───
"$BIN" stop r1 >/dev/null 2>&1
back=""
for _ in $(seq 1 100); do ping -c 1 -W 1 -I "$AA" "$AB" >/dev/null 2>&1 && back=1 && break; sleep 0.2; done
check "with the relay gone the nodes reach each other through the coordination" \
    '[ -n "$back" ] && "$BIN" home relays | grep -qP "^r1\t.*\taway\t"' "$("$BIN" home relays 2>&1); $("$BIN" a peers 2>&1)"
until_stat a home_relay coordination 200; r=$?
check "and say they listen there" '[ $r -eq 0 ]' "$(stat_of a home_relay)"
"$BIN" start r1 >/dev/null 2>&1
until_stat a home_relay r1 300; r=$?
check "the relay back, the nodes listen at it again" '[ $r -eq 0 ]' "$(stat_of a home_relay); $("$BIN" stats r1 | grep -E "state|why|members")"
check "and it came back as the relay it was, by its key" '[ "$("$BIN" home relays | wc -l)" = 2 ] && "$BIN" home relays | grep -qP "^r1\t.*\tlinked\t"' \
    "$("$BIN" home relays 2>&1)"

# ─── a node forgotten ───
"$BIN" home forget b >/dev/null 2>&1
until_stat r1 members 1 100; r=$?
gone=""
for _ in $(seq 1 100); do [ "$(stat_of r1 relay_clients)" = 1 ] && gone=1 && break; sleep 0.1; done
check "a node forgotten at the coordination is carried for no longer" '[ $r -eq 0 ] && [ -n "$gone" ]' "$("$BIN" stats r1 | grep -E "members|relay_clients")"

# ─── the relay removed ───
out=$("$BIN" home relays remove r1 2>&1); rc=$?
why=""
for _ in $(seq 1 100); do why=$(stat_of r1 why); [[ "$why" == *"pre-auth key"* ]] && break; sleep 0.1; done
check "a relay an admin removed is none: not listed, and not let back on the key it spent" \
    '[ "$rc" -eq 0 ] && [ "$("$BIN" home relays | wc -l)" = 1 ] && [[ "$why" == *"pre-auth key"* ]]' "rc $rc: $out; $("$BIN" home relays 2>&1); $why"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
