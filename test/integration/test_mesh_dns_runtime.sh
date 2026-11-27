#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a coordination's --dns, the dns runtime of its daemon that the members are told as their server.
# The coordination's daemon is also a node, hub, and runs a resolver res on hub's mesh address, beside the node's own
# stub on port 53, with --recursion mesh;
# res forwards to a stand-in (lib_fake_dns.py). Node c's stub passes names that are not the network's to res, and
# res answers the network's names from what the coordination writes of them.
#
# What each check would catch:
#   * --dns at a node taken, or a name that is no runtime's name taken at create
#   * a runtime named that is no resolver of the mesh told to the members, rather than said and left out
#   * an edit of --dns needing a restart, or res not reaching the netmap's forward
#   * c's stub not passing other names to res: ext.example unanswered at c
#   * the coordination's names not written, or not read by res: c.home.internal unanswered at res
#   * --dns taken away and res still told
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a coordination's dns runtime ==="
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

echo "=== Integration: a coordination's dns runtime ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is needed"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }

daemon_isolate meshdnsrt
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1990)); PF=$((SL_PORT_BASE + 1991)); PR=$((SL_PORT_BASE + 1992)); PD=$((SL_PORT_BASE + 1993))
unset SOCKETLEY_CONFIG
python3 "$HERE/lib_fake_dns.py" "$PF" 0 normal ext.example=192.0.2.5 >/dev/null 2>&1 &
FAKE=$!
# The server resolv.conf named before answers nothing, so an answer at c's stub came from res.
printf 'nameserver 127.0.0.1\noptions port:%s\n' "$((PR + 5))" > "$T/resolv.conf"
trap 'kill $FAKE 2>/dev/null; [ "$FAIL" -gt 0 ] && grep -i "mesh\|dns" "$T/daemon.log" 2>/dev/null | tail -15; daemon_stop' EXIT
# The stand-in signs nothing, and this namespace reaches no root to validate against.
SOCKETLEY_DNS_TRUST_ANCHOR=none SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_RESOLVECTL=/bin/true daemon_start "$BIN"

out=$("$BIN" create mesh bad --mode control -p "$PC" --dns "a/b" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--dns that names no runtime is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--dns takes the name of a dns runtime"* ]]' "rc $rc: $out"
out=$("$BIN" create mesh bad --mode node --to "http://127.0.0.1:$PC" --join k.s.k --dns res 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "--dns at a node is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"--dns names a coordination"* ]]' "rc $rc: $out"

"$BIN" create dns plain -p "$PR" --bind 127.0.0.1 --recursion local --forward "127.0.0.1:$PF" --shards 1 -s >/dev/null 2>&1
"$BIN" create mesh home --mode control -p "$PC" --dns plain -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh hub --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname hub -p 41691 --no-dns -s >/dev/null 2>&1
"$BIN" create mesh c --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname c -p 41692 -s >/dev/null 2>&1
addr_of() { "$BIN" "$1" peers 2>/dev/null | head -1 | awk '{print $6}'; }
until_ok 150 '[ -n "$(addr_of hub)" ] && [ "$(addr_of hub)" != "-" ] && [ -n "$(addr_of c)" ] && [ "$(addr_of c)" != "-" ] && "$BIN" stats c 2>/dev/null | grep -q "^dns:1"'
AH=$(addr_of hub); AC=$(addr_of c)
check "a runtime that is no resolver of the mesh is said, and not told to the members" \
    'until_ok 100 "grep -q \"dns plain is no dns runtime of this daemon with --recursion mesh\" \"$T/daemon.log\""' \
    "$(grep -i 'dns' "$T/daemon.log" | tail -3)"

# Port 53 on hub's address is its node's own stub; res answers beside it.
"$BIN" create dns res -p "$PD" --bind mesh:hub --recursion mesh,local --forward "127.0.0.1:$PF" --shards 1 -s >/dev/null 2>&1
out=$("$BIN" edit home --dns res 2>&1); rc=$?
check "an edit names res, and the coordination says the members ask it" \
    '[ "$rc" -eq 0 ] && until_ok 100 "grep -q \"the members ask res at $AH:$PD\" \"$T/daemon.log\""' "rc $rc: $out; $(grep -i 'dns\|members ask' "$T/daemon.log" | tail -3)"
check "c's stub passes a name that is not the network's to res" \
    'until_ok 100 "[ \"\$(dig +time=1 +tries=1 +short @$AC ext.example 2>/dev/null)\" = 192.0.2.5 ]"' \
    "$(dig +time=1 +tries=1 @$AC ext.example 2>&1 | grep -i status); $("$BIN" stats c 2>&1 | grep dns_forward); $("$BIN" stats res 2>&1 | head -5)"
check "and it got there through res" '[ "$("$BIN" stats res 2>/dev/null | sed -n "s/^upstream_queries://p" | head -1)" -gt 0 ] 2>/dev/null' \
    "$("$BIN" stats res 2>&1 | grep -i upstream)"
check "the coordination writes the network's names for its daemon's resolvers" \
    'until_ok 50 "find \"$T\" -path \"*/mesh/home/names\" -size +0 | grep -q ."'
check "and res answers a member's name under the network's domain" \
    'until_ok 50 "[ \"\$(dig +time=1 +tries=1 +short -p $PD @$AH c.home.internal 2>/dev/null)\" = $AC ]"' \
    "$(dig +time=1 +tries=1 -p $PD @$AH c.home.internal 2>&1 | grep -i 'status\|IN')"
"$BIN" edit home --dns none >/dev/null 2>&1
check "--dns taken away, the members are no longer told res" \
    'until_ok 100 "[ \"\$(dig +time=1 +tries=1 +short @$AC ext.example 2>/dev/null)\" != 192.0.2.5 ]"' \
    "$(dig +time=1 +tries=1 @$AC ext.example 2>&1 | grep -i status)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
