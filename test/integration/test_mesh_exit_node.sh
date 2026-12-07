#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, three daemons, sockets and a port window
# Integration test: a mesh node that carries everything to the internet for those who choose it (--advertise-exit-node,
# approved by an admin), and a node that sends everything through it (--exit-node).
#
#   this namespace, the internet: the coordination 203.0.113.1, a site 198.51.100.7, the gateways of two networks
#   "cafe" 192.168.50.0/24 -- the node laptop (192.168.50.2)      "house" 192.168.60.0/24 -- the node home (192.168.60.2)
#
# The site answers each connection with the address it came from: the laptop's own without an exit node, home's with.
#
# What each check would catch:
#   * an exit node's offer taken without an admin: the laptop's traffic through a node nobody approved
#   * --exit-node that changes nothing: the site still seeing the laptop's own address
#   * no source NAT at the exit node: no answer finding the way back
#   * the network the laptop stands in still reached directly, which is what an exit node is chosen against
#   * the link to the coordination sent into the tunnel, which the node needs to learn where the exit node is
#   * IPv6 left to leak past the exit node: no rule for it
#   * an edit of --exit-node needing a restart, or one to none leaving the rules behind
#   * --exit-node-lan changing nothing, or letting more than the machine's own networks past the exit node
#   * rules left in the kernel when the node stops
#   * a static member that cannot send everything through its hub: no 0.0.0.0/0 in its configuration
#   * autoApprovers' exitNode not read: a tagged node's offer waiting for an admin
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh exit node ==="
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

echo "=== Integration: a mesh exit node ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed to look at the exit node's NAT"; exit 0; }

daemon_isolate meshexit
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1970)); PW=$((SL_PORT_BASE + 1971))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSL=$!
sleep 0.2
unshare -n sleep 100000 &
NSH=$!
sleep 0.2
inl() { nsenter -t "$NSL" -n -- "$@"; }
inh() { nsenter -t "$NSH" -n -- "$@"; }
ip link add inet0 type dummy
ip addr add 203.0.113.1/32 dev inet0
ip addr add 198.51.100.7/32 dev inet0
ip link set inet0 up
ip link add c0 type veth peer name c1 netns "/proc/$NSL/ns/net"
ip addr add 192.168.50.1/24 dev c0
ip link set c0 up
ip link add h0 type veth peer name h1 netns "/proc/$NSH/ns/net"
ip addr add 192.168.60.1/24 dev h0
ip link set h0 up
sysctl -qw net.ipv4.ip_forward=1
for ns in L H; do
    if [ "$ns" = L ]; then in=inl; dev=c1; a=192.168.50; else in=inh; dev=h1; a=192.168.60; fi
    $in ip link set lo up
    $in ip addr add "$a.2/24" dev "$dev"
    $in ip link set "$dev" up
    $in ip route add default via "$a.1"
done

# The site: each connection is answered with the address it came from.
python3 - "$PW" <<'PY' &
import socketserver, sys
class H(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall((self.client_address[0] + "\n").encode())
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
S(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
PY
SITE=$!
seen() {   # seen <address of the site>: the address the laptop's connection came from there
    inl timeout 3 bash -c "exec 3<>/dev/tcp/$1/$PW && head -1 <&3" 2>/dev/null
}
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }
until_seen() { for _ in $(seq 1 100); do [ "$(seen "$1")" = "$2" ] && return 0; sleep 0.1; done; return 1; }

TL=$(mktemp -d /tmp/socketley-meshexit-l-XXXXXX); TH=$(mktemp -d /tmp/socketley-meshexit-h-XXXXXX)
mkdir -p "$TL/home" "$TH/home"
lcli() { inl env HOME="$TL/home" SOCKETLEY_SOCKET="$TL/daemon.sock" "$BIN" "$@"; }
hcli() { inh env HOME="$TH/home" SOCKETLEY_SOCKET="$TH/daemon.sock" "$BIN" "$@"; }
DL=""; DH=""
cleanup() {
    [ -n "$DL" ] && kill "$DL" 2>/dev/null
    [ -n "$DH" ] && kill "$DH" 2>/dev/null
    daemon_sweep "$TL/daemon.sock" 2>/dev/null
    daemon_sweep "$TH/daemon.sock" 2>/dev/null
    kill "$SITE" "$NSL" "$NSH" 2>/dev/null
    rm -rf "$TL" "$TH"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inl env HOME="$TL/home" SOCKETLEY_SOCKET="$TL/daemon.sock" "$BIN" daemon >>"$TL/daemon.log" 2>&1 &
DL=$!
inh env HOME="$TH/home" SOCKETLEY_SOCKET="$TH/daemon.sock" "$BIN" daemon >>"$TH/daemon.log" 2>&1 &
DH=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TL/daemon.log" 2>/dev/null && grep -q "daemon started" "$TH/daemon.log" 2>/dev/null && break; sleep 0.1; done

cat > "$T/rules.hujson" <<'EOF'
{
  "tagOwners": {"tag:exit": []},
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
  "autoApprovers": {"exitNode": ["tag:exit"]}
}
EOF
"$BIN" create mesh net --mode control -p "$PC" --bind 203.0.113.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" net key create --reusable 2>&1)
hcli create mesh home --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname home -p 41651 \
    --hub 192.168.60.2:41651 --advertise-exit-node --no-dns -s >/dev/null 2>&1
lcli create mesh laptop --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname laptop -p 41652 \
    --exit-node home --no-dns -s >/dev/null 2>&1
addr_of() { "$1" "$2" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of hcli home)" ] && [ "$(addr_of hcli home)" != "-" ] && [ -n "$(addr_of lcli laptop)" ] && [ "$(addr_of lcli laptop)" != "-" ] && break
    sleep 0.1
done
AH=$(addr_of hcli home)
exit_of() { lcli stats laptop 2>/dev/null | sed -n 's/^exit_node://p'; }

# ─── an offer waits for an admin ───
routes=$("$BIN" net routes 2>&1)
check "the exit node's offer is listed, and waits for an admin" \
    'grep -qP "^home\t0\.0\.0\.0/0\tpending\t-$" <<<"$routes" && grep -qP "^home\t::/0\tpending\t-$" <<<"$routes"' "$routes"
check "until then the laptop says its exit node is not approved, and goes its own way" \
    '[[ "$(exit_of)" == "home (not approved as one"* ]] && [ "$(seen 198.51.100.7)" = 192.168.50.2 ]' "$(exit_of); the site saw $(seen 198.51.100.7)"
check "the exit node itself says what it offers" '[ "$(hcli stats home | sed -n "s/^exit_node://p")" = offered ]' "$(hcli stats home | grep exit)"

# ─── approved: everything goes through it ───
out=$("$BIN" net routes home --approve all 2>&1); rc=$?
check "an admin approves it" '[ "$rc" -eq 0 ] && "$BIN" net routes | grep -qP "^home\t0\.0\.0\.0/0\tapproved\texit$"' "rc $rc: $out; $("$BIN" net routes 2>&1)"
# A machine whose reverse-path filter is strict drops the exit node's packets that come back; the node says so, and
# the operator does what it says (some distributions, and fresh namespaces on their kernels, start strict).
if [ "$(inl sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null)" = 1 ]; then
    check "a strict reverse-path filter is said, with what to do" \
        'until_ok 50 "grep -q \"rp_filter is 1 (strict)\" \"\$TL/daemon.log\""' "$(grep -i rp_filter "$TL/daemon.log" | tail -2)"
    inl sysctl -qw net.ipv4.conf.all.rp_filter=2
fi
until_seen 198.51.100.7 192.168.60.2; r=$?
check "the site now sees the laptop come from the exit node's address" '[ $r -eq 0 ] && [ "$(exit_of)" = home ]' \
    "the site saw $(seen 198.51.100.7); $(exit_of); $(inl ip rule 2>&1 | tr '\n' ';'); $(inl ip route show table all 2>&1 | grep -c sl-) routes; $(inh nft list ruleset 2>&1 | grep -c masquerade) masquerade"
check "and what goes to the network the laptop stands in goes through it too" '[ "$(seen 192.168.50.1)" = 192.168.60.2 ]' "$(seen 192.168.50.1)"
check "the link to the coordination keeps the machine's own way" \
    'inl ip route get 203.0.113.1 | grep -q "dev c1" && [ "$("$BIN" net nodes | grep -cP "\tlaptop\t.*online")" = 1 ]' \
    "$(inl ip route get 203.0.113.1 2>&1); $("$BIN" net nodes 2>&1)"
check "IPv6 has the same rule, so none of it leaves past the exit node" 'inl ip -6 rule | grep -q "not from all fwmark"' "$(inl ip -6 rule 2>&1)"
check "the network's own addresses are reached as before" 'inl ping -c 1 -W 3 "$AH" >/dev/null 2>&1' "home at $AH"

# ─── an edit, while the node runs ───
logged=$(wc -l < "$TL/daemon.log"); e0=$(date +%s%N)
out=$(lcli edit laptop --exit-node none 2>&1); rc=$?
until_seen 198.51.100.7 192.168.50.2; r=$?
check "an edit to none lets the exit node go: the site sees the laptop's own address again" '[ "$rc" -eq 0 ] && [ $r -eq 0 ]' \
    "rc $rc: $out; after $(( ($(date +%s%N) - e0) / 1000000 )) ms the site saw $(seen 198.51.100.7); $(exit_of); $(lcli stats laptop 2>&1 | grep -E '^(state|netlink_errors):' | tr '\n' ' '); the log since the edit: $(tail -n +"$((logged + 1))" "$TL/daemon.log" | tail -12 | tr '\n' '|')"
check "and the rules for it are gone" '! inl ip rule | grep -q fwmark && ! inl ip -6 rule | grep -q fwmark' "$(inl ip rule 2>&1)"
out=$(lcli edit laptop --exit-node home 2>&1); rc=$?
until_seen 198.51.100.7 192.168.60.2; r=$?
check "an edit back takes it again" '[ "$rc" -eq 0 ] && [ $r -eq 0 ]' "rc $rc: $out; the site saw $(seen 198.51.100.7); $(exit_of)"

# ─── the network the laptop stands in, kept beside the exit node ───
out=$(lcli edit laptop --exit-node-lan 2>&1); rc=$?
lan=""
for _ in $(seq 1 60); do [ "$(seen 192.168.50.1)" = 192.168.50.2 ] && lan=1 && break; sleep 0.1; done
check "--exit-node-lan, taken by an edit: the network the laptop stands in is reached directly again" '[ "$rc" -eq 0 ] && [ -n "$lan" ]' \
    "rc $rc: $out; the gateway saw $(seen 192.168.50.1); $(inl ip rule 2>&1 | tr '\n' ';')"
check "while everything else still leaves through the exit node" '[ "$(seen 198.51.100.7)" = 192.168.60.2 ]' "$(seen 198.51.100.7)"

# ─── an admin takes the approval back ───
"$BIN" net routes home --reject all >/dev/null 2>&1
until_seen 198.51.100.7 192.168.50.2; r=$?
check "an approval taken back ends it at the laptop" '[ $r -eq 0 ] && [[ "$(exit_of)" == "home (not approved"* ]]' "the site saw $(seen 198.51.100.7); $(exit_of)"
"$BIN" net routes home --approve all >/dev/null 2>&1
until_seen 198.51.100.7 192.168.60.2

# ─── the node stops ───
lcli stop laptop >/dev/null 2>&1
gone=""
for _ in $(seq 1 50); do ! inl ip rule | grep -qE "fwmark|lookup 2[0-9]{4}" && ! inl ip link show sl-laptop >/dev/null 2>&1 && gone=1 && break; sleep 0.1; done
check "a node that stops leaves no rule of its own behind" '[ -n "$gone" ] && [ "$(inl ip rule | wc -l)" = 3 ] && [ "$(inl ip -6 rule | wc -l)" -le 3 ]' \
    "$(inl ip rule 2>&1 | tr '\n' ';') $(inl ip -6 rule 2>&1 | tr '\n' ';')"
check "and the machine's own way is back" '[ "$(seen 198.51.100.7)" = 192.168.50.2 ]' "$(seen 198.51.100.7)"

# ─── a static member through its hub ───
conf=$("$BIN" net member add phone --exit-node home 2>&1)
check "a member added with --exit-node has everything in its AllowedIPs" 'grep -q "^AllowedIPs = 0.0.0.0/0, ::/0$" <<<"$conf"' "$conf"
check "and its hub is the node named" 'grep -q "^Endpoint = 192.168.60.2:41651$" <<<"$conf"' "$conf"
out=$("$BIN" net member add tablet --hub other --exit-node home 2>&1); rc=$?
check "--exit-node and another --hub are refused" '[ "$rc" -ne 0 ]' "rc $rc: $out"

# ─── autoApprovers ───
"$BIN" edit net --acl "$T/rules.hujson" >/dev/null 2>&1
for _ in $(seq 1 50); do "$BIN" net policy show 2>/dev/null | grep -q exitNode && break; sleep 0.1; done
K2=$("$BIN" net key create --tags tag:exit 2>&1)
hcli create mesh second --mode node --to "http://203.0.113.1:$PC" --join "$K2" --hostname second -p 41653 \
    --advertise-exit-node --no-dns -s >/dev/null 2>&1
auto=""
for _ in $(seq 1 100); do "$BIN" net routes 2>/dev/null | grep -qP "^second\t0\.0\.0\.0/0\tapproved\texit$" && auto=1 && break; sleep 0.1; done
check "autoApprovers' exitNode approves a tagged node's offer without an admin" '[ -n "$auto" ]' "$("$BIN" net routes 2>&1); $("$BIN" net policy show 2>&1 | head -5)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
