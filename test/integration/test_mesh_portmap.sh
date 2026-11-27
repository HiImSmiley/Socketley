#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a mesh node asks its router to map its WireGuard port (PCP, then NAT-PMP, then UPnP), and what the router maps
# is the way in a peer beyond the router has. The router's NAT gives every flow another port, so nothing a peer learns
# otherwise leads in; its mapping service is a small one of this test's that writes real DNAT rules.
#
#   internet (this namespace): coordination 203.0.113.1, node "far" -- router 203.0.113.2 | 192.168.1.1 -- node "near"
#
# What each check would catch:
#   * the router never asked, or its answer not taken: no mapping, no endpoint 203.0.113.2:<port>, no direct way
#   * a router that speaks only NAT-PMP not fallen back to: stuck after PCP's "another version"
#   * a mapping not renewed before it runs out: with a lifetime of 6 s, fewer than three requests in ten seconds
#   * a mapping left behind at the router when the node stops
#   * a router's refusal taken as a mapping, or said as nothing: the node saying it has one, or not saying why not
#   * a router that speaks only UPnP not found: no search, no description read, no SOAP call, no DNAT rule
#   * UPnP's two errors that say how to ask again taken as refusals: only permanent leases, a port that is taken
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node's port mapping at its router ==="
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

echo "=== Integration: a mesh node's port mapping at its router ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe
command -v nft >/dev/null 2>&1 || { echo "  SKIP: nft is needed for the NAT"; exit 0; }

daemon_isolate meshportmap
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1930)); PS=$((SL_PORT_BASE + 1931))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSR=$!
sleep 0.2
unshare -n sleep 100000 &
NSN=$!
sleep 0.2
inr() { nsenter -t "$NSR" -n -- "$@"; }
inn() { nsenter -t "$NSN" -n -- "$@"; }
ip link add i0 type veth peer name w0 netns "/proc/$NSR/ns/net"
ip addr add 203.0.113.1/24 dev i0
ip link set i0 up
inr ip link set lo up
inr ip addr add 203.0.113.2/24 dev w0
inr ip link set w0 up
inr ip link add l0 type veth peer name l1 netns "/proc/$NSN/ns/net"
inr ip addr add 192.168.1.1/24 dev l0
inr ip link set l0 up
inr sysctl -qw net.ipv4.ip_forward=1
inn ip link set lo up
inn ip addr add 192.168.1.2/24 dev l1
inn ip link set l1 up
inn ip route add default via 192.168.1.1
if ! inr nft -f - <<'EOF' 2>/dev/null
table ip nat {
    chain post {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "w0" masquerade random
    }
}
table ip portmap {
    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
    }
}
EOF
then
    echo "  SKIP: no NAT in this kernel's nftables (nf_nat)"
    kill "$NSR" "$NSN" 2>/dev/null
    exit 0
fi

TMPB=$(mktemp -d /tmp/socketley-meshpm-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inn env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""; FAKE=""
router() {   # router <mode> <lifetime>: the router's mapping service, begun anew
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null && wait "$FAKE" 2>/dev/null
    : > "$T/router.log"
    inr nft flush chain ip portmap pre
    # Begun without the shell function between, so the pid is the service's own and a kill ends it.
    nsenter -t "$NSR" -n -- python3 "$HERE/lib_fake_portmap.py" 192.168.1.1 203.0.113.2 "$1" "$2" "$T/router.log" &
    FAKE=$!
    sleep 0.3
}
cleanup() {
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSR" "$NSN" 2>/dev/null
    rm -rf "$TMPB"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inn env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done
pm() { bcli stats near 2>/dev/null | sed -n 's/^portmap://p'; }
until_pm() { for _ in $(seq 1 "${2:-150}"); do [[ "$(pm)" == $1 ]] && return 0; sleep 0.1; done; return 1; }

"$BIN" create mesh home --mode control -p "$PC" --bind 203.0.113.1 --stun "$PS" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh far --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname far -p 41642 --no-dns -s >/dev/null 2>&1

# ─── a router that speaks only NAT-PMP ───
router natpmp 6
bcli create mesh near --mode node --to "http://203.0.113.1:$PC" --join "$K" --hostname near -p 41641 --no-dns -s >/dev/null 2>&1
until_pm "NAT-PMP maps 203.0.113.2:42641 to this node's port"; r=$?
check "a router that answers PCP with \"another version\" is asked over NAT-PMP, and maps the port" \
    '[ $r -eq 0 ] && grep -q "^pcp-refused$" "$T/router.log" && grep -q "^natpmp map 42641 -> 41641" "$T/router.log"' \
    "$(pm); $(cat "$T/router.log" 2>&1 | tr '\n' ';')"
check "the router holds the mapping" 'inr nft list chain ip portmap pre | grep -q "udp dport 42641 dnat to 192.168.1.2:41641"' \
    "$(inr nft list chain ip portmap pre 2>&1)"
first=""
for _ in $(seq 1 60); do [ "$("$BIN" home show near 2>/dev/null | grep ^endpoint: | head -1)" = "endpoint: 203.0.113.2:42641" ] && first=1 && break; sleep 0.1; done
check "what it maps is the first endpoint the node's peers are told" '[ -n "$first" ]' "$("$BIN" home show near 2>&1)"
direct=""
for _ in $(seq 1 200); do
    "$BIN" far peers 2>/dev/null | grep -P "^near\t.*\tdirect\t203\.0\.113\.2:42641\t" >/dev/null && direct=1 && break
    sleep 0.2
done
check "and the far node finds the direct way in through it, past a NAT that gives every flow another port" '[ -n "$direct" ]' \
    "$("$BIN" far peers 2>&1); $("$BIN" stats far | grep -E 'direct|disco' | tr '\n' ' ')"
ANEAR=$(bcli near peers | head -1 | awk '{print $6}')
check "a ping goes across it" 'ping -c 2 -W 3 "$ANEAR" >/dev/null 2>&1' "near at $ANEAR"
nc=$(bcli mesh netcheck --node near 2>&1)
check "netcheck says what the router maps" 'grep -q "^portmap: NAT-PMP maps 203.0.113.2:42641 to this node.s port$" <<<"$nc"' "$nc"
sleep 9
asked=$(grep -c "^natpmp map 42641" "$T/router.log")
check "a mapping that holds six seconds is asked for again at three: three requests and more in ten seconds" \
    '[ "$asked" -ge 3 ] && [[ "$(pm)" == "NAT-PMP maps"* ]]' "$asked requests; $(pm)"

# ─── the node stops ───
bcli stop near >/dev/null 2>&1
gone=""
for _ in $(seq 1 50); do ! inr nft list chain ip portmap pre | grep -q dnat && gone=1 && break; sleep 0.1; done
check "a node that stops gives its mapping back" '[ -n "$gone" ] && grep -q "lifetime 0$" "$T/router.log"' \
    "$(inr nft list chain ip portmap pre 2>&1 | tr '\n' ' '); $(tail -2 "$T/router.log" | tr '\n' ';')"

# ─── a router that speaks PCP ───
router pcp 600
bcli start near >/dev/null 2>&1
until_pm "PCP maps 203.0.113.2:42641 to this node's port"; r=$?
check "a router that speaks PCP is asked with it, and maps the port" \
    '[ $r -eq 0 ] && grep -q "^pcp map 42641 -> 41641" "$T/router.log" && ! grep -q natpmp "$T/router.log" && inr nft list chain ip portmap pre | grep -q "dnat to 192.168.1.2:41641"' \
    "$(pm); $(cat "$T/router.log" 2>&1 | tr '\n' ';')"
bcli stop near >/dev/null 2>&1

# ─── a router that refuses, and one that is not there ───
router refuse 600
bcli start near >/dev/null 2>&1
until_pm "none: the router refused the mapping over PCP*"; r=$?
check "a refusal is said as one, and is no mapping" '[ $r -eq 0 ] && ! inr nft list chain ip portmap pre | grep -q dnat && [ "$(bcli stats near | sed -n "s/^portmaps://p")" = 0 ]' \
    "$(pm); $(bcli stats near | grep portmap)"
bcli stop near >/dev/null 2>&1
kill "$FAKE" 2>/dev/null; wait "$FAKE" 2>/dev/null; FAKE=""
bcli start near >/dev/null 2>&1
until_pm "none: the router answers neither PCP nor NAT-PMP, and no UPnP gateway answered the search" 250; r=$?
check "a router with no such service is said to answer none of the three, and the node runs all the same" \
    '[ $r -eq 0 ] && bcli near peers | head -1 | grep -q " running "' "$(pm); $(bcli near peers 2>&1 | head -1)"
bcli stop near >/dev/null 2>&1

# ─── a router that speaks UPnP alone ───
router upnp 600
bcli start near >/dev/null 2>&1
until_pm "UPnP maps 203.0.113.2:41641 to this node's port" 300; r=$?
check "a router that answers neither is found over SSDP and asked with UPnP, and maps the port" \
    '[ $r -eq 0 ] && grep -q "^upnp map 41641 -> 41641 lease 7200 client 192.168.1.2 proto UDP$" "$T/router.log" && inr nft list chain ip portmap pre | grep -q "udp dport 41641 dnat to 192.168.1.2:41641"' \
    "$(pm); $(cat "$T/router.log" 2>&1 | tr '\n' ';'); $(bcli stats near | grep -E "portmap" | tr '\n' ' ')"
bcli stop near >/dev/null 2>&1
gone=""
for _ in $(seq 1 50); do grep -q "^upnp delete 41641$" "$T/router.log" && ! inr nft list chain ip portmap pre | grep -q dnat && gone=1 && break; sleep 0.1; done
check "a node that stops gives the UPnP mapping back with a call" '[ -n "$gone" ]' "$(tail -3 "$T/router.log" | tr '\n' ';')"
router upnp-permanent 600
bcli start near >/dev/null 2>&1
until_pm "UPnP maps 203.0.113.2:41641 to this node's port" 300; r=$?
check "a router that takes only leases for ever is asked for one" \
    '[ $r -eq 0 ] && grep -q "lease 7200 " "$T/router.log" && grep -q "lease 0 " "$T/router.log"' "$(pm); $(grep "upnp map" "$T/router.log" | tr '\n' ';')"
bcli stop near >/dev/null 2>&1
router upnp-conflict 600
bcli start near >/dev/null 2>&1
until_pm "UPnP maps 203.0.113.2:*" 300; r=$?
port=$(pm | sed -n 's/.*203\.0\.113\.2:\([0-9]*\) .*/\1/p')
check "a public port that is another host's is answered with another, which is the one mapped" \
    '[ $r -eq 0 ] && [ -n "$port" ] && [ "$port" != 41641 ] && inr nft list chain ip portmap pre | grep -q "udp dport $port dnat to 192.168.1.2:41641"' \
    "$(pm); $(grep "upnp map" "$T/router.log" | tr '\n' ';'); $(inr nft list chain ip portmap pre 2>&1 | tr '\n' ' ')"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
