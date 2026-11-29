#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: --bind mesh:<node>, a runtime that listens on a mesh node's own address and nowhere else, so it is
# reached inside the network alone.
#
#   this namespace: the coordination, node a, and the runtimes bound to mesh:a     the other: node b (10.9.0.2)
#
# What each check would catch:
#   * mesh:<node> not taken as a --bind, or taken as every address: the runtime reached at the machine's LAN address
#   * the node's IPv6 mesh address left out where a listener binds both
#   * a runtime that cannot start before its node: no listener while the node's interface is not there
#   * the value not kept as given: show, and the state over the daemon's restart, saying an address that may change
#   * a node that never joined, or a mesh runtime itself, given as mesh:<node> without a word why not
#   * a storage's --smb mesh:<node>:<port> bound anywhere but the node's two addresses, or started for a node that
#     never joined
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: --bind mesh:<node> ==="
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

echo "=== Integration: --bind mesh:<node> ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshbind
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1920)); PW=$((SL_PORT_BASE + 1921)); PV=$((SL_PORT_BASE + 1922)); PX=$((SL_PORT_BASE + 1923))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshbind-XXXXXX)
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
mkdir -p "$T/site"
echo "over the mesh" > "$T/site/index.html"
get() { inb curl -s -m 3 "$@" 2>/dev/null; }

# ─── before there is a node ───
out=$("$BIN" create web early -p "$PX" --bind mesh:a --root "$T/site" -s 2>&1); rc=$?
said=""
for _ in $(seq 1 30); do grep -q "early: --bind mesh:a is the address of the mesh node \"a\" of this machine, and no node of that name has joined" "$SOCKETLEY_DLOG" && said=1 && break; sleep 0.1; done
check "a runtime bound to a node that never joined does not start, and the log says which node is missing" \
    '[ -n "$said" ] && ! ss -ltn "sport = :$PX" | grep -q LISTEN' "rc $rc: $out; $(grep early "$SOCKETLEY_DLOG" | tail -2)"
"$BIN" remove early >/dev/null 2>&1
out=$("$BIN" create web bad -p "$PX" --bind "mesh:../x" --root "$T/site" 2>&1); rc=$?
"$BIN" remove bad >/dev/null 2>&1
check "mesh:<node> that is no runtime's name is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"mesh:<node> names a mesh node of this machine"* ]]' "rc $rc: $out"

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname a -p 41685 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname b -p 41686 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
for _ in $(seq 1 100); do
    [ -n "$(addr_of "$BIN" a)" ] && [ "$(addr_of "$BIN" a)" != "-" ] && [ -n "$(addr_of bcli b)" ] && [ "$(addr_of bcli b)" != "-" ] && break
    sleep 0.1
done
AA=$(addr_of "$BIN" a)
A6=$("$BIN" home show a | sed -n 's/^address6: //p')
for _ in $(seq 1 100); do bcli b peers 2>/dev/null | grep -q "$AA" && break; sleep 0.1; done

# ─── a listener of the shared kind, and one of the server's own ───
"$BIN" create web site -p "$PW" --bind mesh:a --root "$T/site" -s >/dev/null 2>&1
"$BIN" create server srv -p "$PV" --bind mesh:a -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PW" | grep -q LISTEN && ss -ltn "sport = :$PV" | grep -q LISTEN && break; sleep 0.1; done
check "the runtime listens on the node's two mesh addresses and no other" \
    '[ "$(ss -ltnH "sport = :$PW" | awk "{print \$4}" | sort | tr "\n" " ")" = "$(printf "%s\n" "$AA:$PW" "[$A6]:$PW" | sort | tr "\n" " ")" ]' \
    "$(ss -ltnH "sport = :$PW" 2>&1); want $AA and $A6"
got=""
for _ in $(seq 1 50); do got=$(get "http://$AA:$PW/"); [ "$got" = "over the mesh" ] && break; sleep 0.1; done
check "the other node reaches it at the node's mesh address" '[ "$got" = "over the mesh" ]' "$got; $(bcli b peers 2>&1)"
check "and at its IPv6 one" '[ "$(get -g "http://[$A6]:$PW/")" = "over the mesh" ]' "$(get -g "http://[$A6]:$PW/")"
check "but not at the machine's own address, where a peer of the LAN would knock" \
    '! inb curl -s -m 2 -o /dev/null "http://10.9.0.1:$PW/" && ! curl -s -m 2 -o /dev/null "http://127.0.0.1:$PW/"' ""
check "a server's listener is bound the same" \
    '[ "$(ss -ltnH "sport = :$PV" | awk "{print \$4}")" = "$AA:$PV" ] && inb timeout 3 bash -c "exec 3<>/dev/tcp/$AA/$PV" 2>/dev/null && ! inb timeout 2 bash -c "exec 3<>/dev/tcp/10.9.0.1/$PV" 2>/dev/null' \
    "$(ss -ltnH "sport = :$PV" 2>&1)"
check "show gives the value as it was given" '"$BIN" show site | grep -q "\"bind\": *\"mesh:a\""' "$("$BIN" show site 2>&1 | grep bind)"

# ─── a storage's network drives on the node's addresses alone (--smb mesh:<node>:<port>) ───
PS=$((SL_PORT_BASE + 1924)); PSH=$((SL_PORT_BASE + 1925))
mkdir -p "$T/drives"
out=$("$BIN" create storage drv -p "$PSH" --dir "$T/drives" --access-key AKIDMESHSMB000001 --secret-key meshsmbsecretmeshsmbsecret000001 \
      --smb "mesh:a:$PS" -s 2>&1)
for _ in $(seq 1 50); do ss -ltn "sport = :$PS" | grep -q LISTEN && break; sleep 0.1; done
check "--smb mesh:a:<port> listens on the node's two mesh addresses and no other" \
    '[ "$(ss -ltnH "sport = :$PS" | awk "{print \$4}" | sort | tr "\n" " ")" = "$(printf "%s\n" "$AA:$PS" "[$A6]:$PS" | sort | tr "\n" " ")" ]' \
    "$out; $(ss -ltnH "sport = :$PS" 2>&1); want $AA and $A6; $(grep drv "$SOCKETLEY_DLOG" | tail -2)"
check "the other node reaches the drives at the node's mesh address, a peer of the LAN not" \
    'inb timeout 3 bash -c "exec 3<>/dev/tcp/$AA/$PS" 2>/dev/null && ! inb timeout 2 bash -c "exec 3<>/dev/tcp/10.9.0.1/$PS" 2>/dev/null' \
    "$(ss -ltnH "sport = :$PS" 2>&1)"
"$BIN" remove drv >/dev/null 2>&1
out=$("$BIN" create storage drv2 -p "$PSH" --dir "$T/drives" --access-key AKIDMESHSMB000001 --secret-key meshsmbsecretmeshsmbsecret000001 \
      --smb "mesh:nowhere:$PS" -s 2>&1)
said=""
for _ in $(seq 1 30); do grep -q 'smb mesh:nowhere:'"$PS"' is the address of the mesh node "nowhere" of this machine, and no node of that name has joined' "$SOCKETLEY_DLOG" && said=1 && break; sleep 0.1; done
check "--smb mesh:<node> of a node that never joined does not start, and says which node" \
    '[ -n "$said" ] && ! ss -ltn "sport = :$PS" | grep -q LISTEN' "$out; $(grep drv2 "$SOCKETLEY_DLOG" | tail -2)"
"$BIN" remove drv2 >/dev/null 2>&1
out=$("$BIN" create storage drv3 -p "$PSH" --dir "$T/drives" --smb "mesh:../x:$PS" 2>&1); rc=$?
"$BIN" remove drv3 >/dev/null 2>&1
check "--smb mesh:<node> that is no runtime's name is refused" '[ "$rc" -ne 0 ] && [[ "$out" == *"mesh:<node>:port"* ]]' "rc $rc: $out"

# ─── the runtime before its node ───
"$BIN" stop site >/dev/null 2>&1
"$BIN" stop a >/dev/null 2>&1
for _ in $(seq 1 50); do ! ip link show sl-a >/dev/null 2>&1 && break; sleep 0.1; done
"$BIN" start site >/dev/null 2>&1
up=""
for _ in $(seq 1 50); do ss -ltn "sport = :$PW" | grep -q "$AA:$PW" && up=1 && break; sleep 0.1; done
check "with the node stopped and its interface gone, the runtime starts and holds the address all the same" '[ -n "$up" ] && ! ip link show sl-a >/dev/null 2>&1' \
    "$(ss -ltnH "sport = :$PW" 2>&1); $(grep site "$SOCKETLEY_DLOG" | tail -2)"
"$BIN" start a >/dev/null 2>&1
got=""
for _ in $(seq 1 150); do got=$(get "http://$AA:$PW/"); [ "$got" = "over the mesh" ] && break; sleep 0.1; done
check "and is reached once the node is back" '[ "$got" = "over the mesh" ]' "$got; $("$BIN" a peers 2>&1 | head -1)"

# ─── over the daemon's restart ───
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
daemon_start "$BIN"
got=""
for _ in $(seq 1 200); do got=$(get "http://$AA:$PW/"); [ "$got" = "over the mesh" ] && break; sleep 0.1; done
check "the daemon started again brings both back, whichever it starts first" \
    '[ "$got" = "over the mesh" ] && "$BIN" show site | grep -q "\"bind\": *\"mesh:a\""' "$got; $("$BIN" show site 2>&1 | grep bind); $("$BIN" ps 2>&1 | head -8)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
