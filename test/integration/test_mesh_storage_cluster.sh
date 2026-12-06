#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, two daemons, sockets and a port window
# Integration test: a storage cluster of two machines that know each other by their mesh addresses and listen there
# alone (--bind mesh:<node>, a --nodes file of mesh addresses): what is written at one is read at the other, and
# neither is reached at its machine's own address.
#
#   this namespace: the coordination, node a, storage sa      the other: node b (10.9.0.2), storage sb
#
# What each check would catch:
#   * a --nodes file of mesh addresses not taken, or nodes that never find each other over the mesh
#   * an object written at one node not read at the other
#   * the cluster's port open at the machine's own address
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a storage cluster over a mesh ==="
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

echo "=== Integration: a storage cluster over a mesh ==="
ip link set lo up
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "=== Results: 0 passed, 0 failed ==="
    exit 0
fi
ip link del sl-probe

daemon_isolate meshstorage
T=$SOCKETLEY_TMPD
PC=$((SL_PORT_BASE + 1890)); PS=$((SL_PORT_BASE + 1891))
unset SOCKETLEY_CONFIG
unshare -n sleep 100000 &
NSB=$!
sleep 0.2
ip link add vb0 type veth peer name vb1 netns "/proc/$NSB/ns/net"
ip addr add 10.9.0.1/24 dev vb0; ip link set vb0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up; inb ip addr add 10.9.0.2/24 dev vb1; inb ip link set vb1 up
TMPB=$(mktemp -d /tmp/socketley-meshst-XXXXXX)
D=$(mktemp -d /var/tmp/socketley-meshst-XXXXXX)
mkdir -p "$TMPB/home"
bcli() { inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" "$@"; }
DPIDB=""
cleanup() {
    [ -n "$DPIDB" ] && kill "$DPIDB" 2>/dev/null
    daemon_sweep "$TMPB/daemon.sock" 2>/dev/null
    kill "$NSB" 2>/dev/null
    rm -rf "$TMPB" "$D"
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
inb env HOME="$TMPB/home" SOCKETLEY_SOCKET="$TMPB/daemon.sock" "$BIN" daemon >>"$TMPB/daemon.log" 2>&1 &
DPIDB=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$TMPB/daemon.log" 2>/dev/null && break; sleep 0.1; done

"$BIN" create mesh home --mode control -p "$PC" --bind 10.9.0.1 --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname a -p 41655 --no-dns -s >/dev/null 2>&1
bcli create mesh b --mode node --to "http://10.9.0.1:$PC" --join "$K" --hostname b -p 41656 --no-dns -s >/dev/null 2>&1
addr_of() { "$@" peers 2>/dev/null | head -1 | awk '{print $6}'; }
# A node whose first dial finds the coordination not answering yet dials again after 1, 2, 4, 8 s (reconnect_policy):
# on a loaded machine its address comes after ten seconds, so the wait is a minute and its end is a failure of its own.
linked=""; t0=$SECONDS
for _ in $(seq 1 600); do
    AA=$(addr_of "$BIN" a); AB=$(addr_of bcli b)
    [ -n "$AA" ] && [ "$AA" != "-" ] && [ -n "$AB" ] && [ "$AB" != "-" ] && { linked=1; break; }
    sleep 0.1
done
[ $((SECONDS - t0)) -gt 3 ] && echo "  (linked after $((SECONDS - t0)) s: $("$BIN" a peers 2>&1 | head -1) / $(bcli b peers 2>&1 | head -1))"
if [ -z "$linked" ]; then
    echo "  FAIL [both nodes have their mesh address within a minute]: $("$BIN" a peers 2>&1 | head -1) / $(bcli b peers 2>&1 | head -1)"
    echo "=== Results: 0 passed, 1 failed ==="
    exit 1
fi
for _ in $(seq 1 100); do bcli b peers 2>/dev/null | grep -q "$AA" && inb ping -c 1 -W 1 "$AA" >/dev/null 2>&1 && break; sleep 0.1; done

cat > "$T/creds" <<EOF
[admin]
AKIAMESHSTADMIN00000:meshstadminsecretmeshstadminsecret000000
admin = true
[ann]
AKIAMESHSTANN0000000:meshstannsecretmeshstannsecretmeshstann0
EOF
cp "$T/creds" "$TMPB/creds"
A="AKIAMESHSTANN0000000:meshstannsecretmeshstannsecretmeshstann0"
for n in sa sb; do
    printf 'self %s\nnode sa http://%s:%s\nnode sb http://%s:%s\nkey AKIAMESHSTNODES0000 meshstnodessecretmeshstnodessecret0000\n' \
        "$n" "$AA" "$PS" "$AB" "$PS" > "$T/$n.cluster"
done
cp "$T/sb.cluster" "$TMPB/sb.cluster"
mkdir -p "$D/a" "$D/b"
"$BIN" create storage sa -p "$PS" --bind mesh:a --dir "$D/a" --credentials "$T/creds" --nodes "$T/sa.cluster" -s >/dev/null 2>&1
bcli create storage sb -p "$PS" --bind mesh:b --dir "$D/b" --credentials "$TMPB/creds" --nodes "$TMPB/sb.cluster" -s >/dev/null 2>&1
up=""
for _ in $(seq 1 150); do
    [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://$AA:$PS/")" != 000 ] &&
        [ "$(inb curl -s -m 2 -o /dev/null -w '%{http_code}' "http://$AB:$PS/")" != 000 ] && up=1 && break
    sleep 0.1
done
check "both storages listen at their node's mesh address" '[ -n "$up" ]' \
    "$(ss -ltnH "sport = :$PS" 2>&1); $(inb ss -ltnH "sport = :$PS" 2>&1); $(grep -E "sa|storage" "$SOCKETLEY_DLOG" | tail -3)"
check "and not at the machine's own" '[ "$(inb curl -s -m 2 -o /dev/null -w "%{http_code}" "http://10.9.0.1:$PS/")" = 000 ]' ""
curl -s -m 5 -u "$A" -X MKCOL -o /dev/null "http://$AA:$PS/~dav/ann/"
printf 'written at a' | curl -s -m 5 -u "$A" -T - -o /dev/null "http://$AA:$PS/~dav/ann/f.txt"
got=""
for _ in $(seq 1 100); do got=$(inb curl -s -m 3 -u "$A" "http://$AB:$PS/~dav/ann/f.txt"); [ "$got" = "written at a" ] && break; sleep 0.2; done
check "what is written at one node is read at the other, over the mesh" '[ "$got" = "written at a" ]' \
    "got '$got'; $(grep -E "cluster|node" "$TMPB/daemon.log" | tail -3)"
printf 'written at b' | inb curl -s -m 5 -u "$A" -T - -o /dev/null "http://$AB:$PS/~dav/ann/g.txt"
got=""
for _ in $(seq 1 100); do got=$(curl -s -m 3 -u "$A" "http://$AA:$PS/~dav/ann/g.txt"); [ "$got" = "written at b" ] && break; sleep 0.2; done
check "and the other way" '[ "$got" = "written at b" ]' "got '$got'"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
