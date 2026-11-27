#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A mesh coordination takes from a node's hello only what it can hold: a hub that is a host:port, a WireGuard key no
# one else has; and a node's reports cost the netmaps at most once a second, nothing while it is not in the network.
# The node is a stub (mesh_stub.py) that sends the hello a hostile node would.
#
# What each part would catch:
#   * a hub with a newline writing its own lines into the registry: a pre-auth key there after the next start
#   * a hub with a blank making the node's line unreadable: the coordination does not start again
#   * a hub with a [Interface] PostUp line handed to a static member's configuration
#   * a node that names another node's key taking that node off every peer list
#   * reports changing in every message rebuilding every netmap each time, also from a node waiting for approval
#   * a hub whose lines follow a NUL, which inet_pton does not read past, handed to a member's configuration
#   * a stranger's hostname with a line break writing a second line into the daemon's log
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: wanted [$2], got [$3]"; fi; }

echo "=== Integration: what a coordination takes from a node's hello ==="
python3 -c 'import cryptography' 2>/dev/null || { echo "  SKIP: python3 with cryptography is required"; exit 0; }
daemon_isolate meshhello
P=$((SL_PORT_BASE + 1661)); PG=$((SL_PORT_BASE + 1662))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create mesh hc --mode control -p "$P" --prefixes 100.86.0.0/16,fd7a:115c:a1e0:86::/64 -s >/dev/null 2>&1 || { echo "  FAIL: control"; exit 1; }
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$P/.mesh/info" && break; sleep 0.1; done
K=$("$BIN" hc key create --reusable 2>&1)
run() { (cd "$HERE" && python3 -c "
import sys, mesh_stub
port, cred, hub = int(sys.argv[1]), sys.argv[2], sys.argv[3].encode().decode('unicode_escape')
st, why = mesh_stub.MeshStub('127.0.0.1', port, cred).register(hub=hub)
print(st)" "$P" "${2:-$K}" "$1"); }

# A stranger needs only the coordination's public key for its hello to be read: its hostname is said as a label, in
# the first refusal's line, since an address's later ones within the minute are counted, not said.
(cd "$HERE" && python3 -c "
import sys, mesh_stub
s = mesh_stub.MeshStub('127.0.0.1', int(sys.argv[1]), sys.argv[2])
s.credential = ''
print(s.register(hostname='x\"\n2026-11-26 12:00:00 [INFO] mesh hc: node \"admin\" approved')[0])" "$P" "$K") >/dev/null
sleep 0.3
check "a refused stranger's hostname adds no line of its own to the log" "0" "$(grep -c '^2026-11-26 12:00:00 \[INFO\] mesh hc: node "admin" approved' "$SOCKETLEY_DLOG")"
check "and is said as the label it would be" "1" "$(grep -c 'refused a registration of "x-2026-11-26-12-00-00-info-mesh-hc-node-admin-approved"' "$SOCKETLEY_DLOG")"
KEYS_BEFORE=$("$BIN" hc key list 2>&1 | grep -c .)
check "a hub with a newline and a key line is refused" "403" "$(run 'x\nkey kaaaaaa 0000000000000000000000000000000000000000000000000000000000000000 1 0 tag:a - 0 1')"
check "a hub with a blank is refused" "403" "$(run 'a b')"
check "a hub with a PostUp line is refused" "403" "$(run '198.51.100.7:51820\n[Interface]\nPostUp = id')"
check "a hub with lines behind a NUL is refused" "403" "$(run '198.51.100.7\x00\n[Interface]\nPostUp = id\n#:51820')"
check "a hub that is a host:port is taken" "101" "$(run '198.51.100.7:51820')"
"$BIN" stop hc >/dev/null 2>&1; "$BIN" start hc >/dev/null 2>&1
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$P/.mesh/info" && break; sleep 0.1; done
check "the coordination starts again" "Up" "$("$BIN" ls 2>/dev/null | awk '$2=="hc"{print $7}' | head -1)"
check "and holds the keys it gave, no more" "$KEYS_BEFORE" "$("$BIN" hc key list 2>&1 | grep -c .)"
check "no node's hub holds a line of its own" "0" "$("$BIN" hc nodes 2>&1 | grep -c -E 'PostUp|Interface|kaaaaaa')"

# One key, one peer: a second machine that names the first one's key is refused, a fresh key is taken.
twice=$(cd "$HERE" && python3 -c "
import os, sys, mesh_stub
k = os.urandom(32)
a = mesh_stub.MeshStub('127.0.0.1', int(sys.argv[1]), sys.argv[2]).register(node_key=k)[0]
b = mesh_stub.MeshStub('127.0.0.1', int(sys.argv[1]), sys.argv[2]).register(node_key=k)[0]
c = mesh_stub.MeshStub('127.0.0.1', int(sys.argv[1]), sys.argv[2]).register(node_key=os.urandom(32))[0]
print(a, b, c)" "$P" "$K")
check "a node key another node holds is refused" "101 403 101" "$twice"

# Reports: a node waiting for approval changes nothing, and an admitted one at most once a second.
"$BIN" create mesh gc --mode control -p "$PG" --device-approval --prefixes 100.87.0.0/16,fd7a:115c:a1e0:87::/64 -s >/dev/null 2>&1
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$PG/.mesh/info" && break; sleep 0.1; done
G=$("$BIN" gc key create --reusable 2>&1)
GP=$("$BIN" gc key create --reusable --preapproved 2>&1)
updates() { "$BIN" stats gc 2>/dev/null | sed -n 's/^map_updates:\([0-9]*\).*/\1/p' | head -1; }
flood() { (cd "$HERE" && python3 -c "
import sys, time, mesh_stub
s = mesh_stub.MeshStub('127.0.0.1', int(sys.argv[1]), sys.argv[2])
assert s.register()[0] == 101
for i in range(2000):
    s.report(['1.1.1.%d:1' % (1 + i % 2)])
time.sleep(1.5)
s.close()" "$PG" "$1"); }
u0=$(updates); flood "$G"; u1=$(updates)
check "2000 reports of a node waiting for approval rebuild no netmap beyond its registration's" "1" "$(( ${u1:-0} - ${u0:-0} ))"
u0=$(updates); flood "$GP"; u1=$(updates)
d=$(( ${u1:-0} - ${u0:-0} ))
[ "$d" -le 12 ] && PASS=$((PASS+1)) || { FAIL=$((FAIL+1)); echo "  FAIL [2000 reports of an admitted node cost the netmaps about once a second]: $d updates"; }

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
