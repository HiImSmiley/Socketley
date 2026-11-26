#!/usr/bin/env bash
# suite: isolated -- its own user and network namespace, daemon, socket and port window
# Integration test: a mesh node answers a peer's call-me-maybe with a handful of pings a second, whatever it is sent.
#
# Every node of a network knows every other's disco key and may send it disco packets, to its WireGuard port. A
# call-me-maybe names up to 64 endpoints and is answered with a ping to each, from the WireGuard port: a peer that
# sent them without end made the node a reflector towards any address (64 packets out for one in) and filled its
# table of unanswered pings. Now one call-me-maybe a second a peer is answered, with eight pings at most.
#
# The peer is a stub (mesh_stub.py): it registers with a disco key of its own, reads the node's disco key off its
# netmap and sends the packets a hostile node would, sealed as Tailscale seals them.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh node and a flood of call-me-maybe ==="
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
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: wanted [$2], got [$3]"; fi; }

echo "=== Integration: a mesh node and a flood of call-me-maybe ==="
ip link set lo up
python3 -c 'import cryptography' 2>/dev/null || { echo "  SKIP: python3 with cryptography is required"; exit 0; }
if ! ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi
ip link del sl-probe

daemon_isolate meshcmm
PC=$((SL_PORT_BASE + 1664)); WG=$((SL_PORT_BASE + 1665))
unset SOCKETLEY_CONFIG
trap '"$BIN" stop a >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create mesh home --mode control -p "$PC" -s >/dev/null 2>&1 || { echo "  FAIL: control"; exit 1; }
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$PC/.mesh/info" && break; sleep 0.1; done
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh a --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname a -p "$WG" -s >/dev/null 2>&1
for _ in $(seq 1 100); do "$BIN" a peers 2>/dev/null | head -1 | grep -q " running " && break; sleep 0.1; done
check "a node links" "1" "$("$BIN" a peers 2>/dev/null | head -1 | grep -c ' running ')"
check "and can look for direct ways (it has a raw socket)" "1" "$("$BIN" stats a 2>/dev/null | sed -n 's/^disco://p')"
pings() { "$BIN" stats a 2>/dev/null | sed -n 's/^disco_pings:\([0-9]*\).*/\1/p' | head -1; }

p0=$(pings)
sent=$(cd "$HERE" && python3 -c "
import socket, sys, time, mesh_stub
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
port, cred, wg = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
disco = X25519PrivateKey.generate()
s = mesh_stub.MeshStub('127.0.0.1', port, cred)
assert s.register(hostname='peer', disco_key=mesh_stub.raw(disco.public_key()))[0] == 101
peers = [p for p in s.peers() if p[0] == 'a']
assert peers, 'the stub was told of no node a with a disco key'
time.sleep(1.5)                                    # the node has taken the netmap that names the stub
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
n, began = 0, time.monotonic()
for i in range(300):
    u.sendto(mesh_stub.disco_call_me_maybe(disco, peers[0][2], [('203.0.113.5', 53)] * 64), ('127.0.0.1', wg))
    n += 1
    time.sleep(0.005)
took = time.monotonic() - began
time.sleep(0.5)
s.close()
print(n, int(took) + 2)" "$PC" "$K" "$WG" 2>&1 | tail -1)
p1=$(pings)
set -- $sent
check "the stub sent its 300 call-me-maybe, 64 endpoints each" "300" "${1:-}"
# One call a second is answered, with eight pings: no more than that for the seconds the flood took, and some at all.
d=$(( ${p1:-0} - ${p0:-0} ))
if [ "$d" -ge 8 ] && [ "$d" -le $(( 8 * ${2:-0} )) ]; then PASS=$((PASS+1)); else
    FAIL=$((FAIL+1)); echo "  FAIL [they are answered with eight pings a second, not 64 each]: $d pings for ${1:-?} packets in under ${2:-?} s"; fi

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
