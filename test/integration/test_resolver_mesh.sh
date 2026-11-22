#!/usr/bin/env bash
# Integration test: --recursion mesh and the mesh's members by name, from a mesh runtime's state (its welcome and
# netmap, written here in the mesh's own wire form as a registered node keeps them).
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   admit     a client inside the mesh's prefix is answered; one outside it and outside --recursion's others refused
#   names     a member's name under the mesh's domain answered A and AAAA (TTL 600); the node's own name; a name under
#             the domain no member has NXDOMAIN; another type NODATA
#   follow    a member added to the netmap is answered within seconds, without a restart
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: --recursion mesh and the mesh's names ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_mesh
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
for a in 100.64.0.9 10.250.0.77; do ip addr add "$a/32" dev lo 2>/dev/null; done

# A registered node's state: welcome (status, its addresses, the mesh's prefixes, its name) and netmap (the domain and
# its peers), each in mesh_wire's form -- a field a u16, its length a u32, then its bytes; an address its bytes and
# then its length in bits.
mesh_state() { python3 - "$1" "${@:2}" <<'PY'
import os, socket, struct, sys
d = sys.argv[1]
peers = sys.argv[2:]
def f(n, v): return struct.pack(">HI", n, len(v)) + v
def v4(a, bits): return socket.inet_pton(socket.AF_INET, a) + bytes([bits])
def v6(a, bits): return socket.inet_pton(socket.AF_INET6, a) + bytes([bits])
os.makedirs(d, exist_ok=True)
welcome = (f(1, b"\x00") + f(3, struct.pack(">I", 1)) + f(4, v4("100.64.0.1", 32)) + f(5, v6("fd7a:115c:a1e0::1", 128)) +
           f(6, b"lan-node") + f(7, v4("100.64.0.0", 10)) + f(8, v6("fd7a:115c:a1e0::", 48)) + f(9, b"home"))
netmap = f(1, struct.pack(">Q", len(peers) + 1)) + f(2, b"home.internal")
for i, p in enumerate(peers):
    name, a4, a6 = p.split(",")
    inner = (f(1, struct.pack(">I", i + 2)) + f(2, name.encode()) + f(3, bytes(32)) + f(4, v4(a4, 32)) + f(5, v6(a6, 128)) +
             f(12, b"\x01"))
    netmap += f(3, inner)
for n, b in (("welcome", welcome), ("netmap", netmap)):
    open(os.path.join(d, n + ".tmp"), "wb").write(b)
    os.replace(os.path.join(d, n + ".tmp"), os.path.join(d, n))
PY
}

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local,mesh --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
# The state directory is where the resolver keeps its own; the mesh's is beside it, followed as it changes.
rdir=""
for _ in $(seq 1 50); do rdir=$(find "$HOME" -type d -path '*/dns/rs.resolver' 2>/dev/null | head -1); [ -n "$rdir" ] && break; sleep 0.1; done
[ -n "$rdir" ] || { echo "  FATAL: no resolver directory"; exit 2; }
state=${rdir%/dns/rs.resolver}
mesh_state "$state/mesh/home" "nas,100.64.0.3,fd7a:115c:a1e0::3" "laptop,100.64.0.4,fd7a:115c:a1e0::4"
sleep 2

q() { local from=$1; shift; dig +tries=1 +time=4 -b "$from" @127.0.0.1 "$@" +short 2>/dev/null | tail -1; }
rc() { local from=$1; shift; dig +tries=1 +time=4 -b "$from" @127.0.0.1 "$@" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }

# ── admit ───────────────────────────────────────────────────────────────────
expect "a client in the mesh's prefix is answered" "$(q 100.64.0.9 www.example.lab A)" "198.18.0.1"
expect "one outside it is refused" "$(rc 10.250.0.77 www.example.lab A)" "REFUSED"

# ── names ───────────────────────────────────────────────────────────────────
expect "a member's name: its address" "$(q 100.64.0.9 nas.home.internal A)" "100.64.0.3"
expect "and its IPv6 one" "$(q 100.64.0.9 nas.home.internal AAAA)" "fd7a:115c:a1e0::3"
expect "with a TTL of 600" "$(dig +tries=1 +time=4 -b 100.64.0.9 @127.0.0.1 laptop.home.internal A +noall +answer 2>/dev/null | awk '{print $2}')" "600"
expect "the node's own name" "$(q 100.64.0.9 lan-node.home.internal A)" "100.64.0.1"
expect "a name no member has: NXDOMAIN" "$(rc 100.64.0.9 nope.home.internal A)" "NXDOMAIN"
expect "another type: NODATA" "$(rc 100.64.0.9 nas.home.internal TXT)" "NOERROR"
expect "and nothing in it" "$(q 100.64.0.9 nas.home.internal TXT)" ""

# ── follow ──────────────────────────────────────────────────────────────────
mesh_state "$state/mesh/home" "nas,100.64.0.3,fd7a:115c:a1e0::3" "laptop,100.64.0.4,fd7a:115c:a1e0::4" \
    "printer,100.64.0.5,fd7a:115c:a1e0::5"
got=""
for _ in $(seq 1 20); do got=$(q 100.64.0.9 printer.home.internal A); [ "$got" = 100.64.0.5 ] && break; sleep 0.5; done
expect "a member added is answered without a restart" "$got" "100.64.0.5"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
