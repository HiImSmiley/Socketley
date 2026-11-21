#!/usr/bin/env bash
# Integration test: a resolver's DoH listener takes as many connections as its entrance opens, past 256.
#
# The entrance relays each HTTP/2 stream to the --doh listener as an HTTP/1.1 request, one under way a connection, and
# keeps idle ones pooled: 128 HTTP/2 clients with eight streams each took it past 256 backend connections. The listener
# took 256 and accepted every one after it only to close it at once; the entrance waited on those for ever, and DoH
# stopped answering anyone (seen under dnsperf -m doh on the jetson: 446 answers, then none).
#
#   held     400 connections to the --doh port at once, each asking localhost A (answered by the resolver itself,
#            RFC 6761), are each answered 200
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_doh_conns
P=$((SL_PORT_BASE+1770))
D=$((SL_PORT_BASE+1771))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
trap '"$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1; daemon_stop' EXIT

echo "=== Integration: the DoH listener takes every connection the entrance opens ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
[ "$(ulimit -n)" -ge 2048 ] || ulimit -n 2048 2>/dev/null || {
    echo "  SKIP: 400 connections need more descriptors than ulimit -n $(ulimit -n) allows"
    echo "  Results: 0/0 passed (0 failed)"; exit 0; }
unset SOCKETLEY_CONFIG
export SOCKETLEY_DNS_TRUST_ANCHOR=none
daemon_start "$BIN"
"$BIN" create dns rs -p "$P" --bind 127.0.0.1 --recursion local --doh "$D" --proxy none -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$D " && break; sleep 0.1; done
ss -ltn 2>/dev/null | grep -q "127.0.0.1:$D " || { echo "  FATAL: no DoH listener on $D"; exit 2; }

# 400 connections opened and held, then one GET on each, then every answer read: "<200s> <other> <closed>".
r=$(python3 - "$D" <<'PY'
import base64, socket, struct, sys
port = int(sys.argv[1])
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
path = "/dns-query?dns=" + base64.urlsafe_b64encode(q).rstrip(b"=").decode()
socks = []
for _ in range(400):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    socks.append(s)
ok = other = closed = 0
for s in socks:
    try:
        s.sendall(("GET %s HTTP/1.1\r\nHost: doh\r\nAccept: application/dns-message\r\n\r\n" % path).encode())
    except OSError:
        pass
for s in socks:
    try:
        head = s.recv(4096)
    except OSError:
        head = b""
    if not head:
        closed += 1
    elif head.startswith(b"HTTP/1.1 200"):
        ok += 1
    else:
        other += 1
print(ok, other, closed)
PY
)
expect "400 connections at once, each answered 200" "$r" "400 0 0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
