#!/usr/bin/env bash
# Integration test: a resolver keeps a thousand TCP clients at once by default.
#
# DNS over TCP and DoT share one table of connections a shard. When it held 256, the 257th connection closed the
# quietest to make room, so a thousand clients that each keep a connection -- the stubs of a network's phones over DoT
# -- closed one another in turn and were almost never answered. Here 1,000 connections are opened and held, then each
# asks one question on its own connection, twice, and every answer must come back on it.
#
#   held      1,000 connections opened before any asks, none of them closed by the resolver
#   answered  each asks localhost A on its connection, twice, and is answered both times
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

echo "=== Integration: a resolver keeps a thousand TCP clients ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
ulimit -n 4096 2>/dev/null
[ "$(ulimit -n)" -ge 2600 ] || { echo "  SKIP: a descriptor limit of $(ulimit -n) holds no thousand connections each side"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate tcp_many_connections
P=$((SL_PORT_BASE + 1995))
unset SOCKETLEY_CONFIG
export SOCKETLEY_DNS_TRUST_ANCHOR=none
trap '"$BIN" stop home >/dev/null 2>&1; "$BIN" remove home >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create dns home -p "$P" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
for _ in $(seq 1 100); do python3 -c "import socket; socket.create_connection(('127.0.0.1', $P), 0.2).close()" 2>/dev/null && break; sleep 0.1; done

r=$(python3 - "$P" <<'PY'
import select, socket, struct, sys, time
port, n = int(sys.argv[1]), 1000
q = lambda i: struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
conns = []
for i in range(n):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    conns.append(s)
time.sleep(1)
# A connection the resolver closed reads its end at once.
r, _, _ = select.select(conns, [], [], 0.2)
closed = sum(1 for s in r if s.recv(1, socket.MSG_PEEK) == b"")
answered = 0
for rnd in range(2):
    for i, s in enumerate(conns):
        m = q(i)
        try:
            s.sendall(struct.pack("!H", len(m)) + m)
        except OSError:
            pass
    for i, s in enumerate(conns):
        try:
            s.settimeout(5)
            hdr = b""
            while len(hdr) < 2:
                d = s.recv(2 - len(hdr))
                if not d: raise OSError
                hdr += d
            ln = struct.unpack("!H", hdr)[0]
            body = b""
            while len(body) < ln:
                d = s.recv(ln - len(body))
                if not d: raise OSError
                body += d
            if struct.unpack("!H", body[:2])[0] == i and (body[3] & 15) == 0:
                answered += 1
        except OSError:
            pass
print(closed, answered)
PY
)
expect "1,000 connections held, none closed by the resolver" "${r%% *}" 0
expect "each asked twice on its own connection and answered both times" "${r##* }" 2000

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
