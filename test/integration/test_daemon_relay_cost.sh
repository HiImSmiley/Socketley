#!/usr/bin/env bash
# suite: quiet -- it compares the CPU time of two processes
# Integration test: what the daemon spends on a worker's frames.
#
# A server's script sends every client line on to another runtime (socketley.send), which is a frame to the daemon
# each. The daemon read its worker's socket empty and then cut each frame off the front of what it had read, moving the
# rest every time: with a socket's worth of small frames it spent more CPU on carrying them than the worker spent on
# reading the lines and running the script. Compared against the worker's own CPU for the same lines, so the bound
# holds on a slow machine as on a fast one.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_create.sh"

P_SRC=$((SL_PORT_BASE+787))
P_DST=$((SL_PORT_BASE+788))

PASS=0; FAIL=0; TOTAL=0
pass() { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
fail() {
    TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1))
    echo "  FAIL [$1]: $2"
    local line
    for line in "${@:3}"; do echo "        $line"; done
}

cleanup() {
    "$BIN" stop   rc_src rc_dst 2>/dev/null || true
    "$BIN" remove rc_src rc_dst 2>/dev/null || true
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: what the daemon spends on a worker's frames ==="

daemon_isolate relaycost
daemon_start "$BIN"

cat > "$SOCKETLEY_TMPD/src.lua" <<'LUAEOF'
function on_client_message(id, msg) socketley.send("rc_dst", msg) end
LUAEOF
create_ok "destination created" "$BIN" create server rc_dst -p "$P_DST" -s
create_ok "source created" "$BIN" create server rc_src -p "$P_SRC" --lua "$SOCKETLEY_TMPD/src.lua" -s

WPID=$("$BIN" stats rc_src 2>/dev/null | awk -F: '/^pid:/ {print $2}')
ticks() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null; }
if [ -n "${WPID:-}" ] && [ "$WPID" != "$SOCKETLEY_DPID" ] && [ -n "$(ticks "$WPID")" ]; then pass; else
    fail "control: the source runs in a worker of its own" "worker pid '${WPID:-}', daemon pid '$SOCKETLEY_DPID'"
fi

W0=$(ticks "$WPID"); D0=$(ticks "$SOCKETLEY_DPID")
# Eight million lines to the source, and a client of the destination counting what the daemon carried there.
DELIVERED=$(python3 - "$P_SRC" "$P_DST" 8000000 <<'PY'
import socket, sys, threading, time
p_src, p_dst, n = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
sub = socket.create_connection(("127.0.0.1", p_dst), timeout=5)
sub.settimeout(1.5)
got = [0]
def reader():
    while True:
        try:
            b = sub.recv(1 << 20)
        except socket.timeout:
            return
        if not b:
            return
        got[0] += b.count(b"\n")
t = threading.Thread(target=reader)
t.start()
time.sleep(0.3)
s = socket.create_connection(("127.0.0.1", p_src), timeout=5)
s.settimeout(30)
blob = b"0123456789abcdefghi\n" * 10000
for _ in range(n // 10000):
    s.sendall(blob)
t.join()
print(got[0])
PY
)
W1=$(ticks "$WPID"); D1=$(ticks "$SOCKETLEY_DPID")
WORKER=$((W1 - W0)); DAEMON=$((D1 - D0))

if [ "${DELIVERED:-0}" -gt 1000 ]; then pass; else
    fail "control: the lines reach the destination's client through the daemon" "delivered '${DELIVERED:-}'"
fi
if [ "$WORKER" -ge 20 ]; then pass; else
    fail "control: the worker worked long enough to compare against" "worker CPU $WORKER ticks, wanted 20 or more"
fi
# Measured on the desktop VM, ten passes each: 64-115 % before, 17-27 % after.
if [ "$((DAEMON * 100))" -lt "$((WORKER * 45))" ]; then pass; else
    fail "the daemon spends less than 45 % of the worker's CPU on carrying its frames" \
         "daemon $DAEMON ticks, worker $WORKER ticks ($((DAEMON * 100 / (WORKER + 1))) %), $DELIVERED lines delivered" \
         "the daemon moved what it had read once for every frame in it"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
