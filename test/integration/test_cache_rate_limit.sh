#!/usr/bin/env bash
# Integration test: a cache's --rate-limit answers what a connection sends past its allowance with "rate limited",
# over the text protocol and over RESP alike, and gives the allowance back as time passes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a limit not applied at all: twenty commands at once all answered
#   * a bucket that starts empty, or larger than one second of the rate: other than three of twenty answered
#   * a bucket that never fills again: the command after a rest refused
#   * the RESP path, which has a check of its own, not limiting or not saying so the way Redis clients read
#   * a second connection charged for the first's commands: its own allowance taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

daemon_isolate cacheratelimit
PORT=$((SL_PORT_BASE+1760))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a cache's rate limit ==="
daemon_start "$BIN"
"$BIN" create cache rl -p "$PORT" --rate-limit 3 -s >/dev/null 2>&1
for _ in $(seq 1 60); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.2; done

out=$(python3 - "$PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])

def drain(s, want, timeout=2.0):
    s.settimeout(0.3)
    buf, end = b"", time.time() + timeout
    while buf.count(b"\n") < want and time.time() < end:
        try:
            got = s.recv(65536)
        except socket.timeout:
            continue
        if not got:
            break
        buf += got
    return buf.decode("latin1").splitlines()

# Text: twenty at once, a rest of 1.5 s, one more.
t = socket.create_connection(("127.0.0.1", port), 5)
t.sendall(b"get k\n" * 20)
lines = drain(t, 20)
limited = sum("rate limited" in l for l in lines)
time.sleep(1.5)
t.sendall(b"get k\n")
after = drain(t, 1)
# RESP on a second connection: ten PINGs at once.
r = socket.create_connection(("127.0.0.1", port), 5)
r.sendall(b"*1\r\n$4\r\nPING\r\n" * 10)
rl = drain(r, 10)
pong = sum(l == "+PONG" for l in rl)
rlimited = sum(l.startswith("-") and "rate limited" in l for l in rl)
print(len(lines), limited, int(any("rate limited" in l for l in after)), pong, rlimited)
PY
)
read -r n limited after pong rlimited <<<"$out"
expect "every text command is answered" "$n" 20
expect "past the bucket of three, seventeen are refused" "$limited" 17
expect "after a rest the allowance is back" "$after" 0
expect "over RESP three are answered" "$pong" 3
expect "and the rest refused as an error a Redis client reads" "$rlimited" 7

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
