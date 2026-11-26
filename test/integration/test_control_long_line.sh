#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and state directory
# Integration test: a long command line on the control socket costs its length, not its length squared.
#
# A command sent as a line (up to 16 MiB) arrives in many reads, and after each the daemon looked for the line's end
# from the line's first byte: 16 MiB in 4 KiB reads was 32 GiB searched, on the one thread every command and every
# health tick waits for. Now the search goes on where it stopped and a read takes 64 KiB.
#
#   answered   a 15 MiB line is answered, and a command after it on the same connection
#   linear     the daemon's CPU time for 90 MiB sent as six lines is no more than twice that for the same bytes as
#              sixty: the same work a byte, where searching every line from its start made the six cost three times
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a long line on the control socket is searched once ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate control_long_line
trap 'daemon_stop' EXIT
daemon_start "$BIN"

out=$(python3 - "$SOCKETLEY_SOCKET" "$SOCKETLEY_DPID" 2>&1 <<'PY'
import socket, sys, threading, time
path, pid = sys.argv[1], sys.argv[2]
def cpu():
    """The daemon's user and system time so far, in clock ticks."""
    f = open("/proc/%s/stat" % pid).read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])
def lines(count, size):
    """`count` commands nobody knows, of `size` bytes each, their answers read as they come; whether the connection
    was answered and a command after them is too."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    got = [0, time.monotonic(), False]
    def read():
        while True:
            d = s.recv(1 << 20)
            if not d:
                got[2] = True
                return
            got[0] += len(d); got[1] = time.monotonic()
    threading.Thread(target=read, daemon=True).start()
    def quiet():
        while time.monotonic() - got[1] < 0.5 and not got[2]:
            time.sleep(0.05)
        return got[0]
    body = b"show " + b"x" * size + b"\n"
    for _ in range(count):
        s.sendall(body)
    time.sleep(0.2)
    before = quiet()
    s.sendall(b"ls\n")
    time.sleep(0.2)
    after = quiet()
    return before > 0 and after > before and not got[2]
lines(1, 1 << 20)                                   # the first allocations are neither's
a = cpu(); many = lines(60, 3 * 512 * 1024); b = cpu(); few = lines(6, 15 * 1024 * 1024); c = cpu()
print("answered" if many and few else "silent", b - a, c - b)
PY
)
set -- $out
if [ "${1:-}" = answered ]; then ok "a 15 MiB line is answered, and a command after it"; else bad "a 15 MiB line is answered, and a command after it" "$out"; fi
if [ "${3:-999999}" -le $(( 2 * ${2:-0} + 5 )) ]; then
    ok "90 MiB as six lines cost the daemon ${3:-?} ticks, as sixty ${2:-?}"
else
    bad "the same bytes in six lines cost the daemon no more than twice what they cost in sixty" "six lines ${3:-?} ticks, sixty ${2:-?}"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
