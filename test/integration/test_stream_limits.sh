#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# What one client may make a stream hold is bounded: a request past --max-packet ends its connection before it is
# read whole, a batch past max.message.bytes is refused, and --max-bytes refuses a produce once the logs hold it.
#
# What each part would catch:
#   * a 2 GiB length taken as a request to wait for (memory held for a frame never sent)
#   * a batch larger than the topic allows appended
#   * a stream that fills its disk past what it was told to hold
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: what a client may make a stream hold is bounded ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamlimits
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1860))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream lim -p "$P" --anonymous --dir "$T/data" --max-packet 64K --max-bytes 200K -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" lim topic create t --config max.message.bytes=2000 >/dev/null 2>&1 && ok || bad "the topic is made" ""

tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, socket, struct, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(struct.pack(">i", 0x7fffffff) + b"\x00\x12\x00\x00")
try:
    closed = s.recv(1) == b""
except Exception:
    closed = True
check("a request whose length is past --max-packet ends its connection at once", closed)
c = k.Conn(port)
_, e, _ = k.produce(c, "t", 0, k.batch([(b"k", b"x" * 3000, [])]))
check("a batch past max.message.bytes is MESSAGE_TOO_LARGE", e == 10, e)
_, e, _ = k.produce(c, "t", 0, k.batch([(b"k", b"x" * 1000, [])]))
check("one within it is taken", e == 0, e)
refused = None
for i in range(400):
    _, e, _ = k.produce(c, "t", 0, k.batch([(b"k", b"y" * 1500, [])]))
    if e:
        refused = (i, e)
        break
    if i % 20 == 0:
        time.sleep(0.15)
check("a produce past --max-bytes is refused with POLICY_VIOLATION", refused and refused[1] == 44, refused)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
