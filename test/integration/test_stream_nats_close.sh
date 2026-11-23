#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# NATS errors that end a connection (--nats, B.101), spoken raw, since a client library hides what is answered and
# reconnects: a wrong password and a PUB past max_payload are told -ERR and the connection is closed; a good sign-in
# stays open. The core protocol and JetStream are stream-h2's test_stream_nats.sh.
#
# What each part would catch:
#   * a wrong password or an oversized PUB answered -ERR and the connection left open (keeps_open true again)
#   * a good connection closed with them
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

echo "=== Integration: NATS errors that close the connection ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamnatsclose
T=$SOCKETLEY_TMPD
PK=$((SL_PORT_BASE + 1681))
PN=$((SL_PORT_BASE + 1682))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops natsopskey0123456789abcd admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream ev -p "$PK" --nats "$PN" --shards 1 --keys "$T/keys" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "a stream with --nats is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$PK" "$PN"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done

# ── errors that close (B.101), raw ──────────────────────────────────────────
tally_to_end < <(timeout 60 python3 -u - "$PN" 2>&1 <<'PY'
import socket, sys, time
port = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]), flush=True)
def session(lines):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    data = s.recv(4096)                       # INFO
    for l in lines:
        s.sendall(l)
    got = b""
    closed = False
    deadline = time.time() + 4
    while time.time() < deadline:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            closed = True
            break
        got += b
    s.close()
    return data, got, closed
info, got, closed = session([b'CONNECT {"user":"ops","pass":"wrong","verbose":false}\r\n', b"PING\r\n"])
check("INFO is sent first", info.startswith(b"INFO "), info[:60])
check("a wrong password is told -ERR", b"-ERR" in got and b"Authorization" in got, got[:120])
check("and its connection is closed", closed, got[:120])
big = b"x" * (2 << 20)
_, got, closed = session([b'CONNECT {"user":"ops","pass":"natsopskey0123456789abcd","verbose":false}\r\n',
                          b"PUB big %d\r\n" % len(big), big, b"\r\n"])
check("a PUB past max_payload is told -ERR", b"-ERR" in got and b"Payload" in got, got[:120])
check("and its connection is closed", closed, got[:120])
_, got, closed = session([b'CONNECT {"user":"ops","pass":"natsopskey0123456789abcd","verbose":false}\r\n', b"PING\r\n"])
check("a good sign-in stays open and answers PONG", b"PONG" in got and not closed, (got[:120], closed))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
