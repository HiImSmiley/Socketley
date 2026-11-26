#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a large value sent from the store to a HELLO 3 or tracking connection arrives as it was stored.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# A GET of 64 KiB or more is written to the socket from the store.  When the socket did not take all of it, the
# connection's reply buffer was left holding the unsent rest of the VALUE -- and the RESP3 step that follows every
# command of a HELLO 3 connection read that rest as a RESP2 reply to convert.  A rest that looks like RESP2 (`$-1`
# lines, a stored capture) was rewritten: the bulk came out shorter than its own length says, and the client read
# the following replies as value bytes.  The tracking step read a rest beginning with `-` as a refused command and
# did not note the read, so that client was never told when the key changed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the rest of a large value converted: its bytes differ from what was SET, or the PING behind it never comes
#   * a tracked read of a large value whose rest begins with `-` not noted: no invalidation when it is written
#   * the path not taken at all: a partial send is forced (a small receive buffer, read late), and a small value
#     on the same connection is the control
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_bigget3
P=$((SL_PORT_BASE+1961))
trap daemon_stop EXIT

echo "=== Integration: a large GET to a HELLO 3 connection ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done

cat > "$SOCKETLEY_TMPD/g.py" <<'PY'
import socket, sys, time
PORT = int(sys.argv[1])
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
def conn(small=True):
    s = socket.socket()
    if small: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    s.settimeout(4)
    s.connect(("127.0.0.1", PORT))
    return s
def line(f):
    return f.readline()
def one(f):   # a reply, as bytes of what matters
    l = line(f)
    if l[:1] == b"$":
        n = int(l[1:-2])
        return b"" if n < 0 else f.read(n + 2)[:-2]
    if l[:1] in (b"*", b">", b"%", b"~"):
        n = int(l[1:-2]) * (2 if l[:1] == b"%" else 1)
        return [one(f) for _ in range(n)]
    return l[:-2]
w = conn(False); wf = w.makefile("rb")
def wcmd(*a):
    w.sendall(enc(*a)); return one(wf)

# Values that read as RESP2 from wherever a partial send stops: every offset into the five-byte unit is tried, and
# each connection asks for 24 of them in one write and reads late, so the socket fills partway through one.
N = 24
same = 0; pongs = 0; tries = 0
for pad in range(5):
    # Ending in `$-1` with no line end, so the bulk's own closing CRLF completes the last unit of what is left.
    value = b"x" * pad + b"$-1\r\n" * 99999 + b"$-1"
    if wcmd("SET", "cap", value) != b"+OK": print("try %d | the value was not stored" % pad)
    s = conn(); f = s.makefile("rb")
    s.sendall(enc("HELLO", "3")); one(f)
    s.sendall(enc("GET", "cap") * N + enc("PING"))
    time.sleep(0.4)   # the cache meets a full socket before anything is read
    tries += 1
    try:
        same += all(one(f) == value for _ in range(N))
        pongs += one(f) == b"+PONG"
    except Exception as e:
        print("try %d | %s" % (pad, type(e).__name__))
    s.close()
print("large values whole | %d of %d" % (same, tries))
print("the PING behind each | %d of %d" % (pongs, tries))

# Tracked reads of values whose every byte is `-`, 24 keys in one write so one of them is sent in part.
for i in range(N): wcmd("SET", "dashes%d" % i, b"-" * 500000)
wcmd("SET", "small", "v")
t = conn(); tf = t.makefile("rb")
t.sendall(enc("HELLO", "3")); one(tf)
t.sendall(enc("CLIENT", "TRACKING", "on")); print("tracking |", one(tf).decode())
t.sendall(b"".join(enc("GET", "dashes%d" % i) for i in range(N)) + enc("GET", "small"))
time.sleep(0.4)
print("the reads |", sum(len(one(tf)) for _ in range(N)), one(tf).decode())
wcmd("SET", "small", "w")
for i in range(N): wcmd("SET", "dashes%d" % i, "gone")
t.settimeout(2)
told = set()
try:
    while len(told) < N + 1:
        x = one(tf)
        if isinstance(x, list) and x[0] == b"invalidate": told.add(x[1][0].decode())
except Exception:
    pass
print("told | %d of %d" % (len(told), N + 1))
PY
out=$(python3 "$SOCKETLEY_TMPD/g.py" "$P" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
same "24 values of half a megabyte of RESP2-looking bytes in one write arrive as they were stored, at every offset" "$(line 'large values whole')" "5 of 5"
same "and the reply behind each is read in its place" "$(line 'the PING behind each')" "5 of 5"
same "a HELLO 3 connection tracks" "$(line 'tracking')" "+OK"
same "24 large values of dashes and a small one are read" "$(line 'the reads')" "12000000 v"
same "and every one of the reads is told of when its key is written" "$(line 'told')" "25 of 25"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || { echo "$out" | tail -8; exit 1; }
