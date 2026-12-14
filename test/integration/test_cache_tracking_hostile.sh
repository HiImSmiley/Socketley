#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: CLIENT TRACKING used against the cache and against its other clients.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# `CLIENT TRACKING on REDIRECT <id>` counted the id's digits into an int64 with no bound: 2^63 + 2^31 wrapped to a
# negative number, passed `id >= MAX_FDS` and indexed the connection table 16 GiB before its start (the worker
# gone); 2^63 + 8192 indexed just past it and was kept as a target.  An invalidation went to a RESP2 target whether
# or not it had subscribed, so any client could put a `message` array into another client's replies, and to
# whoever next got the target's descriptor.  A tracker that stopped reading was queued for without the bound
# publish holds a subscriber to.  And a key nobody wrote kept one reader entry a connection that ever read it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a REDIRECT id past any descriptor taken: the worker gone or the id kept
#   * a RESP2 target that did not subscribe told: its GET answered with the invalidation
#   * a target that did subscribe NOT told (the control: the redirect still works)
#   * the next owner of a closed target's descriptor told, or the tracker not saying broken_redirect
#   * a tracker that does not read held for ever: it is still connected after megabytes of invalidations
#   * the reader list of a key growing with every connection: a tracked GET of it slower than of a fresh key
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_tr_hostile
P=$((SL_PORT_BASE+1956))
trap daemon_stop EXIT

echo "=== Integration: CLIENT TRACKING used against the cache ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" --write-buffer 1M -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done
PID0=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p')

cat > "$SOCKETLEY_TMPD/tr.py" <<'PY'
import socket, sys, time
PORT = int(sys.argv[1])
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self, rcvbuf=None):
        self.s = socket.socket()
        if rcvbuf: self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.s.settimeout(5)
        self.s.connect(("127.0.0.1", PORT))
        self.buf = b""
    def more(self):
        got = self.s.recv(65536)
        if not got: raise EOFError
        self.buf += got
    def line(self):
        while b"\r\n" not in self.buf: self.more()
        l, self.buf = self.buf.split(b"\r\n", 1)
        return l
    def read(self):
        line = self.line()
        t, rest = line[:1], line[1:]
        if t == b"+": return rest.decode()
        if t == b"-": return "ERR " + rest.decode()
        if t == b":": return int(rest)
        if t == b"_": return None
        if t == b"$":
            n = int(rest)
            if n < 0: return None
            while len(self.buf) < n + 2: self.more()
            v, self.buf = self.buf[:n], self.buf[n + 2:]
            return v.decode("latin-1")
        if t in (b"*", b">", b"~"):
            return [self.read() for _ in range(int(rest))]
        if t == b"%":
            return [self.read() for _ in range(2 * int(rest))]
        return "?" + line.decode("latin-1")
    def cmd(self, *a):
        self.s.sendall(enc(*a)); return self.read()
    # The next thing that comes within `wait`, or that nothing did.
    def quiet(self, wait=0.5):
        self.s.settimeout(wait)
        try: return self.read()
        except (socket.timeout, TimeoutError): return "nothing"
        except (EOFError, OSError): return "CLOSED"
        finally: self.s.settimeout(5)
def safe(f):
    try: return f()
    except EOFError: return "CLOSED"
    except (socket.timeout, TimeoutError): return "TIMEOUT"
    except OSError as e: return "CLOSED " + type(e).__name__

# The id as a number past every descriptor.
for label, rid in (("far before the table", 2**63 + 2**31), ("just past the table", 2**63 + 8192), ("eight thousand", 8192), ("minus one", -1)):
    c = safe(Conn)
    print("redirect %s | %s" % (label, safe(lambda: c.cmd("CLIENT", "TRACKING", "on", "REDIRECT", rid)) if not isinstance(c, str) else c))
    print("after it %s | %s" % (label, safe(lambda: Conn().cmd("PING"))))

# A RESP2 client that reads replies is a redirect target of someone it never heard of.
a, b, w = Conn(), Conn(), Conn()
bid = b.cmd("CLIENT", "ID")
print("redirect to a stranger |", a.cmd("CLIENT", "TRACKING", "on", "BCAST", "REDIRECT", bid))
w.cmd("SET", "x", "1")
print("the stranger's GET |", b.cmd("GET", "x"), b.quiet(0.3))
# One that subscribed is told, as Redis tells it.
print("subscribe |", b.cmd("SUBSCRIBE", "__redis__:invalidate"))
w.cmd("SET", "y", "1")
print("the subscriber is told |", b.quiet(2))
# The target ends; whoever gets its descriptor next is told nothing, and the tracker knows.
b.s.close(); time.sleep(0.3)
d = None
for _ in range(20):
    d = Conn()
    if d.cmd("CLIENT", "ID") == bid: break
    d.s.close(); d = None; time.sleep(0.05)
print("the descriptor is reissued |", d is not None)
if d is not None:
    d.cmd("SUBSCRIBE", "other")
    w.cmd("SET", "z", "1")
    print("its next owner is told |", d.quiet(0.5))
info = a.cmd("CLIENT", "TRACKINGINFO")
print("the tracker's flags |", info[1] if isinstance(info, list) else info)

# A tracker that never reads: megabytes of invalidations, the bound a megabyte.
t = Conn(rcvbuf=4096)
t.cmd("HELLO", "3")
print("tracker |", t.cmd("CLIENT", "TRACKING", "on", "BCAST"))
tid = t.cmd("CLIENT", "ID")
key = "k" * 60000
for i in range(600):
    w.s.sendall(enc("SET", key + str(i), "v"))
for i in range(600):
    w.read()
time.sleep(0.5)
ids = [l.split(" ")[0] for l in w.cmd("CLIENT", "LIST").split("\n") if l]
print("the silent tracker is dropped |", ("id=%d" % tid) not in ids)

# A key read by many connections, each gone again, and never written.
h = Conn()
h.cmd("HELLO", "3"); h.cmd("CLIENT", "TRACKING", "on")
for i in range(30000):
    c = socket.create_connection(("127.0.0.1", PORT))
    c.sendall(enc("HELLO", "3") + enc("CLIENT", "TRACKING", "on") + enc("GET", "hot"))
    got = b""
    while got.count(b"\r\n") < 16 and not got.endswith(b"_\r\n"):
        more = c.recv(65536)
        if not more: break
        got += more
    c.close()
def timed(key, n=20000):
    block = enc("GET", key) * n
    t0 = time.perf_counter()
    h.s.sendall(block)
    for _ in range(n): h.read()
    return time.perf_counter() - t0
timed("cold", 2000)
cold, hot = min(timed("cold"), timed("cold")), min(timed("hot"), timed("hot"))
print("hot against cold | %.2f (%.0f ms, %.0f ms)" % (hot / cold, hot * 1000, cold * 1000))
print("readers are bounded |", hot < 2.5 * cold)
PY
out=$(python3 "$SOCKETLEY_TMPD/tr.py" "$P" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
range="ERR ERR value is not an integer or out of range"
same "REDIRECT 2^63 + 2^31 is refused" "$(line 'redirect far before the table')" "$range"
same "and the cache answers after it" "$(line 'after it far before the table')" "PONG"
same "REDIRECT 2^63 + 8192 is refused" "$(line 'redirect just past the table')" "$range"
same "and the cache answers after it" "$(line 'after it just past the table')" "PONG"
# An integer naming no client, as Redis 8.12 answers it.
same "REDIRECT 8192, the first id past the table, is refused" "$(line 'redirect eight thousand')" \
     "ERR ERR The client ID you want redirect to does not exist"
same "REDIRECT -1 is refused" "$(line 'redirect minus one')" "$range"
same "a redirect to a client that exists is taken" "$(line 'redirect to a stranger')" "OK"
same "a RESP2 target that never subscribed reads its own reply and nothing else" "$(line "the stranger's GET")" "1 nothing"
same "a target subscribes" "$(line 'subscribe')" "['subscribe', '__redis__:invalidate', 1]"
same "and is told what changed" "$(line 'the subscriber is told')" "['message', '__redis__:invalidate', ['y']]"
same "the closed target's descriptor goes to the next connection" "$(line 'the descriptor is reissued')" "True"
same "which is told nothing" "$(line 'its next owner is told')" "nothing"
same "and the tracker says its redirect is broken" "$(line "the tracker's flags")" "['on', 'bcast', 'broken_redirect']"
same "a RESP3 tracker is made" "$(line 'tracker')" "OK"
same "a tracker that reads nothing is dropped at the write buffer's bound" "$(line 'the silent tracker is dropped')" "True"
same "a key read by 30 000 connections that are gone is read as fast as any ($(line 'hot against cold'))" "$(line 'readers are bounded')" "True"
PID1=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p')
[ -n "$PID0" ] && same "the worker was never restarted" "$PID1" "$PID0" || bad "the worker's pid is read" "none"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || { echo "$out" | tail -5; exit 1; }
