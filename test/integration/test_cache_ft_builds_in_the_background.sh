#!/usr/bin/env bash
# suite: quiet -- it times a second client's PING while an index is built, which a loaded machine stretches
# Integration test: a large FT.* index is built behind the answers, not in front of them.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# The first FT.* command on an index read every hash under its prefixes, built the whole index and merged it before it
# answered -- on the loop, so every other client of the cache waited as long: a second and a half for 200,000 small
# hashes.  The same after FLUSHALL, FT.SYNUPDATE and FT.ALTER, any of which a client may send.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a build on the loop: a second client's PING, sent every two milliseconds and timed from when it was due, waits
#     as long as the build takes (its 99th percentile and its worst)
#   * FT.CREATE or the first search not answering until the index is whole
#   * FT.INFO not saying `indexing 1` with a `percent_indexed` below 1 meanwhile, or never saying 0 and 1 at the end
#   * a build that loses documents, or one that misses the hashes written and deleted while it runs
#   * the rebuild FT.SYNUPDATE asks for holding the loop, or not taking the synonyms up
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft_bg
P=$((SL_PORT_BASE+1964))
trap daemon_stop EXIT

echo "=== Integration: a large FT.* index is built in the background ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done

cat > "$SOCKETLEY_TMPD/bg.py" <<'PY'
import socket, sys, time
PORT = int(sys.argv[1]); N = 150000
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=60)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.f = self.s.makefile("rb")
    def read(self):
        line = self.f.readline()
        t, rest = line[:1], line[1:-2]
        if t == b"+": return rest.decode()
        if t == b"-": return "ERR " + rest.decode()
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            return None if n < 0 else self.f.read(n + 2)[:-2].decode()
        if t == b"*":
            return [self.read() for _ in range(int(rest))]
    def cmd(self, *a):
        self.s.sendall(enc(*a)); return self.read()
c = Conn()
for at in range(0, N, 10000):
    c.s.sendall(b"".join(enc("HSET", "doc:%d" % i, "t", "filler word%d other%d text" % (i % 997, i % 13), "n", i) for i in range(at, at + 10000)))
    for _ in range(10000): c.read()

# The second client, a process of its own so nothing this one does delays it: a PING every two milliseconds, each
# timed from the moment it was due, until its input ends; then the 99th percentile, the worst and how many.
PINGER = r"""
import socket, sys, time, select
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=60)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
lat = []; due = time.perf_counter()
while not select.select([sys.stdin], [], [], 0)[0]:
    now = time.perf_counter()
    if now < due: time.sleep(due - now)
    s.sendall(b"*1\r\n$4\r\nPING\r\n")
    got = b""
    while not got.endswith(b"\r\n"): got += s.recv(64)
    lat.append(time.perf_counter() - due)
    due += 0.002
lat.sort()
print("%.1f %.1f %d" % (lat[int(len(lat) * 0.99)] * 1000, lat[-1] * 1000, len(lat)))
"""
import subprocess
class Pinger:
    def start(self):
        self.p = subprocess.Popen([sys.executable, "-c", PINGER, str(PORT)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def end(self):
        out, _ = self.p.communicate("stop\n", timeout=30)
        p99, worst, n = out.split()
        return float(p99), float(worst), int(n)
def info(c):
    r = c.cmd("FT.INFO", "i")
    d = dict(zip(r[::2], r[1::2])) if isinstance(r, list) else {}
    return d.get("indexing"), d.get("percent_indexed"), d.get("num_docs")
def wait_built(c, seen):
    # Five minutes, not thirty seconds: a Sanitize build beside 28 other files indexes 150000 hashes far slower.
    end = time.monotonic() + 300
    while time.monotonic() < end:
        ing, part, docs = info(c)
        if ing == 1 and part is not None and 0 <= float(part) < 1: seen.append(float(part))
        if ing == 0: return part, docs
        time.sleep(0.01)
    return "never", None

p = Pinger(); p.start(); time.sleep(0.2)
t0 = time.perf_counter()
made = c.cmd("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "t", "TEXT", "n", "NUMERIC")
first = c.cmd("FT.SEARCH", "i", "filler", "LIMIT", "0", "0")
answered = (time.perf_counter() - t0) * 1000
# Writes while it builds: 500 new hashes, 500 deleted, 500 rewritten without the word.
c.s.sendall(b"".join(enc("HSET", "doc:new%d" % i, "t", "filler late") for i in range(500)) +
            b"".join(enc("DEL", "doc:%d" % i) for i in range(500)) +
            b"".join(enc("HSET", "doc:%d" % i, "t", "rewritten") for i in range(500, 1000)))
for _ in range(1500): c.read()
seen = []
part, docs = wait_built(c, seen)
built = (time.perf_counter() - t0) * 1000
p99, worst, n = p.end()
print("create | %s, answered with its first search in under 200 ms: %s" % (made, answered < 200))
print("times | FT.CREATE and a search answered in %.0f ms, built in %.0f ms; %d PINGs, p99 %.1f ms, worst %.1f ms" % (answered, built, n, p99, worst))
print("ping p99 | %s" % (p99 < 25))
print("ping worst | %s" % (worst < 150))
print("indexing seen | %s" % (len(seen) > 0))
print("at the end | %s %s" % (part, docs))
print("whole | %s %s %s" % (c.cmd("FT.SEARCH", "i", "filler", "LIMIT", "0", "0"), c.cmd("FT.SEARCH", "i", "late", "LIMIT", "0", "0"), c.cmd("FT.SEARCH", "i", "rewritten", "LIMIT", "0", "0")))

# The same index read again whole: FT.SYNUPDATE, with the PINGs going.
p = Pinger(); p.start(); time.sleep(0.2)
syn = c.cmd("FT.SYNUPDATE", "i", "g1", "late", "tardy")
seen = []
part, docs = wait_built(c, seen)
p99, worst, n = p.end()
print("synupdate | %s %s %s" % (syn, part, docs))
print("synupdate times | %d PINGs, p99 %.1f ms, worst %.1f ms" % (n, p99, worst))
print("synupdate ping | %s" % (p99 < 25 and worst < 150))
print("synonym | %s" % c.cmd("FT.SEARCH", "i", "tardy", "LIMIT", "0", "0"))
PY
out=$(python3 "$SOCKETLEY_TMPD/bg.py" "$P" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
same "FT.CREATE and the first search answer before the index is whole" "$(line 'create')" "OK, answered with its first search in under 200 ms: True"
same "a second client's PING is answered meanwhile: p99 under 25 ms ($(line 'times'))" "$(line 'ping p99')" "True"
same "and none waits 150 ms" "$(line 'ping worst')" "True"
same "FT.INFO says indexing 1 with a percent_indexed below 1 meanwhile" "$(line 'indexing seen')" "True"
same "and indexing 0, percent_indexed 1 and every document at the end" "$(line 'at the end')" "1 150000"
same "the index is whole, with what was written, deleted and rewritten while it was built" "$(line 'whole')" "[149500] [500] [500]"
same "FT.SYNUPDATE has it read again, whole at the end" "$(line 'synupdate')" "OK 1 150000"
same "with the PINGs answered as before ($(line 'synupdate times'))" "$(line 'synupdate ping')" "True"
same "and the synonym found" "$(line 'synonym')" "[500]"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || { echo "$out" | tail -12; exit 1; }
