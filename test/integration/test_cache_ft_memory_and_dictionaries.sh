#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what the FT.* indexes hold counts against --maxmemory, and a dictionary's change is one record
# put at the end of the definitions file.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# An index is the search engine's, in memory beside the cache, and the store's count knew nothing of it: 20,000
# small hashes took a few megabytes of the limit and their index another fifteen that no limit saw, so any client
# that may write could have the worker hold several times its --maxmemory by sending FT.CREATE.  And every
# FT.DICTADD wrote the whole definitions file again, every dictionary and index in it, for one term.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the index not counted: used_memory the same before and after it is built
#   * a cache past its limit by its index still taking writes, or another FT.CREATE
#   * the count not given back when the index is dropped
#   * FT.DICTADD or FT.DICTDEL writing the file again (its inode changes) instead of adding a record to it
#   * a record lost over a restart, a deleted term back, or half a record at the file's end hiding the rest
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft_mem
P=$((SL_PORT_BASE+1965))
PD=$((SL_PORT_BASE+1966))
trap daemon_stop EXIT
wait_port() { for _ in $(seq 1 80); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: FT.* memory against --maxmemory, and a dictionary's record ==="
daemon_start "$BIN"
"$BIN" create cache m -p "$P" --maxmemory 14M -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create cache d -p "$PD" --persistent "$SOCKETLEY_TMPD/d.rdb" -s >/dev/null 2>&1 || bad "create persistent" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$P"; wait_port "$PD"

cat > "$SOCKETLEY_TMPD/lib.py" <<'PY'
import socket, sys, time
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=60)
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
    def used(self):
        for l in self.cmd("INFO").split("\r\n"):
            if l.startswith("used_memory:"): return int(l.split(":")[1])
    def built(self, name):
        for _ in range(2000):
            r = self.cmd("FT.INFO", name)
            if isinstance(r, list) and dict(zip(r[::2], r[1::2])).get("indexing") == 0: return True
            time.sleep(0.01)
        return False
PY

cat > "$SOCKETLEY_TMPD/mem.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); from lib import *
c = Conn(int(sys.argv[1]))
N = 20000
c.s.sendall(b"".join(enc("HSET", "doc:%d" % i, "t", "some words of text %d and more %d" % (i, i % 71), "n", i) for i in range(N)))
for _ in range(N): c.read()
before = c.used()
print("create |", c.cmd("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "t", "TEXT", "n", "NUMERIC"), c.built("i"))
after = c.used()
print("figures | %.1f MB before, %.1f MB with the index, the limit 14 MB" % (before / 1e6, after / 1e6))
print("counted |", after - before > 2_000_000)
print("past the limit |", after > 14 * 1024 * 1024)
print("a write |", c.cmd("SET", "more", "x" * 100))
print("another index |", c.cmd("FT.CREATE", "j", "ON", "HASH", "PREFIX", "1", "other:", "SCHEMA", "t", "TEXT"))
print("a search |", c.cmd("FT.SEARCH", "i", "words", "LIMIT", "0", "0"))
print("drop |", c.cmd("FT.DROPINDEX", "i"))
freed = c.used()
print("given back |", abs(freed - before) < 500_000, c.cmd("SET", "more", "x" * 100))
PY
out=$(python3 "$SOCKETLEY_TMPD/mem.py" "$P" "$SOCKETLEY_TMPD" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
oom="ERR OOM command not allowed when used memory > 'maxmemory'."
same "an index over 20,000 hashes is built" "$(line 'create')" "OK True"
same "what it holds is in used_memory ($(line 'figures'))" "$(line 'counted')" "True"
same "which is past the cache's limit" "$(line 'past the limit')" "True"
same "so a write is refused" "$(line 'a write')" "$oom"
same "and another FT.CREATE" "$(line 'another index')" "$oom"
same "while a search is answered" "$(line 'a search')" "[20000]"
same "the index is dropped" "$(line 'drop')" "OK"
same "and its bytes are given back: a write is taken" "$(line 'given back')" "True OK"

# A dictionary's change: one record at the end of the file, read again after a restart.
cat > "$SOCKETLEY_TMPD/dict.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); from lib import *
c = Conn(int(sys.argv[1]))
step = sys.argv[3]
if step == "fill":
    print("fill |", c.cmd("FT.CREATE", "i", "SCHEMA", "t", "TEXT"), sum(c.cmd("FT.DICTADD", "d", *["term%d" % i for i in range(at, at + 1000)]) for at in range(0, 5000, 1000)))
elif step == "change":
    print("change |", c.cmd("FT.DICTADD", "d", "added-one"), c.cmd("FT.DICTDEL", "d", "term3"), sum(c.cmd("FT.DICTADD", "d", "more%d" % i) for i in range(300)))
elif step == "late":
    print("late |", c.cmd("FT.DICTADD", "d", "after-the-cut"))
else:
    terms = c.cmd("FT.DICTDUMP", "d")
    print("dump |", len(terms), "added-one" in terms, "term3" in terms, "more299" in terms, "after-the-cut" in terms, c.cmd("FT._LIST"))
PY
dict() { python3 "$SOCKETLEY_TMPD/dict.py" "$PD" "$SOCKETLEY_TMPD" "$1" 2>&1; }
DEFS="$SOCKETLEY_TMPD/d.rdb.ft"
same "a dictionary of 5000 terms is made" "$(dict fill)" "fill | OK 5000"
ino0=$(stat -c %i "$DEFS" 2>/dev/null); size0=$(stat -c %s "$DEFS" 2>/dev/null)
same "one term is added, one deleted, 300 more added one by one" "$(dict change)" "change | 1 1 300"
ino1=$(stat -c %i "$DEFS" 2>/dev/null); size1=$(stat -c %s "$DEFS" 2>/dev/null)
same "the definitions file is the file it was, not written again" "$ino1" "$ino0"
[ "${size1:-0}" -gt "${size0:-0}" ] && [ $((size1 - size0)) -lt 12000 ] && ok "and grew by the 302 records alone ($size0 to $size1 bytes)" \
    || bad "and grew by the 302 records alone" "$size0 to $size1 bytes"
"$BIN" stop d >/dev/null 2>&1; "$BIN" start d >/dev/null 2>&1; wait_port "$PD"
same "after a restart the dictionary is as it was left" "$(dict dump)" "dump | 5300 True False True False ['i']"
# Half a record at the file's end, as a write the process died in leaves it.
"$BIN" stop d >/dev/null 2>&1
printf '40:1:A1:d' >> "$DEFS"
"$BIN" start d >/dev/null 2>&1; wait_port "$PD"
same "half a record at the end costs nothing before it" "$(dict dump)" "dump | 5300 True False True False ['i']"
same "a term added after it" "$(dict late)" "late | 1"
"$BIN" stop d >/dev/null 2>&1; "$BIN" start d >/dev/null 2>&1; wait_port "$PD"
same "is there after the next restart, with all the rest" "$(dict dump)" "dump | 5301 True False True True ['i']"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 16 ] || { echo "$out" | tail -12; exit 1; }
