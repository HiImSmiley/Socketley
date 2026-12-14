#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an FT.* index follows every way a hash changes, FT.DROPINDEX DD deletes as DEL deletes, and a
# script that writes nothing costs the index nothing.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# The index heard of a write only from a RESP command, and only from the dozen verbs a list named.  A hash written
# over the line protocol or by the cache's own script was never found; one that expired, was evicted or was
# taken by a command of another type stayed a hit with no fields.  Every EVAL and every EXEC, writing or not, had the next FT.*
# command read every hash again.  FT.DROPINDEX DD removed the hashes in the store alone: no journal record, nothing
# to a follower, and a read-only cache obeyed it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a hash that expired, was evicted, or was taken by a command of another type (SUNIONSTORE) still found
#   * a hash written or deleted over the line protocol, or by the cache's script, not taken up
#   * a script's or a transaction's own HSET not taken up once EVAL and EXEC no longer rebuild
#   * EVAL "return 1" or an EXEC having every hash read again (FT.INFO then says indexing 1)
#   * FT.DROPINDEX DD or FT.CREATE obeyed by a read-only cache
#   * DD's deletions missing from the journal: the hashes back after the worker is killed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft_follows
P=$((SL_PORT_BASE+1957))
PE=$((SL_PORT_BASE+1958))
PR=$((SL_PORT_BASE+1959))
trap daemon_stop EXIT
wait_port() { for _ in $(seq 1 80); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: an FT.* index follows every write ==="
cat > "$SOCKETLEY_TMPD/c.lua" <<'LUA'
function on_miss(key)
    if key == "lua:write" then
        self.hset("doc:lua", "t", "moon landing")
        return "written", 0
    end
    return nil
end
LUA
daemon_start "$BIN"
"$BIN" create cache c -p "$P" --lua "$SOCKETLEY_TMPD/c.lua" --persistent "$SOCKETLEY_TMPD/c.rdb" --persistent-interval 1s -s >/dev/null 2>&1 \
    || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create cache e -p "$PE" --maxmemory 3M --eviction allkeys-lru -s >/dev/null 2>&1 || bad "create with a memory limit" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$P"; wait_port "$PE"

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
        self.s = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.f = self.s.makefile("rb")
    def read(self):
        line = self.f.readline()
        if not line: raise EOFError
        t, rest = line[:1], line[1:-2]
        if t == b"+": return rest.decode()
        if t == b"-": return "ERR " + rest.decode()
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            if n < 0: return None
            return self.f.read(n + 2)[:-2].decode("latin-1")
        if t == b"*":
            n = int(rest)
            return None if n < 0 else [self.read() for _ in range(n)]
    def cmd(self, *a):
        self.s.sendall(enc(*a)); return self.read()
# The line protocol: one line out, one line back.
class Text:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.f = self.s.makefile("rb")
    def cmd(self, line):
        self.s.sendall(line.encode() + b"\n"); return self.f.readline().decode().rstrip("\n")
PY

cat > "$SOCKETLEY_TMPD/follow.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[3]); from lib import *
c = Conn(int(sys.argv[1])); t = Text(int(sys.argv[1]))
find = lambda q: c.cmd("FT.SEARCH", "i", q, "NOCONTENT")
print("create |", c.cmd("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "t", "TEXT"))
c.cmd("HSET", "doc:1", "t", "hello there")
c.cmd("PEXPIRE", "doc:1", "200")
print("before its end |", find("hello"))
time.sleep(0.5)
print("after its end |", find("hello"))
print("line hset |", t.cmd("hset doc:2 t world"), find("world"))
print("line del |", t.cmd("del doc:2"), find("world"))
print("lua hset |", c.cmd("GET", "lua:write"), find("moon"))
c.cmd("HSET", "doc:4", "t", "sunrise")
print("before store |", find("sunrise"))
print("store over it |", c.cmd("SUNIONSTORE", "doc:4", "no:set"), c.cmd("TYPE", "doc:4"), find("sunrise"))
print("eval hset |", c.cmd("EVAL", "return redis.call('HSET', KEYS[1], 't', 'comet tail')", "1", "doc:5"), find("comet"))
c.cmd("MULTI"); c.cmd("HSET", "doc:6", "t", "quasar"); c.cmd("DEL", "doc:5")
print("exec |", c.cmd("EXEC"), find("quasar"), find("comet"))
# Many hashes: the first search builds the index, and one after a script that writes nothing must not build it again.
block = b"".join(enc("HSET", "doc:n%d" % i, "t", "filler word%d" % (i % 97)) for i in range(40000))
c.s.sendall(block)
for _ in range(40000): c.read()
def indexing():
    r = c.cmd("FT.INFO", "big")
    return dict(zip(r[::2], r[1::2])).get("indexing")
c.cmd("FT.CREATE", "big", "ON", "HASH", "PREFIX", "1", "doc:n", "SCHEMA", "t", "TEXT")
# A large index is built behind the answers (test_cache_ft_builds_in_the_background.sh): waited for here.
for _ in range(2000):
    if indexing() == 0: break
    time.sleep(0.01)
first = c.cmd("FT.SEARCH", "big", "filler", "LIMIT", "0", "0")
c.cmd("EVAL", "return 1", "0")
after_eval = indexing(); again = c.cmd("FT.SEARCH", "big", "filler", "LIMIT", "0", "0")
c.cmd("MULTI"); c.cmd("GET", "nothing"); c.cmd("EXEC")
after_exec = indexing()
print("big |", first, again)
print("no rebuild |", after_eval == 0 and after_exec == 0)
c.cmd("FT.DROPINDEX", "big")

# The memory limit takes a hash: it is no hit any more.
e = Conn(int(sys.argv[2]))
e.cmd("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "e:", "SCHEMA", "t", "TEXT")
e.cmd("HSET", "e:1", "t", "first words")
print("before eviction |", e.cmd("FT.SEARCH", "i", "first", "NOCONTENT"))
big = "v" * 20000
for i in range(400):
    e.cmd("SET", "fill:%d" % i, big)
    if e.cmd("EXISTS", "e:1") == 0: break
print("evicted |", e.cmd("EXISTS", "e:1"), e.cmd("FT.SEARCH", "i", "first", "NOCONTENT"))
PY
out=$(python3 "$SOCKETLEY_TMPD/follow.py" "$P" "$PE" "$SOCKETLEY_TMPD" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
same "an index over a prefix" "$(line 'create')" "OK"
same "a hash with a TTL is found while it lives" "$(line 'before its end')" "[1, 'doc:1']"
same "and not once its time is up" "$(line 'after its end')" "[0]"
same "a hash written over the line protocol is found" "$(line 'line hset')" "ok [1, 'doc:2']"
same "and gone once deleted there" "$(line 'line del')" "ok [0]"
same "a hash the cache's own script wrote is found" "$(line 'lua hset')" "written [1, 'doc:lua']"
same "a hash is found" "$(line 'before store')" "[1, 'doc:4']"
same "and not once SUNIONSTORE of nothing took its key" "$(line 'store over it')" "0 none [0]"
same "a script's HSET is taken up" "$(line 'eval hset')" "1 [1, 'doc:5']"
same "a transaction's HSET and DEL are taken up" "$(line 'exec')" "[1, 1] [1, 'doc:6'] [0]"
same "40 000 hashes are indexed" "$(line 'big')" "[40000] [40000]"
same "a script and a transaction that write nothing leave the index as it is: FT.INFO says indexing 0 after each" "$(line 'no rebuild')" "True"
same "a hash is found before the memory limit takes it" "$(line 'before eviction')" "[1, 'e:1']"
same "and not after" "$(line 'evicted')" "0 [0]"

# FT.DROPINDEX DD: journaled as the DELs it is, and refused by a read-only cache.
cat > "$SOCKETLEY_TMPD/dd.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); from lib import *
c = Conn(int(sys.argv[1]))
if sys.argv[3] == "drop":
    c.cmd("FLUSHALL")
    for i in range(3): c.cmd("HSET", "j:%d" % i, "t", "kept word")
    c.cmd("SET", "plain", "1")
    print("drop |", c.cmd("FT.CREATE", "j", "ON", "HASH", "PREFIX", "1", "j:", "SCHEMA", "t", "TEXT"), c.cmd("FT.DROPINDEX", "j", "DD"), c.cmd("DBSIZE"))
elif sys.argv[3] == "size":
    print("size |", c.cmd("DBSIZE"), c.cmd("GET", "plain"))
elif sys.argv[3] == "seed":
    c.cmd("FLUSHALL")
    for i in range(3): c.cmd("HSET", "r:%d" % i, "t", "kept word")
    print("seed |", c.cmd("FT.CREATE", "r", "ON", "HASH", "PREFIX", "1", "r:", "SCHEMA", "t", "TEXT"), c.cmd("DBSIZE"))
else:
    found = c.cmd("FT.SEARCH", "r", "kept", "NOCONTENT")
    print("readonly |", found[:1] + sorted(found[1:]) if isinstance(found, list) else found, "|", c.cmd("FT.DROPINDEX", "r", "DD"), "|", c.cmd("FT.CREATE", "n", "SCHEMA", "t", "TEXT"), "|",
          c.cmd("FT.ALTER", "r", "SCHEMA", "ADD", "u", "TEXT"), "|", c.cmd("FT.SYNUPDATE", "r", "g", "a", "b"), "|", c.cmd("FT.DICTADD", "d", "a"), "|", c.cmd("DBSIZE"), c.cmd("FT._LIST"))
PY
same "FT.DROPINDEX DD takes the index's hashes and no other key" "$(python3 "$SOCKETLEY_TMPD/dd.py" "$P" "$SOCKETLEY_TMPD" drop)" "drop | OK OK 1"
sleep 2.5   # the journal's flush, a second apart
WPID=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p')
[ -n "$WPID" ] && kill -9 "$WPID"
for _ in $(seq 1 50); do NPID=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p'); [ -n "$NPID" ] && [ "$NPID" != "$WPID" ] && break; sleep 0.2; done
[ -n "${NPID:-}" ] && [ "$NPID" != "$WPID" ] || "$BIN" start c >/dev/null 2>&1
wait_port "$P"
same "the hashes stay deleted after the worker is killed and its journal read again" "$(python3 "$SOCKETLEY_TMPD/dd.py" "$P" "$SOCKETLEY_TMPD" size)" "size | 1 1"

same "a cache is filled and indexed" "$(python3 "$SOCKETLEY_TMPD/dd.py" "$P" "$SOCKETLEY_TMPD" seed)" "seed | OK 3"
"$BIN" stop c >/dev/null 2>&1
cp "$SOCKETLEY_TMPD/c.rdb" "$SOCKETLEY_TMPD/ro.rdb"; cp "$SOCKETLEY_TMPD/c.rdb.ft" "$SOCKETLEY_TMPD/ro.rdb.ft" 2>/dev/null
"$BIN" create cache ro -p "$PR" --persistent "$SOCKETLEY_TMPD/ro.rdb" --mode readonly -s >/dev/null 2>&1 || bad "create read-only" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$PR"
ro="ERR ERR readonly mode"
same "a read-only cache searches, and refuses every FT.* verb that writes" "$(python3 "$SOCKETLEY_TMPD/dd.py" "$PR" "$SOCKETLEY_TMPD" readonly)" \
    "readonly | [3, 'r:0', 'r:1', 'r:2'] | $ro | $ro | $ro | $ro | $ro | 3 ['r']"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 18 ] || { echo "$out" | tail -8; exit 1; }
