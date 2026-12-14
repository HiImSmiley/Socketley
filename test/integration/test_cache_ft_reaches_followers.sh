#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a cache's FT.* definitions and dictionaries reach its followers as its other writes do.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# FT.CREATE, FT.ALTER, FT.DROPINDEX, FT.SYNUPDATE, FT.DICTADD and FT.DICTDEL changed the primary alone.  A follower
# had every hash and no index: FT.SEARCH there answered "no such index", and after a failover the indexes were gone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a definition made while the follower follows not sent to it, or its hashes not indexed there
#   * an FT.ALTER, a synonym group, a dictionary's terms added and deleted, or a drop not sent
#   * a follower that joins later not given the definitions with its first copy, or keeping ones the primary dropped
#   * the record's verb taken from a client that types it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft_repl
LP=$((SL_PORT_BASE+1967)); FP=$((SL_PORT_BASE+1968)); F2=$((SL_PORT_BASE+1969))
trap daemon_stop EXIT
wait_port() { for _ in $(seq 1 80); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: FT.* definitions reach the followers ==="
daemon_start "$BIN"
"$BIN" create cache lead -p "$LP" -s >/dev/null 2>&1 || bad "create the primary" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$LP"
"$BIN" create cache fol -p "$FP" --replicate "127.0.0.1:$LP" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$FP"

cat > "$SOCKETLEY_TMPD/r.py" <<'PY'
import socket, sys, time
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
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
    # The command asked again until it answers `want`, for what a follower has a moment later.
    def until(self, want, *a):
        got = None
        for _ in range(100):
            got = self.cmd(*a)
            if got == want: break
            time.sleep(0.05)
        return got
lead, fol = Conn(int(sys.argv[1])), Conn(int(sys.argv[2]))
step = sys.argv[4]
if step == "follow":
    lead.cmd("HSET", "doc:1", "t", "red apple", "n", "5")
    lead.cmd("HSET", "doc:2", "t", "green pear", "n", "7")
    print("create |", lead.cmd("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "t", "TEXT"))
    print("list |", fol.until(["i"], "FT._LIST"))
    print("search |", fol.until([1, "doc:1"], "FT.SEARCH", "i", "apple", "NOCONTENT"))
    lead.cmd("HSET", "doc:3", "t", "yellow apple", "n", "9")
    print("a later hash |", fol.until([2, "doc:1", "doc:3"], "FT.SEARCH", "i", "apple", "NOCONTENT"))
    print("alter |", lead.cmd("FT.ALTER", "i", "SCHEMA", "ADD", "n", "NUMERIC"), fol.until([2, "doc:2", "doc:3"], "FT.SEARCH", "i", "@n:[6 +inf]", "SORTBY", "n", "NOCONTENT"))
    print("synonym |", lead.cmd("FT.SYNUPDATE", "i", "g", "pear", "birne"), fol.until([1, "doc:2"], "FT.SEARCH", "i", "birne", "NOCONTENT"))
    print("dictionary |", lead.cmd("FT.DICTADD", "d", "one", "two", "three"), lead.cmd("FT.DICTDEL", "d", "two"), fol.until(["one", "three"], "FT.DICTDUMP", "d"))
    lead.cmd("FT.CREATE", "gone", "SCHEMA", "t", "TEXT")
    print("drop |", fol.until(["gone", "i"], "FT._LIST"), lead.cmd("FT.DROPINDEX", "gone"), fol.until(["i"], "FT._LIST"))
    # The record's verb from a client: not a command.
    t = socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=5); tf = t.makefile("rb")
    t.sendall(b"ftapply 9:ft._reset\n"); print("typed |", tf.readline().decode().strip(), fol.cmd("FT._LIST"))
else:
    late = Conn(int(sys.argv[3]))
    print("late list |", late.until(["i"], "FT._LIST"))
    print("late search |", late.until([2, "doc:1", "doc:3"], "FT.SEARCH", "i", "apple", "SORTBY", "n", "NOCONTENT"), late.until([1, "doc:2"], "FT.SEARCH", "i", "birne", "NOCONTENT"))
    print("late dictionary |", late.until(["one", "three"], "FT.DICTDUMP", "d"))
PY
out=$(python3 "$SOCKETLEY_TMPD/r.py" "$LP" "$FP" "$F2" follow 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
same "an index is made on the primary" "$(line 'create')" "OK"
same "the follower has it" "$(line 'list')" "['i']"
same "FT.SEARCH on the follower finds what the primary indexed" "$(line 'search')" "[1, 'doc:1']"
same "and a hash written after" "$(line 'a later hash')" "[2, 'doc:1', 'doc:3']"
same "FT.ALTER reaches it" "$(line 'alter')" "OK [2, 'doc:2', 'doc:3']"
same "a synonym group reaches it" "$(line 'synonym')" "OK [1, 'doc:2']"
same "a dictionary's terms, added and deleted, reach it" "$(line 'dictionary')" "3 1 ['one', 'three']"
same "an index dropped on the primary is dropped on the follower" "$(line 'drop')" "['gone', 'i'] OK ['i']"
same "the record's verb typed by a client is no command" "$(line 'typed')" "failed: unknown command ['i']"

# A follower that joins now is given the definitions with its first copy.
"$BIN" create cache late -p "$F2" --replicate "127.0.0.1:$LP" -s >/dev/null 2>&1 || bad "create a later follower" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_port "$F2"
out=$(python3 "$SOCKETLEY_TMPD/r.py" "$LP" "$FP" "$F2" late 2>&1)
same "a follower that joins later has the index" "$(line 'late list')" "['i']"
same "finds through it, synonyms too" "$(line 'late search')" "[2, 'doc:1', 'doc:3'] [1, 'doc:2']"
same "and has the dictionary" "$(line 'late dictionary')" "['one', 'three']"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 12 ] || { echo "$out" | tail -6; exit 1; }
