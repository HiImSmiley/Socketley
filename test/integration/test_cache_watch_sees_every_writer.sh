#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: WATCH is broken by every way a key changes, not by RESP commands alone.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# The mark that makes EXEC answer nil was set in the RESP dispatch and nowhere else.  A key written over the line
# protocol (the daemon's `send`, a server with --cache, another runtime, a follower's stream), by the cache's own
# script, or taken by its TTL left every watcher clean: EXEC committed over a change it never saw.  Two clients of
# the line protocol, which has WATCH of its own, never aborted each other at all.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a RESP transaction committing over a write made on the line protocol, by the script, or over a key that expired
#   * a line-protocol transaction committing over a line-protocol or a RESP write
#   * every write breaking every watcher: a write of another key must leave the transaction to run (both protocols)
#   * a key that was never there when watched counted as gone
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_watch_all
P=$((SL_PORT_BASE+1960))
trap daemon_stop EXIT

echo "=== Integration: WATCH sees every writer ==="
cat > "$SOCKETLEY_TMPD/c.lua" <<'LUA'
function on_miss(key)
    if key == "lua:write" then
        self.set("k", "from the script")
        return "written", 0
    end
    return nil
end
LUA
daemon_start "$BIN"
"$BIN" create cache c -p "$P" --lua "$SOCKETLEY_TMPD/c.lua" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done

cat > "$SOCKETLEY_TMPD/w.py" <<'PY'
import socket, sys, time
PORT = int(sys.argv[1])
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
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
            n = int(rest)
            return None if n < 0 else [self.read() for _ in range(n)]
    def cmd(self, *a):
        self.s.sendall(enc(*a)); return self.read()
class Text:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        self.f = self.s.makefile("rb")
    def cmd(self, line):
        self.s.sendall(line.encode() + b"\n"); return self.f.readline().decode().rstrip("\n")
    # EXEC answers a line a command and then `end`, or `aborted` alone.
    def run(self):
        self.s.sendall(b"exec\n")
        out = []
        while True:
            l = self.f.readline().decode().rstrip("\n")
            out.append(l)
            if l in ("end", "aborted") or l.startswith("error"): return out
r, w, t, t2 = Conn(), Conn(), Text(), Text()

# A RESP transaction: WATCH k, the change `between` makes, then SET k mine in a MULTI.
def resp_tx(between, key="k"):
    w.cmd("SET", "k", "start"); w.cmd("SET", "elsewhere", "start")
    r.cmd("WATCH", key); between(); r.cmd("MULTI"); r.cmd("SET", "k", "mine")
    return r.cmd("EXEC"), w.cmd("GET", "k")
print("resp, line write |", *resp_tx(lambda: t.cmd("set k 7")))
print("resp, line write of another key |", *resp_tx(lambda: t.cmd("set elsewhere 7")))
print("resp, line del |", *resp_tx(lambda: t.cmd("del k")))
print("resp, script write |", *resp_tx(lambda: w.cmd("GET", "lua:write")))
def expires():
    w.cmd("SET", "k", "short", "PX", "150"); r.cmd("WATCH", "k"); time.sleep(0.4)
    r.cmd("MULTI"); r.cmd("SET", "k", "mine")
    return r.cmd("EXEC"), w.cmd("GET", "k")
print("resp, the key expires |", *expires())
w.cmd("DEL", "never")
r.cmd("WATCH", "never"); r.cmd("MULTI"); r.cmd("SET", "k", "mine")
print("resp, a key never there |", r.cmd("EXEC"))

# The line protocol's own WATCH.
def text_tx(between):
    w.cmd("SET", "k", "start")
    t.cmd("watch k"); between(); t.cmd("multi"); t.cmd("set k mine")
    return t.run(), w.cmd("GET", "k")
print("line, line write |", *text_tx(lambda: t2.cmd("set k 7")))
print("line, resp write |", *text_tx(lambda: w.cmd("SET", "k", "8")))
print("line, line write of another key |", *text_tx(lambda: t2.cmd("set elsewhere 7")))
PY
out=$(python3 "$SOCKETLEY_TMPD/w.py" "$P" 2>&1)
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
same "a RESP transaction does not commit over a line-protocol write" "$(line 'resp, line write')" "None 7"
same "and runs when the line protocol wrote another key" "$(line 'resp, line write of another key')" "['OK'] mine"
same "nor over a line-protocol del" "$(line 'resp, line del')" "None None"
same "nor over the cache's own script" "$(line 'resp, script write')" "None from the script"
same "nor over a key its TTL took" "$(line 'resp, the key expires')" "None None"
same "a watched key that was never there does not stop it" "$(line 'resp, a key never there')" "['OK']"
same "a line-protocol transaction does not commit over a line-protocol write" "$(line 'line, line write')" "['aborted'] 7"
same "nor over a RESP write" "$(line 'line, resp write')" "['aborted'] 8"
same "and runs when another key was written" "$(line 'line, line write of another key')" "['ok', 'end'] mine"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || { echo "$out" | tail -8; exit 1; }
