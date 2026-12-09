#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A server's upstream that nothing listens on: how often it is dialled, and what the script is told.
#
# What each part would catch:
#   * on_upstream_disconnect called for a dial that never reached its target, once a second, with no
#     on_upstream_connect before any of them
#   * the dial's backoff reset by the dial itself, so a refused port is dialled every second and never at 2, 4, 8
#     and 16 seconds as the manual says
#   * a target that does come up no longer told to the script, or its loss no longer told
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a server's upstream nothing listens on ==="
daemon_isolate serverupstreamunreached
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 1900)); PU=$((SL_PORT_BASE + 1901))
trap 'kill $UP 2>/dev/null; daemon_stop' EXIT
UP=""
daemon_start "$BIN"

cat > "$T/up.lua" <<EOF2
local function note(what)
    local f = io.open("$T/events", "a")
    f:write(what, "\n")
    f:close()
end
function on_upstream_connect(id) note("connect") end
function on_upstream_disconnect(id) note("disconnect") end
EOF2
: > "$T/events"
"$BIN" create server s -p "$PS" --bind 127.0.0.1 -u "127.0.0.1:$PU" --lua "$T/up.lua" -s >/dev/null 2>&1 \
    || bad "a server with an upstream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$PS" || bad "the server listens" ""

# Seven seconds with nothing on the upstream's port: dialled at 0, 1, 3 and 7 seconds, and no script is told a thing;
# looked at 8.5 s in, since a sanitized build's fourth dial lands up to half a second late.
sleep 8.5
n=$(grep -c disconnect "$T/events")
[ "$n" -eq 0 ] && ok || bad "a dial that reached nothing is no connection that ended" "on_upstream_disconnect ran $n times in 8.5 s, on_upstream_connect $(grep -c '^connect' "$T/events")"

# The backoff, read off the dials themselves: a listener that counts what reaches it comes up now and is found by
# the next dial, which is the one 8 seconds after the last (at 15 s), not one of a dial a second.
python3 - "$PU" "$T/accepted" <<'PY' &
import socket, sys, time
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", int(sys.argv[1]))); ls.listen(8)
t0 = time.time(); held = []
while True:
    c, _ = ls.accept(); held.append(c)
    open(sys.argv[2], "a").write("%.1f\n" % (time.time() - t0))
PY
UP=$!
sleep 3
got=$(wc -l < "$T/accepted" 2>/dev/null || echo 0)
[ "$got" -eq 0 ] && ok || bad "a refused target is not dialled every second" "dialled again $got time(s) within 3 s of the fourth dial: $(tr '\n' ' ' < "$T/accepted")"
for _ in $(seq 1 100); do grep -q '^connect' "$T/events" && break; sleep 0.1; done
grep -q '^connect' "$T/events" && ok || bad "the target that came up is found and told" "$(cat "$T/events")"
kill "$UP" 2>/dev/null; wait "$UP" 2>/dev/null; UP=""
for _ in $(seq 1 50); do grep -q disconnect "$T/events" && break; sleep 0.1; done
[ "$(grep -c disconnect "$T/events")" -eq 1 ] && ok || bad "and its loss is told once" "$(tr '\n' ' ' < "$T/events")"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
