#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A tunnel agent whose dial the edge never answers gives it up and dials again.
#
# What it would catch:
#   * an agent left on a connection whose upgrade never came, off its edge for good and silent in its log,
#     which is how a home agent stayed away from its edge for an hour after a short outage on 2026-11-22
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a tunnel agent gives up a dial its edge never answers ==="
daemon_isolate tunnel_redial
T=$SOCKETLEY_TMPD
PE=$((SL_PORT_BASE + 1980))
# An edge that takes every connection and answers none of them, counting what it took.
python3 - "$PE" "$T/accepts" <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
held = []
while True:
    c, _ = s.accept(); held.append(c)
    with open(sys.argv[2], "a") as f:
        f.write("x\n")
PY
MUTE=$!
trap 'kill $MUTE 2>/dev/null; daemon_stop' EXIT
for _ in $(seq 1 50); do ss -Hltn "sport = :$PE" | grep -q . && break; sleep 0.1; done
daemon_start "$BIN"

"$BIN" create tunnel home --mode agent --to "http://127.0.0.1:$PE" --join pi.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx \
    --offer web=127.0.0.1:1 -s >/dev/null 2>&1 && ok || bad "an agent is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do [ -s "$T/accepts" ] && break; sleep 0.1; done
[ "$(wc -l < "$T/accepts" 2>/dev/null)" = 1 ] && ok || bad "the agent dials its edge once" "$(cat "$T/accepts" 2>&1)"
# The edge holds the connection and says nothing; the agent waits 30 s for its upgrade, then dials again.
for _ in $(seq 1 450); do [ "$(wc -l < "$T/accepts")" -ge 2 ] && break; sleep 0.1; done
n=$(wc -l < "$T/accepts")
[ "$n" -ge 2 ] && ok || bad "an unanswered dial is given up and made again within 45 s" "$n dials; $(tail -3 "$SOCKETLEY_DLOG")"
grep -q "did not answer within 30 s; dialling again" "$SOCKETLEY_DLOG" && ok \
    || bad "the daemon's log says why the agent dialled again" "$(grep -i tunnel "$SOCKETLEY_DLOG" | tail -3)"
"$BIN" ls 2>/dev/null | grep -q "home.*Up" && ok || bad "the agent runs on" "$("$BIN" ls 2>&1)"

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
