#!/usr/bin/env bash
# Integration test: a resolver's events on daemon.events -- its lists after each compile, a zone's checks, its health
# -- retained under socketley/dns/<name>/.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   lists     socketley/dns/<rs>/lists: the rules and each source's count, retained, again after a list changes
#   health    socketley/dns/<rs>/health: healthy true once its question to the root answers
#   zones     socketley/dns/<ns>/zones/<zone>: a zone's checks after `check`
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: ${2:0:600}" ;; esac; }

echo "=== Integration: a resolver's events on daemon.events ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_events
T="$SOCKETLEY_TMPD"
PB=1884
cleanup() {
    for r in rs bus $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs bus $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

printf 'daemon = { events = "bus" }\n' > "$T/daemon.lua"
export SOCKETLEY_CONFIG="$T/daemon.lua"
lab_env
daemon_start "$BIN"
"$BIN" create mqtt bus -p "$PB" --anonymous -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PB" || { echo "  FATAL: the broker never listened"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# The retained messages under socketley/dns/#, and what comes within `wait` seconds, as `topic retained payload`.
listen() {
    PYTHONPATH="$HERE" python3 - "$PB" "$1" <<'PY'
import sys, time
from lib_mqtt import *
port, wait = int(sys.argv[1]), float(sys.argv[2])
c = connected(port, "watch-%d" % int(time.time() * 1000))
c.subscribe(("socketley/dns/#", 1))
end = time.time() + wait
while time.time() < end:
    m = c.message(0.5)
    if m is not None:
        print("%s %d %s" % (m.topic, 1 if m.retain else 0, m.payload.decode(errors="replace")), flush=True)
c.disconnect()
PY
}

printf '||ads.example.lab^\n' > "$T/ads.txt"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --blocklist "$T/ads.txt" --health --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
out=""
for _ in $(seq 1 30); do out=$(listen 1); case "$out" in *dns/rs/health*) break ;; esac; sleep 0.5; done
# Live, a message comes with retain 0; the broker's kept copy with 1, to a subscriber that comes later.
has "lists: with the rules" "$out" '{"rules":1,"lists":[{"source":"'"$T"'/ads.txt","rules":1}'
has "kept by the broker for a later subscriber" "$(listen 1)" 'socketley/dns/rs/lists 1 {"rules":1'
has "health: healthy once its question to the root answers" "$out" '{"healthy":true'

printf '||ads.example.lab^\n||tracker.example.lab^\n' > "$T/ads.txt"
for _ in $(seq 1 30); do out=$(listen 1); case "$out" in *'"rules":2'*) break ;; esac; sleep 0.5; done
has "lists again after the list changed" "$out" 'socketley/dns/rs/lists 1 {"rules":2'

"$BIN" labex check >/dev/null 2>&1
for _ in $(seq 1 30); do out=$(listen 1); case "$out" in *dns/labex/zones/example.lab*) break ;; esac; sleep 0.5; done
has "a zone's checks after check" "$out" 'socketley/dns/labex/zones/example.lab 1 {"zone":"example.lab"'
has "with its verdict" "$out" '"ok":'

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
