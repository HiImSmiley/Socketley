#!/usr/bin/env bash
# suite: quiet -- it measures a runtime's rate beside a flood, so it runs where nothing else competes for the cores
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# One runtime under a flood must not take its neighbours with it: two caches of
# one daemon, the first held to --cpu 0.5 by its cgroup and flooded by many
# pipelined clients, the second asked by one client before and during the
# flood.  The second keeps its rate and its p99 within a bound, the first is
# throttled and counts what it refused past --max-connections, as
# shed_connections.  A short guard against a regression, not the benchmark
# (that is F5 in the fleet's table).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  isolation   a flood on one runtime that slows another past the bound
#  --cpu       a flooded runtime not held to its share
#  shed        a refusal past --max-connections that is not counted, or not
#              in /metrics as socketley_runtime_shed_total{reason}
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

command -v redis-benchmark >/dev/null 2>&1 || { echo "  SKIP: redis-benchmark is required"; exit 0; }
if ! command -v systemd-run >/dev/null || ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "  SKIP: no systemd user manager that delegates a scope (systemd-run --user --scope -p Delegate=yes)"; exit 0
fi

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-neighbours-XXXXXX)
daemon_watch "$T"
P=$((SL_PORT_BASE + 1920))
SOCK=$T/d.sock
M=$((P + 9))
FLOOD=""

echo "=== Integration: a flooded runtime and its neighbour ==="

ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
sl() { HOME=$T/home SOCKETLEY_SOCKET=$SOCK "$BIN" "$@"; }
field() { sl stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }

DPID=""
cleanup() {
    set +e
    [ -n "$FLOOD" ] && kill "$FLOOD" 2>/dev/null
    [ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
    daemon_sweep "$SOCK"
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT
mkdir -p "$T/home"
printf 'daemon = { metrics_port = %s }\n' "$M" > "$T/daemon.lua"

SOCKETLEY_CONFIG=$T/daemon.lua HOME=$T/home SOCKETLEY_SOCKET=$SOCK \
    systemd-run --user --scope -q -p Delegate=yes --unit="sl-neighbours-$$.scope" "$BIN" daemon > "$T/d.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do grep -q "daemon started" "$T/d.log" && break; sleep 0.1; done
if ! grep -q "cgroups: each runtime runs in a cgroup of its own" "$T/d.log"; then
    echo "  SKIP: the scope gave the daemon no controllers for its runtimes: $(grep 'cgroups:' "$T/d.log")"; exit 0
fi

sl create cache flooded -p $P --resp --cpu 0.5 --max-connections 40 -s
sl create cache neighbour -p $((P+1)) --resp -s
sleep 0.5

# One client, a thousand GETs in a row, its rate and its p99 as redis-benchmark says them.
measure() {
    redis-benchmark -h 127.0.0.1 -p $((P+1)) -c 1 -n 20000 -t get --precision 3 --csv 2>/dev/null \
        | awk -F'"' '/^"GET"/ { print $4, $14 }'
}
read -r rate0 p99_0 <<<"$(measure)"
echo "  neighbour alone: $rate0 requests/s, p99 $p99_0 ms"

# The flood: thirty clients pipelining sixteen deep, and sixty more connections held open past the flooded runtime's
# --max-connections of forty.
( while [ ! -f "$T/stop" ]; do
      redis-benchmark -h 127.0.0.1 -p $P -c 30 -P 16 -n 400000 -t set,get -q >/dev/null 2>&1 || true
  done ) &
FLOOD=$!
python3 - $P "$T/stop" <<'PY' &
import socket, sys, time, os
held = []
while not os.path.exists(sys.argv[2]):
    try:
        held.append(socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1))
    except OSError:
        pass
    if len(held) > 60:
        held.pop(0).close()
    time.sleep(0.02)
PY
sleep 2
# The flooded runtime's CPU over the neighbour's measurement, from its cgroup: held to --cpu 0.5 is at most half a
# core of it, whatever the flood could have taken, and throttled at all.
c0=$(field flooded cgroup_cpu_seconds); t0=$(date +%s.%N)
read -r rate1 p99_1 <<<"$(measure)"
echo "  neighbour beside the flood: $rate1 requests/s, p99 $p99_1 ms"
sleep 1
c1=$(field flooded cgroup_cpu_seconds); t1=$(date +%s.%N)
thr=$(field flooded cgroup_cpu_throttled_seconds)
cores=$(python3 -c "print('%.2f' % ((float('${c1:-0}') - float('${c0:-0}')) / (float('$t1') - float('$t0'))))")
echo "  the flooded runtime beside it: $cores cores, throttled ${thr:-?} s in all"
touch "$T/stop"; kill "$FLOOD" 2>/dev/null || true; wait "$FLOOD" 2>/dev/null || true; FLOOD=""

if python3 -c "import sys; sys.exit(0 if float('$rate1') >= 0.75 * float('$rate0') else 1)"; then ok
else bad "the neighbour fell from $rate0 to $rate1 requests/s beside the flood"; fi
if python3 -c "import sys; sys.exit(0 if float('$p99_1') <= max(1.5 * float('$p99_0'), float('$p99_0') + 0.5) else 1)"; then ok
else bad "the neighbour's p99 rose from $p99_0 to $p99_1 ms beside the flood"; fi
if python3 -c "import sys; sys.exit(0 if float('$cores') <= 0.6 and float('${thr:-0}') > 0 else 1)"; then ok
else bad "the flooded runtime was not held to --cpu 0.5: $cores cores, throttled ${thr:-?} s"; fi
shed=$(field flooded shed_connections)
if [ "${shed:-0}" -gt 0 ]; then ok; else bad "the flooded runtime counted no refusal past --max-connections 40: $(sl stats flooded | grep shed)"; fi
if curl -s -m 5 "http://127.0.0.1:$M/metrics" | has 'socketley_runtime_shed_total{name="flooded",reason="connections"}'; then ok
else bad "/metrics has no socketley_runtime_shed_total for the flooded runtime"; fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
