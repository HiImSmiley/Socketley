#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and state directory, in a process namespace of its own
# Integration test: the process `attach --pid` named is signalled only while it is that process.
#
# The daemon kept the number alone, in memory and in the runtime's state file. A number outlives its process: after
# a restart of the daemon, or of the machine, it is whoever was given it next, and `stop`, `remove` or the daemon's own
# exit sent that one SIGTERM. Now the daemon holds a pidfd and keeps the process's start time beside the number, and
# a restored runtime whose process is another comes back stopped, with no process to signal.
#
# In a process namespace of its own, where /proc/sys/kernel/ns_last_pid gives the next process a chosen number.
#
#   reused     the attached process ends, the daemon restarts, another process gets the number: `start` and `stop`
#              of the runtime, and the daemon's exit, leave that process alone
#   same       after a daemon that was killed, the same process is still the runtime's and `stop` ends it
#   unnamed    a state file of before (no pid_identity) names no process to signal
#   ended      an attached runtime whose process ended is not shown up for as long as the daemon runs
#   managed    the child of an `add` runtime that a killed daemon left behind is ended when the next daemon starts
#              the runtime again, so one process serves it and not two
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_PIDNS:-}" ]; then
    echo "=== Integration: attach --pid signals the process that attached, never a later one of its number ==="
    unshare --user --map-root-user --pid --fork --mount-proc true 2>/dev/null || {
        echo "  SKIP: no user and process namespace of its own here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_PIDNS=1 BIN="$BIN" exec timeout 300 unshare --user --map-root-user --pid --fork --mount-proc bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
alive() { if kill -0 "$1" 2>/dev/null; then echo alive; else echo gone; fi; }

daemon_isolate attach_restart
unset SOCKETLEY_CONFIG
P=$((SL_PORT_BASE + 840))
trap 'kill $(jobs -p) 2>/dev/null; daemon_stop' EXIT
# The daemon ended as a service manager ends it, or killed outright, and started again on the same state.
daemon_again() {
    kill "-${1:-TERM}" "$SOCKETLEY_DPID" 2>/dev/null
    wait "$SOCKETLEY_DPID" 2>/dev/null
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
}
# A sleep whose pid is exactly $1, in NEWPID; the number is free, and the next fork after ns_last_pid = $1 - 1 gets it.
spawn_as() {
    local i
    for i in $(seq 1 30); do
        echo $(($1 - 1)) > /proc/sys/kernel/ns_last_pid
        sleep 300 & NEWPID=$!
        [ "$NEWPID" = "$1" ] && return 0
        kill "$NEWPID" 2>/dev/null; wait "$NEWPID" 2>/dev/null
    done
    return 1
}
state_of() { "$BIN" ls 2>/dev/null | awk -v n="$1" '$2 == n {print $7}' | head -1; }

daemon_start "$BIN"

# ── reused ──────────────────────────────────────────────────────────────────
sleep 300 & A=$!
expect "a process of ours attaches" "$("$BIN" attach server app $P --pid "$A" 2>&1)" ""
# A start time is told apart by the clock tick, a hundredth of a second: the next process starts some ticks later.
sleep 0.2
kill "$A"; wait "$A" 2>/dev/null
kill "$SOCKETLEY_DPID"; wait "$SOCKETLEY_DPID" 2>/dev/null; rm -f "$SOCKETLEY_SOCKET"
if spawn_as "$A"; then ok "another process has its number now"; else bad "another process has its number now" "pid $A not given again"; fi
B=$NEWPID
daemon_start "$BIN"
"$BIN" start app >/dev/null 2>&1
"$BIN" stop app >/dev/null 2>&1
sleep 0.5
expect "start and stop of the restored runtime leave that process alone" "$(alive "$B")" "alive"
"$BIN" start app >/dev/null 2>&1
daemon_again TERM
sleep 0.3
expect "and so does the daemon's exit" "$(alive "$B")" "alive"
"$BIN" remove app >/dev/null 2>&1
sleep 0.3
expect "and its removal" "$(alive "$B")" "alive"
kill "$B" 2>/dev/null; wait "$B" 2>/dev/null

# ── same ────────────────────────────────────────────────────────────────────
sleep 300 & C=$!
"$BIN" attach server keep $((P + 1)) --pid "$C" >/dev/null 2>&1
daemon_again KILL
expect "a killed daemon left the attached process running" "$(alive "$C")" "alive"
"$BIN" start keep >/dev/null 2>&1
"$BIN" stop keep >/dev/null 2>&1
sleep 0.5
expect "the same process is still the runtime's: stop ends it" "$(alive "$C")" "gone"
wait "$C" 2>/dev/null
"$BIN" remove keep >/dev/null 2>&1

# ── unnamed ─────────────────────────────────────────────────────────────────
sleep 300 & D=$!
"$BIN" attach server old $((P + 2)) --pid "$D" >/dev/null 2>&1
kill -KILL "$SOCKETLEY_DPID"; wait "$SOCKETLEY_DPID" 2>/dev/null; rm -f "$SOCKETLEY_SOCKET"
F=$(find "$SOCKETLEY_TMPD" -name old.json | head -1)
expect "the state file names the process beside its number" "$(grep -c '"pid_identity": *"[0-9a-f-]*:[0-9]*"' "$F" 2>/dev/null)" "1"
sed -i '/"pid_identity"/d' "$F"
daemon_start "$BIN"
"$BIN" start old >/dev/null 2>&1
"$BIN" stop old >/dev/null 2>&1
sleep 0.5
expect "a state file that names no process has none signalled" "$(alive "$D")" "alive"
kill "$D" 2>/dev/null; wait "$D" 2>/dev/null
"$BIN" remove old >/dev/null 2>&1

# ── ended ───────────────────────────────────────────────────────────────────
sleep 300 & E=$!
"$BIN" attach server brief $((P + 3)) --pid "$E" >/dev/null 2>&1
expect "an attached runtime is shown up" "$(state_of brief)" "Up"
kill "$E"; wait "$E" 2>/dev/null
for _ in $(seq 1 60); do [ "$(state_of brief)" != "Up" ] && break; sleep 0.1; done
if [ "$(state_of brief)" != "Up" ]; then ok "and not once its process ended"; else bad "and not once its process ended" "still Up after 6 s"; fi

# ── managed ─────────────────────────────────────────────────────────────────
printf '#!/bin/bash\nexec sleep 300\n' > "$SOCKETLEY_TMPD/svc.sh"; chmod +x "$SOCKETLEY_TMPD/svc.sh"
"$BIN" add "$SOCKETLEY_TMPD/svc.sh" --name svc -s >/dev/null 2>&1
pid_of() { "$BIN" show "$1" 2>/dev/null | sed -n 's/.*"pid": \([0-9]*\).*/\1/p'; }
for _ in $(seq 1 40); do M1=$(pid_of svc); [ -n "$M1" ] && break; sleep 0.1; done
daemon_again KILL
for _ in $(seq 1 60); do M2=$(pid_of svc); [ -n "$M2" ] && [ "$M2" != "$M1" ] && break; sleep 0.1; done
for _ in $(seq 1 30); do [ "$(alive "$M1")" = gone ] && break; sleep 0.1; done
expect "the child a killed daemon left is ended when its runtime starts again" "$(alive "${M1:-0}")" "gone"
expect "and the one started in its place runs" "$(alive "${M2:-0}")" "alive"
"$BIN" stop svc >/dev/null 2>&1; "$BIN" remove svc >/dev/null 2>&1

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
