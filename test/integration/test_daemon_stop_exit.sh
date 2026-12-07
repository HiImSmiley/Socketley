#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A worker that does not end cleanly when its runtime stops is reported: the daemon reads the wait status of every
# worker it stops and names a crash in its log and in `ls` (report_stop_exit). The crash is made where the stop is:
# the worker held with SIGSTOP until the stop's SIGTERM is pending, then SIGUSR2, which the kernel delivers first and
# which ends it without a core (a test's cores would crowd out a real crash's).
#
# What it catches:
#   * a stopped worker reaped with its status dropped, so a crash on its way out is seen by nobody
#   * a crash of one shard of several named without its shard
#   * a report kept on the runtime past its next clean stop
#   * a clean stop reported as a crash
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate daemon_stop_exit
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2420))
trap 'daemon_stop' EXIT
red=0
ok() { echo "  PASS: $1"; }
bad() { echo "  FAIL: $1${2:+: $2}"; red=1; }
check() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got '$2', want '$3'"; }

echo "=== Integration: a worker that crashes on its stop is reported ==="
daemon_start "$BIN"
"$BIN" create server srv -p "$P" --bind 127.0.0.1 -s >/dev/null 2>&1 || { echo "  FAIL: no server runtime"; exit 1; }
"$BIN" create sql db -p $((P + 1)) --bind 127.0.0.1 --shards 2 --dir "$T/db" -s >/dev/null 2>&1 ||
    { echo "  FAIL: no sql runtime"; exit 1; }
pids_of() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^pid://p; s/^shard_pids://p' | tr ',' ' '; }
up() { local i; for i in $(seq 1 100); do [ -n "$(pids_of "$1")" ] && return 0; sleep 0.1; done; return 1; }
last_stop() { "$BIN" ls --json 2>/dev/null | tr '{' '\n' | grep "\"name\":\"$1\"" | sed -n 's/.*"last_stop":"\([^"]*\)".*/\1/p'; }
up srv && up db || { echo "  FAIL: the runtimes do not start"; exit 1; }

# The worker $2 of runtime $1 dies on a signal while it stops: held, the stop's SIGTERM pending, SIGUSR2, let go.
crash_on_stop() {
    local name=$1 pid=$2 i pend sp
    kill -STOP "$pid"
    ( "$BIN" stop "$name" >/dev/null 2>&1 ) &
    sp=$!
    for i in $(seq 1 100); do
        pend=$(sed -n 's/^ShdPnd:[[:space:]]*//p' "/proc/$pid/status" 2>/dev/null)
        [ -n "$pend" ] && (( (16#$pend >> 14) & 1 )) && break
        sleep 0.05
    done
    kill -USR2 "$pid"; kill -CONT "$pid"
    wait "$sp"
    for i in $(seq 1 150); do [ -e "/proc/$pid" ] || break; sleep 0.1; done
    for i in $(seq 1 30); do [ -n "$(last_stop "$name")" ] && break; sleep 0.1; done
}

check "a clean stop is not reported" "$(runtime_stop_reaped "$BIN" srv)" ""
"$BIN" start srv >/dev/null 2>&1; up srv

crash_on_stop srv "$(pids_of srv | awk '{ print $1 }')"
check "a worker killed by a signal on its stop is named in ls --json" "$(last_stop srv)" \
    "was killed by signal 12 (User defined signal 2)"
got=$("$BIN" ls 2>/dev/null | grep ' srv ')
[[ "$got" == *"Stopped (last stop: was killed by signal 12 (User defined signal 2))"* ]] &&
    ok "and in the STATUS column of ls" || bad "and in the STATUS column of ls" "$got"
grep -q "runtime 'srv': was killed by signal 12 (User defined signal 2) while it stopped" "$SOCKETLEY_DLOG" &&
    ok "and in the daemon's log" || bad "and in the daemon's log" "$(grep 'while it stopped' "$SOCKETLEY_DLOG")"

"$BIN" start srv >/dev/null 2>&1; up srv
check "the next clean stop clears the report" "$(runtime_stop_reaped "$BIN" srv)" ""

crash_on_stop db "$(pids_of db | awk '{ print $NF }')"
check "a shard's crash on its stop names the shard" "$(last_stop db)" "shard 1 was killed by signal 12 (User defined signal 2)"

[ "$red" = 0 ] && echo "=== all passed ===" || echo "=== some failed ==="
exit $red
