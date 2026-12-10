#!/usr/bin/env bash
# suite: isolated -- its own daemon in a systemd scope of its own, its own socket and state directory
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# A runtime has a process and, with a delegated cgroup, a cgroup of its own:
# --memory is memory.max, --cpu is cpu.max.
# This drives it the way an operator does -- a daemon in a unit or scope with
# Delegate=yes, `create ... --memory --cpu`, `stats`, `edit` -- and reads what
# the kernel did: where the worker runs, what it was held to, what it cost.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  delegation      a daemon that stays in its scope's root (no controllers for
#                  its runtimes); one without a delegated cgroup that speaks of
#                  it to runtimes setting no limit
#  placement       a worker forked outside rt-<name>/, or into it only later
#  limits          memory.max, memory.high or cpu.max not what the flags say
#  split           the cgroup's memory not split into its anon and file parts
#  --cpu 0.5       a busy runtime using more than half a core per second, and
#                  no throttling counted
#  edit            a limit changed on a running runtime that waits for a restart
#  --memory        a runtime past its limit not killed and counted, or not
#                  started again after the kill, or started again for ever
#  refusals        --maxmemory over --memory taken, --memory without a delegated
#                  cgroup taken silently
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-cgroup-XXXXXX)
daemon_watch "$T"
P=$((SL_PORT_BASE + 1780))
SOCK=$T/d.sock

echo "=== Integration: a cgroup per runtime (--memory, --cpu) ==="

ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }
sl() { HOME=$T/home SOCKETLEY_SOCKET=$SOCK "$BIN" "$@"; }
field() { sl stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }

DPID=""
cleanup() {
    set +e
    [ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
    daemon_sweep "$SOCK"
    [ -n "${SCOPE:-}" ] && systemctl --user stop "$SCOPE" 2>/dev/null
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT
mkdir -p "$T/home"

# ─── without a delegated cgroup the flags are refused with the reason ───────
HOME=$T/home SOCKETLEY_SOCKET=$T/plain.sock "$BIN" daemon > "$T/plain.log" 2>&1 &
PLAIN=$!
for i in $(seq 1 100); do grep -q "daemon started" "$T/plain.log" && break; sleep 0.1; done
if grep -q "cgroups: each runtime runs in a cgroup of its own" "$T/plain.log"; then
    echo "  NOTE: this shell's own cgroup is delegated and holds only the daemon; the refusal is not seen here"
else
    # Nothing is refused to a runtime that sets no limit, so nothing is said of it: not at the start, not at its create.
    HOME=$T/home SOCKETLEY_SOCKET=$T/plain.sock "$BIN" create server unlimited -p $((P+8)) > /dev/null 2>&1 || true
    check '! grep -qE "cgroups?:|delegated" "$T/plain.log"' "a daemon whose runtimes set no --memory or --cpu speaks of cgroups: $(grep -E 'cgroups?:|delegated' "$T/plain.log" | head -2)"
    out=$(HOME=$T/home SOCKETLEY_SOCKET=$T/plain.sock "$BIN" create server nolim -p $((P+9)) --memory 64M 2>&1 || true)
    check 'grep -q "need a cgroup delegated to the daemon" <<<"$out"' "--memory without a delegated cgroup was not refused with its reason: $out"
    check 'grep -q "runtime nolim: --memory and --cpu need a cgroup delegated to the daemon" "$T/plain.log"' "the refusal is not in the daemon's log under the runtime that set --memory"
fi
kill -9 $PLAIN 2>/dev/null || true; wait $PLAIN 2>/dev/null || true
daemon_sweep "$T/plain.sock"

# ─── a daemon alone in a delegated scope ────────────────────────────────────
if ! command -v systemd-run >/dev/null || ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "  SKIP: no systemd user manager that delegates a scope (systemd-run --user --scope -p Delegate=yes)"
    echo ""; echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="; [ "$FAIL" -eq 0 ]; exit
fi
SCOPE=sl-cgroup-test-$$.scope
HOME=$T/home SOCKETLEY_SOCKET=$SOCK systemd-run --user --scope -q -p Delegate=yes --unit="$SCOPE" "$BIN" daemon > "$T/d.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do grep -q "daemon started" "$T/d.log" && break; sleep 0.1; done
if ! grep -q "cgroups: each runtime runs in a cgroup of its own" "$T/d.log"; then
    echo "  SKIP: the scope gave the daemon no controllers for its runtimes: $(grep 'cgroups:' "$T/d.log")"
    echo ""; echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="; [ "$FAIL" -eq 0 ]; exit
fi
ok
ROOT=/sys/fs/cgroup$(cut -d: -f3 < /proc/$DPID/cgroup | sed 's|/daemon$||')
check '[ "$(cut -d: -f3 < /proc/$DPID/cgroup)" = "${ROOT#/sys/fs/cgroup}/daemon" ]' "the daemon did not move itself into daemon/"
check 'grep -qw memory "$ROOT/cgroup.subtree_control" && grep -qw cpu "$ROOT/cgroup.subtree_control"' \
    "the delegated cgroup does not give memory and cpu to its children: $(cat "$ROOT/cgroup.subtree_control")"

# ─── --cpu holds a busy runtime to half a core, and an edit lifts it at once ──
cat > "$T/spin.lua" <<'LUA'
tick_ms = 10
function on_tick(dt)
    local t = os.clock()
    while os.clock() - t < 0.1 do end
end
LUA
sl create server spin -p $P --lua "$T/spin.lua" --memory 128M --cpu 0.5 -s
sleep 1
SPID=$(field spin pid)
check '[ -n "$SPID" ] && grep -q "/rt-spin$" /proc/$SPID/cgroup' "the worker of spin is not in rt-spin: $(cat /proc/${SPID:-0}/cgroup 2>&1)"
check '[ "$(cat $ROOT/rt-spin/memory.max)" = 134217728 ]' "memory.max is $(cat $ROOT/rt-spin/memory.max), not 128M"
# No memory.high: without swap it stalls a runaway instead of letting memory.max kill it.
check '[ "$(cat $ROOT/rt-spin/memory.high)" = max ]' "memory.high is $(cat $ROOT/rt-spin/memory.high), not max"
check '[ "$(cat $ROOT/rt-spin/cpu.max)" = "50000 100000" ]' "cpu.max is $(cat $ROOT/rt-spin/cpu.max), not 50000 100000"
check '[ "$(field spin memory_limit)" = 128M ] && [ "$(field spin cpu_limit)" = 0.5 ]' "stats does not say the limits: $(sl stats spin | grep limit)"
# What the cgroup holds, split: the worker's own memory and the page cache, never more than the whole.
check '[ "$(field spin cgroup_memory_anon)" -gt 0 ] && [ $(( $(field spin cgroup_memory_anon) + $(field spin cgroup_memory_file) )) -le $(( $(field spin cgroup_memory) + 1048576 )) ]' \
    "stats does not split the cgroup's memory into anon and file: $(sl stats spin | grep cgroup_memory)"
usage() { sed -n 's/^usage_usec //p' "$ROOT/rt-spin/cpu.stat"; }
throttled() { sed -n 's/^throttled_usec //p' "$ROOT/rt-spin/cpu.stat"; }
u0=$(usage); h0=$(throttled); sleep 4; u1=$(usage); h1=$(throttled)
used=$(( (u1 - u0) / 4000 ))   # thousandths of a core
echo "  spin under --cpu 0.5: $used/1000 of a core, throttled $(( (h1 - h0) / 1000 )) ms in 4 s"
check '[ $used -le 560 ] && [ $used -ge 300 ]' "spin used $used/1000 of a core under --cpu 0.5"
check '[ $((h1 - h0)) -gt 500000 ]' "no throttling counted for a runtime that wants more than its --cpu"
check '[ "$(field spin cgroup_cpu_throttled_seconds)" != 0.00 ]' "stats counts no throttled seconds: $(sl stats spin | grep cgroup_cpu)"
sl edit spin --cpu max
check '[ "$(cat $ROOT/rt-spin/cpu.max)" = "max 100000" ]' "an edit to --cpu max did not reach cpu.max at once: $(cat $ROOT/rt-spin/cpu.max)"
check '[ "$(field spin pid)" = "$SPID" ]' "the edit restarted the worker"
u0=$(usage); sleep 3; u1=$(usage)
free=$(( (u1 - u0) / 3000 ))
echo "  spin without a limit: $free/1000 of a core"
check '[ $free -gt 700 ]' "spin used only $free/1000 of a core once --cpu was lifted"
sl remove spin

# ─── --memory: reclaimed at memory.high, then killed, counted, and started again ──
cat > "$T/grow.lua" <<'LUA'
tick_ms = 200
held = {}
-- Grows by 8M a tick, past memory.high, then asks for more at once than memory.max leaves room for.
function on_tick(dt)
    held[#held + 1] = string.rep(string.char(65 + #held % 26), #held < 6 and 8 * 1024 * 1024 or 96 * 1024 * 1024)
end
LUA
sl create server grow -p $((P+1)) --lua "$T/grow.lua" --memory 64M -s
GPID=""
for i in $(seq 1 50); do GPID=$(field grow pid); [ -n "$GPID" ] && break; sleep 0.1; done
oom() { sed -n "s/^oom_kill //p" "$ROOT/rt-grow/memory.events" 2>/dev/null || echo 0; }
for i in $(seq 1 200); do [ "$(oom)" -ge 1 ] && break; sleep 0.1; done
check '[ "$(oom)" -ge 1 ]' "a runtime growing past --memory 64M was not killed: $(cat $ROOT/rt-grow/memory.events 2>&1 | tr '\n' ' ')"
check '[ "$(sed -n "s/^max //p" $ROOT/rt-grow/memory.events)" -ge 1 ]' "memory.max was never reached before the kill"
np=""
for i in $(seq 1 50); do
    np=$(field grow pid)
    [ -n "$np" ] && [ "$np" != "$GPID" ] && break
    sleep 0.1
done
check '[ -n "$np" ] && [ "$np" != "$GPID" ]' "the killed worker was not started again (pid $GPID -> ${np:-none})"
# Killed at its limit three times in five minutes, it is left failed and the log says to give it more.
for i in $(seq 1 200); do sl ls 2>/dev/null | grep -w grow | has -i failed && break; sleep 0.1; done
check 'sl ls | grep -w grow | has -i failed' "a runtime killed at its --memory again and again is not left failed: $(sl ls | grep -w grow)"
check 'grep -q "grow.*killed at its --memory 3 times in five minutes" "$T/d.log"' "the log does not say why grow was left failed"
check '[ "$(field grow cgroup_oom_kills)" -ge 3 ]' "stats counts $(field grow cgroup_oom_kills) OOM kills, not three"
sl remove grow
for i in $(seq 1 50); do [ -d "$ROOT/rt-grow" ] || break; sleep 0.1; done
check '[ ! -d "$ROOT/rt-grow" ]' "remove left rt-grow behind"

# ─── refusals ───────────────────────────────────────────────────────────────
out=$(sl create cache big -p $((P+2)) --maxmemory 512M --memory 256M 2>&1 || true)
check 'grep -q "is not below --memory" <<<"$out"' "--maxmemory 512M over --memory 256M was taken: $out"
out=$(sl create server tiny -p $((P+3)) --memory 1M 2>&1 || true)
check 'grep -q "below 16M" <<<"$out"' "--memory 1M was taken: $out"
out=$(sl create server frac -p $((P+4)) --cpu 0.001 2>&1 || true)
check 'grep -q "below 0.01" <<<"$out"' "--cpu 0.001 was taken: $out"
sl create server kept -p $((P+5)) --memory 96M --cpu 1.5
check 'sl show kept | has "\"memory\": 100663296" && sl show kept | has "\"cpu\": \"1.5\""' "show does not keep --memory and --cpu: $(sl show kept | grep -E 'memory|cpu')"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
