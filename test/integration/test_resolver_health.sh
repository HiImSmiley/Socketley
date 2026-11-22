#!/usr/bin/env bash
# Integration test: a resolver's health for anycast -- the file BIRD's or FRR's script reads, the stats line, the
# series, and the example script that turns the file into an announcement.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   up        a resolver whose question to the root answers writes "up" to <resolver>/health, healthy:1 in stats,
#             socketley_dns_healthy 1 on /metrics
#   down      the root gone: "down" after three failed checks, with the reason (its daemon.events note is held down
#             with the other dns events, test_resolver_events.sh)
#   back      the root back: "up" again after two good checks
#   stop      a stopping resolver writes "down" (stopping) first
#   script    examples/dns/anycast-health.sh enables and disables BIRD's protocol as the file says (a fake birdc)
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: a resolver's health for anycast ==="
for c in dig curl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_health
T="$SOCKETLEY_TMPD"
SCRIPT_PID=""
cleanup() {
    [ -n "$SCRIPT_PID" ] && kill "$SCRIPT_PID" 2>/dev/null
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
PM=9465
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --health -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }

health=""
for _ in $(seq 1 100); do health=$(find "$HOME" -path '*/dns/rs.resolver/health' 2>/dev/null | head -1); [ -n "$health" ] && break; sleep 0.1; done
[ -n "$health" ] || { echo "  FATAL: no health file"; exit 2; }
first() { head -n1 "$health" 2>/dev/null; }
wait_for() { local want=$1 secs=$2 i; for i in $(seq 1 $((secs * 2))); do [ "$(first)" = "$want" ] && return 0; sleep 0.5; done; return 1; }

# ── up ──────────────────────────────────────────────────────────────────────
wait_for up 15
expect "the file says up" "$(first)" "up"
has "with the reason" "$(cat "$health")" "reason the root's SOA answered in"
has "and when it was checked" "$(cat "$health")" "checked "
# Shard 0 alone says it.
for _ in $(seq 1 20); do [ "$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="healthy"{print $2}')" = 1 ] && break; sleep 0.25; done
expect "healthy:1 in stats" "$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="healthy"{print $2}')" "1"
for _ in $(seq 1 20); do
    m=$(curl -s -m 8 "http://127.0.0.1:$PM/metrics")
    grep -q 'socketley_dns_healthy{name="rs"} 1' <<<"$m" && break
    sleep 0.5
done
has "socketley_dns_healthy 1 on /metrics" "$m" 'socketley_dns_healthy{name="rs"} 1'
expect "readable by a BGP daemon's script" "$(stat -c %a "$health")" "644"

# ── the example script, a fake birdc beside it ──────────────────────────────
mkdir -p "$T/bin"
printf '#!/bin/sh\necho "$*" >> "%s/birdc.log"\n' "$T" > "$T/bin/birdc"
chmod +x "$T/bin/birdc"
state=${health%/dns/rs.resolver/health}
PATH="$T/bin:$PATH" SOCKETLEY_STATE_DIR="$state" "$ROOT/examples/dns/anycast-health.sh" bird rs 192.0.2.53/32 \
    > "$T/script.log" 2>&1 &
SCRIPT_PID=$!
for _ in $(seq 1 40); do [ -s "$T/birdc.log" ] && break; sleep 0.25; done
expect "the script enabled the anycast protocol" "$(tail -1 "$T/birdc.log" 2>/dev/null)" "enable anycast"

# ── down: the root goes away ────────────────────────────────────────────────
"$BIN" stop labroot >/dev/null 2>&1
if wait_for down 90; then ok "the file says down once the root stopped answering"; else
    bad "the file says down once the root stopped answering" "$(cat "$health")"; fi
has "with why" "$(cat "$health")" "reason the root's SOA:"
for _ in $(seq 1 20); do [ "$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="healthy"{print $2}')" = 0 ] && break; sleep 0.25; done
expect "healthy:0 in stats" "$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="healthy"{print $2}')" "0"
for _ in $(seq 1 40); do [ "$(tail -1 "$T/birdc.log" 2>/dev/null)" = "disable anycast" ] && break; sleep 0.25; done
expect "the script disabled it" "$(tail -1 "$T/birdc.log" 2>/dev/null)" "disable anycast"

# ── back ────────────────────────────────────────────────────────────────────
"$BIN" start labroot >/dev/null 2>&1
lab_wait 127.0.0.40 53
if wait_for up 60; then ok "up again once the root answers"; else bad "up again once the root answers" "$(cat "$health")"; fi

# ── stop ────────────────────────────────────────────────────────────────────
"$BIN" stop rs >/dev/null 2>&1
wait_for down 5
expect "a stopped resolver says down" "$(first)" "down"
has "because it stopped" "$(cat "$health")" "reason stopping"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
