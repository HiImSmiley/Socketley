#!/usr/bin/env bash
# Integration test: a truncated answer's TCP retry to an authority goes on one connection kept for that server, and a
# server that closes after each answer is asked again on a new one.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   kept      two names whose answers do not fit UDP, asked one after the other: both answered whole over TCP, on one
#             connection (upstream_tcp 2, upstream_tcp_connects 1)
#   closed    an authority that truncates over UDP and closes its TCP connection after each answer: every name still
#             answered, a connection each
#
# The authorities are lib_lab_dns.sh's example.lab (records too large for UDP added) and lib_wire_authority.py.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: TCP to authorities, kept and pipelined ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
daemon_isolate resolver_upstream_tcp
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# Two names of 3 KB of TXT each: too large for the 1232 bytes a UDP answer may have.
big=""
for i in $(seq 1 12); do big+=" \"$(printf 'x%.0s' $(seq 1 250))\""; done
export LAB_EXAMPLE_EXTRA="big1 IN TXT$big
big2 IN TXT$big"
ip addr add 127.0.0.73/32 dev lo 2>/dev/null
python3 "$HERE/lib_wire_authority.py" 127.0.0.73 tc.lab "$T/tc.log" tc 2>"$T/tc.err" &
PIDS+=($!)
for _ in $(seq 1 100); do [ -e "$T/tc.log.ready" ] && break; sleep 0.1; done
export LAB_TLD_EXTRA="tc IN NS ns.tc
ns.tc IN A 127.0.0.73"
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
# A worker's counters reach `stats` a moment after they move: read until two reads agree.
st_once() { "$BIN" stats rs 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }
st() { local a b i; a=$(st_once "$1"); for i in $(seq 1 20); do
        sleep 0.3; b=$(st_once "$1"); [ "$a" = "$b" ] && break; a=$b; done; echo "$a"; }
# The TXT data of an answer over TCP from the resolver, its length in bytes.
txt_len() { dig +tries=1 +time=8 +tcp @127.0.0.1 "$1" TXT +short 2>/dev/null | tr -d '" \n' | wc -c; }

# ── kept ────────────────────────────────────────────────────────────────────
# The delegation learnt first, so what follows are the two answers alone.
dig +tries=1 +time=5 @127.0.0.1 www.example.lab A +short >/dev/null 2>&1
tcp0=$(st upstream_tcp); conn0=$(st upstream_tcp_connects)
expect "big1 answered whole" "$(txt_len big1.example.lab)" "3000"
expect "big2 answered whole" "$(txt_len big2.example.lab)" "3000"
expect "asked over TCP twice" "$(( $(st upstream_tcp) - ${tcp0:-0} ))" "2"
expect "on one connection" "$(( $(st upstream_tcp_connects) - ${conn0:-0} ))" "1"

# ── closed after each answer ────────────────────────────────────────────────
conn1=$(st upstream_tcp_connects)
for n in one two three; do
    expect "$n.tc.lab answered after a TC" "$(dig +tries=1 +time=8 @127.0.0.1 "$n.tc.lab" A +short 2>/dev/null | tail -1)" \
        "198.18.9.1"
done
expect "each over TCP" "$(grep -c ' tcp$' "$T/tc.log")" "3"
expect "a connection each, the closed one not kept" "$(( $(st upstream_tcp_connects) - ${conn1:-0} ))" "3"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
