#!/usr/bin/env bash
# Integration test: a resolver whose authority has gone answers from what it kept past its TTL (RFC 8767), and what
# it never had stays SERVFAIL.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   stale      an answer whose TTL ran out, asked again while its zone's server is gone: the old records with TTL 30
#              and Extended DNS Error 3 (Stale Answer), over UDP and TCP, and counted as stale
#   never      a name of that zone never asked before: SERVFAIL, no records made up
#   fresh      a live answer while the server is there carries no EDE 3 and its own TTL; once the server is back the
#              stale answer is replaced by a fresh one with the zone's TTL
#   log        the stale answer logged as st=stale
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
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
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: the resolver's stale answers ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_stale
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
# Made before the lab, so it iterates from the root and does not take example.lab's server from the machine's list.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

q() { dig +tries=1 +time=12 @127.0.0.1 "$@" 2>&1; }
ttl_of() { awk '$4 == "A" {print $2; exit}' <<<"$1"; }

# ── live ────────────────────────────────────────────────────────────────────
out=$(q short.example.lab A +noall +answer +comments)
expect "short.example.lab is answered" "$(awk '$4 == "A" {print $5; exit}' <<<"$out")" "198.18.0.5"
lacks "a live answer carries no stale EDE" "$out" "EDE: 3"
t=$(ttl_of "$out")
if [ -n "$t" ] && [ "$t" -le 5 ]; then ok "with its own TTL ($t)"; else bad "with its own TTL" "'$t'"; fi
q www.example.lab A >/dev/null

# ── the authority gone ──────────────────────────────────────────────────────
"$BIN" stop labex >/dev/null 2>&1
for _ in $(seq 1 50); do ss -lun | grep -q '127.0.0.42:53 ' || break; sleep 0.1; done
sleep 6   # short's TTL of 5 runs out
out=$(q short.example.lab A +noall +answer +comments)
expect "past its TTL with the server gone, the kept answer" "$(awk '$4 == "A" {print $5; exit}' <<<"$out")" "198.18.0.5"
expect "given with TTL 30" "$(ttl_of "$out")" 30
has "and EDE 3, Stale Answer" "$out" "EDE: 3"
out=$(q +tcp short.example.lab A +noall +answer +comments)
expect "over TCP alike" "$(awk '$4 == "A" {print $5; exit}' <<<"$out") $(ttl_of "$out")" "198.18.0.5 30"
out=$(q never.example.lab A)
has "a name of the zone never asked: SERVFAIL" "$out" "status: SERVFAIL"
expect "and no records made up" "$(grep -c '^never' <<<"$(q never.example.lab A +noall +answer)")" 0
st=0
for _ in $(seq 1 20); do
    st=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="cache_stale"{print $2}')
    [ "${st:-0}" -ge 2 ] && break; sleep 0.25
done
if [ "${st:-0}" -ge 2 ]; then ok "the stale answers counted ($st)"; else bad "the stale answers counted" "cache_stale ${st:-none}"; fi
sleep 1.5
logf=$(find "$HOME" -path '*rs.resolver/querylog-0/*' -name '*.log' | head -1)
if [ -n "$logf" ] && grep -aq 'q=short.example.lab. t=1 rc=NOERROR st=stale' "$logf"; then ok "and logged as st=stale"; else
    bad "and logged as st=stale" "$(grep -ao 'q=short[^ ]* t=1 rc=[A-Z]* st=[a-z]*' "$logf" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; fi

# ── the authority back ──────────────────────────────────────────────────────
"$BIN" start labex >/dev/null 2>&1
lab_wait 127.0.0.42 53 || { echo "  FATAL: labex never came back"; exit 2; }
got="" ede=""
for _ in $(seq 1 30); do
    out=$(q short.example.lab A +noall +answer +comments)
    got=$(ttl_of "$out")
    case "$out" in *"EDE: 3"*) ede=1 ;; *) ede=0 ;; esac
    [ "$ede" = 0 ] && [ -n "$got" ] && [ "$got" -le 5 ] && break
    sleep 1
done
expect "once the server is back, a fresh answer without EDE 3" "$ede" 0
if [ -n "$got" ] && [ "$got" -le 5 ]; then ok "with the zone's own TTL ($got)"; else bad "with the zone's own TTL" "'$got'"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
