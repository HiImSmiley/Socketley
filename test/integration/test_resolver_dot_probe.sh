#!/usr/bin/env bash
# Integration test: --dot-probe, opportunistic encryption to authoritative servers (RFC 9539).
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   probe     a resolver with --dot-probe probes each authority it asks on port 853 (TLS and QUIC) beside the question
#             over 53; an authority that serves DoT is then asked over TLS, its certificate unchecked (self-signed
#             here, for no name the resolver knows), and the answers stay right
#   doq       an authority that serves DoQ as well is asked over QUIC first
#   fallback  an authority whose 853 goes away: the next question still answered (over 53), the failure counted
#   none      without --dot-probe nothing is probed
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
atleast() { if [ "${2:-0}" -ge "$3" ] 2>/dev/null; then ok "$1"; else bad "$1" "got '${2:-}', want >= $3"; fi; }
# A worker publishes its figures every quarter second: a figure is waited for, two seconds at most.
soon() { local r=$1 k=$2 min=$3 i v; for i in $(seq 1 20); do v=$(st "$r" "$k"); [ "${v:-0}" -ge "$min" ] 2>/dev/null && break; sleep 0.1; done; echo "${v:-}"; }

echo "=== Integration: --dot-probe (RFC 9539) ==="
for c in dig openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_dot_probe
T="$SOCKETLEY_TMPD"
RS="home home2 home3"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# A self-signed certificate for a name nobody asks for: an unauthenticated session takes it all the same.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=whatever.invalid" \
    -keyout "$T/auth.key" -out "$T/auth.pem" >/dev/null 2>&1

# A figure summed over the shards' sections of `stats`; empty when no shard has it.
st() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{s+=$2; n++} END{if (n) print s}'; }
q() { dig +tries=1 +time=5 @127.0.0.1 -p "$1" "$2" A +short 2>/dev/null | tail -1; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# example.lab's server made again with the flags given: lab_up's own, and whatever 853 it is to serve.
labex() {
    "$BIN" stop labex >/dev/null 2>&1
    "$BIN" remove labex >/dev/null 2>&1
    "$BIN" create dns labex -p 53 --bind 127.0.0.42 --zone "$T/example.zone,$T/rev.zone" --proxy none --rrl 0 "$@" -s \
        >/dev/null 2>&1
    lab_wait 127.0.0.42 53
}
# example.lab's server also speaks DoT on 853; other.lab's does not.
labex --dot 853 --tls --cert "$T/auth.pem" --key "$T/auth.key"
lab_wait 127.0.0.42 853 tcp || { echo "  FATAL: labex's DoT never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }

# ── probe, then DoT ─────────────────────────────────────────────────────────
"$BIN" create dns home -p 53 --bind 127.0.0.1 --recursion local --dot-probe --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
expect "the first answer, over 53 while 853 is probed" "$(q 53 www.example.lab)" "198.18.0.1"
sleep 2
atleast "each authority asked was probed" "$(soon home authority_dot_probes 2)" 2
atleast "example.lab's DoT probe answered" "$(soon home authority_dot_probe_ok 1)" 1
conns_before=$(st labex dot_conns)
expect "the next name, asked over DoT" "$(q 53 mail.example.lab)" "198.18.0.25"
expect "and another" "$(q 53 sip.example.lab)" "198.18.0.60"
atleast "questions went to the authority over DoT" "$(soon home authority_dot_queries 2)" 2
# An authoritative runtime counts its DoT connections (dot_queries counts a resolver's own clients' questions).
expect "one session kept for them: the probe's" "$(( $(soon labex dot_conns 1) - ${conns_before:-0} ))" "0"
expect "no DoQ: labex has none" "$(st home authority_doq_queries)" "0"
# other.lab's server has no 853: its names are answered over 53 and never asked encrypted.
expect "an authority without 853 answered over 53" "$(q 53 www.other.lab)" "198.18.1.7"

# ── fallback: 853 goes away ─────────────────────────────────────────────────
labex || { echo "  FATAL: labex did not come back"; exit 2; }
expect "a name asked after 853 went away is still answered" "$(q 53 host1.example.lab)" "198.18.0.77"
atleast "the failure counted" "$(soon home authority_dot_failed 1)" 1
sleep 0.5
before=$(st home authority_dot_queries)
expect "and the next goes over 53 at once" "$(q 53 host2.example.lab)" "198.18.0.78"
sleep 0.5
expect "nothing more asked over DoT" "$(st home authority_dot_queries)" "$before"

# ── DoQ first where it answers ──────────────────────────────────────────────
labex --dot 853 --doq 853 --tls --cert "$T/auth.pem" --key "$T/auth.key"
lab_wait 127.0.0.42 853 udp || { echo "  FATAL: labex's DoQ never bound"; exit 2; }
"$BIN" create dns home2 -p 5302 --bind 127.0.0.1 --recursion local --dot-probe --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5302 || { echo "  FATAL: home2 never bound"; exit 2; }
expect "home2's first answer" "$(q 5302 www.example.lab)" "198.18.0.1"
sleep 2
expect "the next over DoQ" "$(q 5302 mail.example.lab)" "198.18.0.25"
atleast "asked over QUIC" "$(soon home2 authority_doq_queries 1)" 1
atleast "labex took a DoQ connection" "$(soon labex doq_conns 1)" 1

# ── without --dot-probe ─────────────────────────────────────────────────────
"$BIN" create dns home3 -p 5303 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 5303 || { echo "  FATAL: home3 never bound"; exit 2; }
expect "home3 answers" "$(q 5303 www.example.lab)" "198.18.0.1"
sleep 0.5
expect "and probes nothing" "$(st home3 authority_dot_probes)" "0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
