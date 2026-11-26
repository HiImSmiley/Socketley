#!/usr/bin/env bash
# Integration test: a resolver validates a wildcard's expansion in an NSEC3 zone by the span over the next closer name
# alone, as RFC 5155 7.2.6 gives it, and an NSEC3 zone's denials as before.
#
# What it would catch: the proof of an expansion looked for an NSEC3 record matching the closest encloser, which an
# expansion does not carry (the encloser is what its RRSIG's labels say); it was found only when the span over the
# next closer name happened to begin at the encloser's hash, so most names under an NSEC3 zone's wildcard were
# answered SERVFAIL; and a type the wildcard does not have, which a validator took to need the wildcard covered, was
# SERVFAIL for every name under it. n3z.lab here is signed by lib_nsec3_zone.py with NSEC3 records of TTL 0, so none is kept to answer
# from (RFC 8198) and every name is asked and validated.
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

echo "=== Integration: an NSEC3 zone's wildcard, validated ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import dns.dnssec, cryptography' 2>/dev/null || {
    echo "  SKIP: dnspython and cryptography are required for the NSEC3 zone"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate resolver_nsec3_wild
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

ip addr add 127.0.0.46/32 dev lo 2>/dev/null
python3 "$HERE/lib_nsec3_zone.py" 127.0.0.46 n3z.lab. "$T/n3z.log" "$T/n3z.ds" 0 >/dev/null 2>"$T/n3z.err" &
PIDS+=($!)
for _ in $(seq 1 100); do [ -s "$T/n3z.ds" ] && lab_wait 127.0.0.46 53 && break; sleep 0.1; done
[ -s "$T/n3z.ds" ] || { echo "  FATAL: the NSEC3 zone did not come up: $(tail -3 "$T/n3z.err")"; exit 2; }
export LAB_TLD_EXTRA="n3z IN NS ns.n3z
ns.n3z IN A 127.0.0.46
$(cat "$T/n3z.ds")"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }

# Of the names `fmt` makes for 1..n, how many come back with `want` and the AD bit, asked by one dig in turn.
count() {
    local fmt=$1 n=$2 want=$3 t=$4 i
    for i in $(seq 1 "$n"); do echo "${fmt//%d/$i} $t"; done > "$T/batch"
    dig +dnssec +tries=1 +time=5 @127.0.0.1 -f - < "$T/batch" 2>&1 |
        awk -v want="$want" '/^;; ->>HEADER/ {if (seen && ok && ad) n++; seen=1; ok=0; ad=0}
            /^;; flags:/ && / ad[ ;]/ {ad=1}  index($0, want) {ok=1}  END {if (seen && ok && ad) n++; print n+0}'
}
expect "twenty names under n3z.lab's wildcard: each its address, secure" \
    "$(count 'w%d.many.n3z.lab' 20 '198.18.3.2' A)" 20
expect "ten names n3z.lab does not have: NXDOMAIN, secure" "$(count 'gone%d.n3z.lab' 10 'status: NXDOMAIN' A)" 10
expect "a type www.n3z.lab does not have: NODATA, secure" "$(count 'www.n3z.lab' 1 'ANSWER: 0' TXT)" 1
# RFC 5155 7.2.5: the encloser, the span over the next closer name and the wildcard's own record without the type.
expect "a type the wildcard does not have, of names under it: NODATA, secure" \
    "$(count 'x%d.many.n3z.lab' 5 'ANSWER: 0' TXT)" 5
expect "every one of them asked of n3z.lab, none answered from what is kept" \
    "$(grep '^w[0-9]*\.many\.n3z\.lab\. A$' "$T/n3z.log" | sort -u | wc -l)" 20

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
