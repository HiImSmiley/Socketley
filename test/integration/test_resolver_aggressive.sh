#!/usr/bin/env bash
# Integration test: a resolver answers from the NSEC and NSEC3 records it validated (RFC 8198), and asks no more.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   NSEC       example.lab, signed by the lab's own dns runtime: forty names under its wildcard *.many after one, twenty
#              names it does not have after one, and five types www has not after one, each a question of its own,
#              cost a handful of upstream questions in all and are answered secure (AD): the wildcard's address,
#              NXDOMAIN, NODATA; a wildcard's new name answered as a cache hit, from what its proof wrote there
#   NSEC3      the same of n3.lab, signed with NSEC3 by lib_nsec3_zone.py, whose own log counts what it is asked
#   TTL        a synthesised negative answer's records live no longer than the SOA's minimum, 5 s here, though the
#              SOA itself has a TTL of 300 and n3.lab's NSEC3 records say 300
#   insecure   island.lab, signed with NSEC3 too but with no DS in its parent, is insecure: each of its names is asked
#              of it, none answered from its records, none with AD
#
# A benchmark measured this: validated misses below a signed wildcard at 7,276/s where Knot, which answers them from
# the cached proof, gave 173,766/s; each answer cost an upstream question and a validation.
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
at_most() { if [ "$2" -le "$3" ]; then ok "$1 ($2)"; else bad "$1" "$2, more than $3"; fi; }
at_least() { if [ "$2" -ge "$3" ]; then ok "$1 ($2)"; else bad "$1" "$2, fewer than $3"; fi; }

echo "=== Integration: answers from the validated denial (RFC 8198) ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import dns.dnssec, cryptography' 2>/dev/null || {
    echo "  SKIP: dnspython and cryptography are required for the NSEC3 zone"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate resolver_aggressive
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# Two zones of lib_nsec3_zone.py: n3.lab with its DS in lab., island.lab without.
for a in 127.0.0.44 127.0.0.45; do ip addr add "$a/32" dev lo 2>/dev/null; done
python3 "$HERE/lib_nsec3_zone.py" 127.0.0.44 n3.lab. "$T/n3.log" "$T/n3.ds" 5 300 >/dev/null 2>"$T/n3.err" &
PIDS+=($!)
python3 "$HERE/lib_nsec3_zone.py" 127.0.0.45 island.lab. "$T/island.log" "$T/island.ds" >/dev/null 2>"$T/island.err" &
PIDS+=($!)
for _ in $(seq 1 100); do [ -s "$T/n3.ds" ] && [ -s "$T/island.ds" ] && lab_wait 127.0.0.44 53 && lab_wait 127.0.0.45 53 && break; sleep 0.1; done
[ -s "$T/n3.ds" ] || { echo "  FATAL: the NSEC3 zone did not come up: $(tail -3 "$T/n3.err")"; exit 2; }
export LAB_TLD_EXTRA="n3 IN NS ns.n3
ns.n3 IN A 127.0.0.44
$(cat "$T/n3.ds")
island IN NS ns.island
ns.island IN A 127.0.0.45"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
# One shard, whose counts `stats` gives: each shard keeps the denial records it learnt itself.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }

# The questions sent so far, counted in a file since a question is often asked in a subshell.
echo 0 > "$T/sent"
sent() { echo $(( $(cat "$T/sent") + $1 )) > "$T/sent"; }
# A figure of rs's from a snapshot that has seen every question sent: a worker's figures reach the daemon on its own
# tick, so a read straight after a burst may be from before it.
st() {
    local want s v
    want=$(cat "$T/sent")
    for _ in $(seq 1 150); do
        s=$("$BIN" stats rs 2>/dev/null)
        v=$(sed -n 's/^resolver_queries://p' <<<"$s" | tr -d ' ')
        [ "${v:-0}" -ge "$want" ] && break
        sleep 0.2
    done
    sed -n "s/^$1://p" <<<"$s" | tr -d ' '
}
q() { sent 1; dig +dnssec +tries=1 +time=5 @127.0.0.1 "$@" 2>&1; }
# Of the names `fmt` makes for 1..n, how many come back with `want` and the AD bit, asked by one dig in turn, so a
# burst takes a fraction of the 5 s the lab's denial records live.
burst() {
    local want=$1 n=$2 fmt=$3 t=$4 i
    for i in $(seq 1 "$n"); do echo "${fmt//%d/$i} $t"; done > "$T/batch"
    sent "$n"
    dig +dnssec +tries=1 +time=5 @127.0.0.1 -f - < "$T/batch" 2>&1 |
        awk -v want="$want" '/^;; ->>HEADER/ {if (seen && ok && ad) c++; seen=1; ok=0; ad=0}
            /^;; flags:/ && / ad[ ;]/ {ad=1}  index($0, want) {ok=1}  END {if (seen && ok && ad) c++; print c+0}'
}

# ── NSEC: example.lab ──────────────────────────────────────────────────────
expect "a name under example.lab's wildcard: its address, secure" \
    "$(q x0.many.example.lab A | grep -c 'flags:.* ad\|^x0.many.example.lab..*A.198.18.2.1')" 2
u0=$(st upstream_queries)
expect "forty more names under it: each the wildcard's address with AD" \
    "$(burst '198.18.2.1' 40 'x%d.many.example.lab' A)" 40
at_most "and a handful of upstream questions for all forty" "$(( $(st upstream_queries) - u0 ))" 4
# Answered where the cache's hits are: written into the cache from the denial records and read back with the batch,
# not through a question under way and a reply of its own.
h0=$(st cache_hits)
expect "ten more names under it: the wildcard's address with AD" "$(burst '198.18.2.1' 10 'y%d.many.example.lab' A)" 10
at_least "each answered as a cache hit, from the records written for it" "$(( $(st cache_hits) - h0 ))" 10
q nope0.example.lab A >/dev/null
u0=$(st upstream_queries)
expect "twenty names example.lab does not have: NXDOMAIN with AD" "$(burst 'status: NXDOMAIN' 20 'nope%d.example.lab' A)" 20
at_most "and a handful of upstream questions for all twenty" "$(( $(st upstream_queries) - u0 ))" 4
q www.example.lab TXT >/dev/null
u0=$(st upstream_queries)
good=0
for t in MX SRV CAA HINFO NAPTR; do
    out=$(q www.example.lab "$t")
    grep -q 'status: NOERROR' <<<"$out" && grep -q 'ANSWER: 0' <<<"$out" && grep -q 'flags:.* ad' <<<"$out" && good=$((good + 1))
done
expect "five types www does not have: NODATA with AD" "$good" 5
at_most "and at most one upstream question for the five" "$(( $(st upstream_queries) - u0 ))" 1
out=$(q nope99.example.lab A)
ttls=$(awk '/AUTHORITY SECTION/{f=1;next} f && NF>=5 && $4 ~ /^(SOA|NSEC)$/ {print $2}' <<<"$out" | sort -n | tail -1)
at_most "a synthesised NXDOMAIN's SOA and NSEC records live no longer than the SOA's minimum, 5 s" "${ttls:-999}" 5
at_least "the resolver says what it answered from its denial records" "$(st synthesized)" 60

# ── NSEC3: n3.lab ──────────────────────────────────────────────────────────
expect "a name under n3.lab's wildcard: its address, secure" \
    "$(q x0.many.n3.lab A | grep -c 'flags:.* ad\|^x0.many.n3.lab..*A.198.18.3.2')" 2
n0=$(wc -l < "$T/n3.log")
expect "forty more names under it: each the wildcard's address with AD" "$(burst '198.18.3.2' 40 'x%d.many.n3.lab' A)" 40
# Under NSEC3 each name's next closer name hashes to a span of its own, so at most one question a span of the seven.
at_most "and n3.lab asked at most one question a span for all forty" "$(( $(wc -l < "$T/n3.log") - n0 ))" 7
n0=$(wc -l < "$T/n3.log")
expect "twenty names n3.lab does not have: NXDOMAIN with AD" "$(burst 'status: NXDOMAIN' 20 'nope%d.n3.lab' A)" 20
at_most "and n3.lab asked at most one question a span" "$(( $(wc -l < "$T/n3.log") - n0 ))" 7
q www.n3.lab TXT >/dev/null
n0=$(wc -l < "$T/n3.log")
good=0
for t in MX SRV CAA HINFO NAPTR; do
    out=$(q www.n3.lab "$t")
    grep -q 'status: NOERROR' <<<"$out" && grep -q 'ANSWER: 0' <<<"$out" && grep -q 'flags:.* ad' <<<"$out" && good=$((good + 1))
done
expect "five types www.n3.lab does not have: NODATA with AD" "$good" 5
at_most "and n3.lab asked nothing for the five" "$(( $(wc -l < "$T/n3.log") - n0 ))" 0
# n3.lab's NSEC3 records say 300 s and its SOA's minimum 5: an answer made from them lives 5.
out=$(q nope99.n3.lab A)
ttls=$(awk '/AUTHORITY SECTION/{f=1;next} f && NF>=5 && $4 ~ /^(SOA|NSEC3)$/ {print $2}' <<<"$out" | sort -n | tail -1)
at_most "a synthesised NXDOMAIN's NSEC3 records, which say 300 s, live no longer than the SOA's minimum, 5 s" "${ttls:-999}" 5

# ── an insecure zone ───────────────────────────────────────────────────────
q nope0.island.lab A >/dev/null
i0=$(wc -l < "$T/island.log")
nx=0; ad=0
for i in $(seq 1 10); do
    out=$(q "nope$i.island.lab" A)
    grep -q 'status: NXDOMAIN' <<<"$out" && nx=$((nx + 1))
    grep -q 'flags:.* ad' <<<"$out" && ad=$((ad + 1))
done
expect "island.lab, signed but with no DS above it: ten names it does not have, NXDOMAIN" "$nx" 10
expect "none of them with AD" "$ad" 0
at_least "and every one of them asked of it, none answered from its records" "$(( $(wc -l < "$T/island.log") - i0 ))" 10

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
