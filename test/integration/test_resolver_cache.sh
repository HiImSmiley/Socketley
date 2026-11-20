#!/usr/bin/env bash
# Integration test: what a resolver's cache does, seen from a client: the second answer comes from it with its TTL
# counted down, a negative answer is kept for its SOA's minimum and no longer, --maxmemory bounds it, an edit of the
# running runtime keeps it, and every shard of a sharded one answers alike.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a second question that goes upstream again (upstream_queries moves) or comes back with the full TTL
#   * a negative answer not kept at all, or kept past the lesser of its SOA's TTL and minimum (5 s here)
#   * a name between that is no cut asked minimised again for every name below it: two questions upstream, not one
#   * a cache that grows past --maxmemory: the first of 30,000 names still a hit after the rest
#   * an edit that restarts the run and drops the cache: the next question goes upstream
#   * shards that answer one name differently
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

echo "=== Integration: the resolver's cache ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_cache
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs small sh $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs small sh $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

q() { dig +tries=1 +time=5 @"${AT:-127.0.0.1}" "$@" 2>&1; }
# A figure of a runtime's stats, summed over its shards, once it holds still: a worker reports its figures every
# 250 ms, so a read right after a question may be of the report before it.
stat_once() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k {s+=$2} END {print s+0}'; }
stat_of() { local a b i; a=$(stat_once "$1" "$2"); for i in $(seq 1 20); do
        sleep 0.3; b=$(stat_once "$1" "$2"); [ "$a" = "$b" ] && break; a=$b; done; echo "$a"; }

# ── a hit ───────────────────────────────────────────────────────────────────
first=$(q www.example.lab A +noall +answer | awk '{print $2; exit}')
expect "the first answer has the zone's TTL" "$first" 300
up=$(stat_of rs upstream_queries)
hits=$(stat_of rs cache_hits)
sleep 2.2
second=$(q www.example.lab A +noall +answer | awk '{print $2; exit}')
expect "the second asks nothing upstream" "$(stat_of rs upstream_queries)" "$up"
expect "it is a cache hit" "$(stat_of rs cache_hits)" "$((hits + 1))"
if [ -n "$second" ] && [ "$second" -lt 300 ] && [ "$second" -ge 296 ]; then ok "its TTL is counted down"; else
    bad "its TTL is counted down" "ttl '$second'"; fi

# ── DO ──────────────────────────────────────────────────────────────────────
# The lab is not signed, so the answer a DO client is given is the plain one, from the cache like anyone's.
hits=$(stat_of rs cache_hits)
q www.example.lab A +dnssec >/dev/null
q www.example.lab A +dnssec >/dev/null
expect "a DO client of an unsigned zone: both from the cache" "$(stat_of rs cache_hits)" "$((hits + 2))"

# ── a negative answer ───────────────────────────────────────────────────────
neg=$(q nope.example.lab A +noall +authority | awk '$4=="SOA"{print $2; exit}')
expect "an NXDOMAIN lives as long as its SOA's minimum" "$neg" 5
up=$(stat_of rs upstream_queries)
has "asked again at once it is the cache's" "$(q nope.example.lab A)" "status: NXDOMAIN"
expect "nothing went upstream for it" "$(stat_of rs upstream_queries)" "$up"
sleep 6
has "past its minimum it is asked again" "$(q nope.example.lab A)" "status: NXDOMAIN"
if [ "$(stat_of rs upstream_queries)" -gt "$up" ]; then ok "and goes upstream"; else
    bad "and goes upstream" "upstream_queries stayed at $up"; fi

# ── a name between that is no cut ──────────────────────────────────────────
# many.example.lab holds only a wildcard below it: asked minimised once, it is known to be no cut after that.
has "a name below an empty one is answered" "$(q +short m1.many.example.lab A)" "198.18.2.1"
up=$(stat_of rs upstream_queries)
has "and the next one below it" "$(q +short m2.many.example.lab A)" "198.18.2.1"
expect "which asks one question upstream, not the empty name again" "$(stat_of rs upstream_queries)" "$((up + 1))"

# ── --maxmemory ─────────────────────────────────────────────────────────────
"$BIN" create dns small -p 53 --bind 127.0.0.2 --recursion local --maxmemory 1M --no-logs -s >/dev/null 2>&1
lab_wait 127.0.0.2 53 || { echo "  FATAL: small never bound"; exit 2; }
# 30,000 names under a wildcard, each its own entry: far more than a ring of one MiB holds.
python3 - <<'PY'
import socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
def ask(i):
    name = b"n%d.many.example.lab" % i
    q = struct.pack("!HHHHHH", i & 0xFFFF, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(l)]) + l for l in name.split(b".")) + b"\0" + struct.pack("!HH", 1, 1)
    s.sendto(q, ("127.0.0.2", 53))
for start in range(0, 30000, 200):
    for i in range(start, start + 200):
        ask(i)
    got = 0
    end = time.time() + 5
    while got < 200 and time.time() < end:
        try:
            s.recvfrom(4096); got += 1
        except socket.timeout:
            break
PY
up=$(stat_of small upstream_queries)
q_at() { AT=127.0.0.2 q +short "$1" A; }
expect "the newest name is still a hit" "$(q_at n29999.many.example.lab)" "198.18.2.1"
expect "asking nothing upstream" "$(stat_of small upstream_queries)" "$up"
expect "the first name was pushed out and is asked again" "$(q_at n0.many.example.lab)" "198.18.2.1"
if [ "$(stat_of small upstream_queries)" -gt "$up" ]; then ok "upstream"; else bad "upstream" "upstream_queries stayed $up"; fi
bytes=$(stat_of small cache_bytes)
if [ "$bytes" -le $((1 << 20)) ] && [ "$bytes" -gt $((1 << 19)) ]; then ok "the cache holds no more than --maxmemory"; else
    bad "the cache holds no more than --maxmemory" "cache_bytes $bytes"; fi

# ── an edit ─────────────────────────────────────────────────────────────────
q www.example.lab A >/dev/null
up=$(stat_of rs upstream_queries)
"$BIN" edit rs --rate-limit 500 >/dev/null 2>&1
expect "an edit leaves the runtime running" "$("$BIN" ls 2>/dev/null | awk '$2=="rs"{print ($0 ~ /Up/)}')" 1
expect "and the answer is still the cache's" "$(q +short www.example.lab A)" "198.18.0.1"
expect "nothing went upstream after the edit" "$(stat_of rs upstream_queries)" "$up"

# ── shards ──────────────────────────────────────────────────────────────────
"$BIN" create dns sh -p 53 --bind 127.0.0.3 --recursion local --shards 4 --no-logs -s >/dev/null 2>&1
lab_wait 127.0.0.3 53 || { echo "  FATAL: sh never bound"; exit 2; }
sleep 1
answers=$(for i in $(seq 1 40); do AT=127.0.0.3 q +short chain1.example.lab A | tail -1; done | sort | uniq -c | awk '{print $1, $2}')
expect "forty questions over four shards get one answer" "$answers" "40 198.18.0.1"
per_shard=$("$BIN" stats sh 2>/dev/null | awk -F: '$1=="resolver_queries"{n++} END{print n+0}')
expect "four shards answer" "$per_shard" 4

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
