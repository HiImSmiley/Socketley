#!/usr/bin/env bash
# Integration test: the shards of a resolver answer from one cache, which outlives a shard that dies, is counted once,
# and is written to one snapshot.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a cache a shard: a name one shard resolved is resolved again by each other shard it is asked through, so forty
#     questions over four shards send it upstream more than once
#   * a cache that goes with a shard: the shard killed and started again asks upstream for names the others still have
#   * hits counted once a shard: cache_hits moving by more than the questions asked
#   * the cache's size added up over the shards: /metrics' socketley_dns_cache_bytes four times what one shard says,
#     or shards that each say a different size
#   * a snapshot a shard: cache-<shard>.snap written at the stop, or one left from an older build kept or not read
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

echo "=== Integration: a resolver's shards share one cache ==="
for c in dig curl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_shards_share_cache
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in sh $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in sh $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
PM=9464
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"
lab_env
daemon_start "$BIN"
"$BIN" create dns sh -p 53 --bind 127.0.0.1 --recursion local --shards 4 --no-logs -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# Each question from a port of its own, which the kernel hashes to one of the four shards.
ask40() { local i; for i in $(seq 1 40); do dig +tries=1 +time=5 @127.0.0.1 +short "$1" A | tail -1; done | sort | uniq -c |
    awk '{print $1, $2}'; }
# A figure summed over the shards, once it holds still: each shard reports every 250 ms.
stat_once() { "$BIN" stats sh 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }
stat_of() { local a b i; a=$(stat_once "$1"); for i in $(seq 1 20); do
        sleep 0.3; b=$(stat_once "$1"); [ "$a" = "$b" ] && break; a=$b; done; echo "$a"; }
# One figure of each shard's section, "shard value" a line.
per_shard() { "$BIN" stats sh 2>/dev/null | awk -F: -v k="$1" '/^\[shard /{s=$0; gsub(/[^0-9]/, "", s)} $1==k {print s, $2}'; }
# The pids of the processes serving 127.0.0.1:53, the four shards and nothing of the lab's.
shard_pids() { ss -Hlunp 'src 127.0.0.1:53' 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u; }

# ── warm: the delegations down to example.lab, in whichever shard asks first ──
expect "forty questions over four shards get one answer" "$(ask40 www.example.lab)" "40 198.18.0.1"
sleep 1
expect "four shards answer" "$(per_shard resolver_queries | grep -c .)" 4

# ── one name, asked through every shard ───────────────────────────────────
up=$(stat_of upstream_queries)
hits=$(stat_of cache_hits)
before=$(per_shard resolver_queries)
expect "a new name asked forty times is answered alike" "$(ask40 host1.example.lab)" "40 198.18.0.77"
moved=$(join <(echo "$before" | sort) <(per_shard resolver_queries | sort) | awk '$3 > $2 {n++} END {print n+0}')
if [ "$moved" -ge 2 ]; then ok "the questions reached $moved shards"; else bad "the questions reached more than one shard" "$moved"; fi
expect "and went upstream once, for the shard that asked first" "$(stat_of upstream_queries)" "$((up + 1))"
expect "every other question a hit, counted once" "$(stat_of cache_hits)" "$((hits + 39))"

# ── one figure of one cache ─────────────────────────────────────────────────
bytes=$(per_shard cache_bytes | awk '{print $2}' | sort -u)
if [ "$(echo "$bytes" | grep -c .)" -eq 1 ] && [ "${bytes:-0}" -gt 0 ]; then ok "every shard says the one cache's size ($bytes)"
else bad "every shard says the one cache's size" "$(per_shard cache_bytes | tr '\n' ' ')"; fi
m=""
for _ in $(seq 1 40); do
    m=$(curl -s -m 8 "http://127.0.0.1:$PM/metrics")
    grep -q 'socketley_dns_cache_bytes{name="sh"}' <<<"$m" && break
    sleep 0.25
done
val() { awk -v k="$1" 'index($0, k) == 1 {print $2; exit}' <<<"$m"; }
expect "/metrics gives the cache's size once, not a shard's times four" "$(val 'socketley_dns_cache_bytes{name="sh"}')" \
    "$(per_shard cache_bytes | awk '{print $2}' | sort -n | tail -1)"
expect "and its hits once a question" "$(val 'socketley_dns_cache_lookups_total{name="sh",result="hit"}')" \
    "$(stat_of cache_hits)"

# ── a shard killed ──────────────────────────────────────────────────────────
pids=$(shard_pids)
expect "four processes serve it" "$(echo "$pids" | grep -c .)" 4
victim=$(echo "$pids" | head -1)
[ -n "$victim" ] && kill -9 "$victim"
for _ in $(seq 1 120); do
    now=$(shard_pids)
    [ "$(echo "$now" | grep -c .)" -eq 4 ] && ! echo "$now" | grep -qx "$victim" && break
    sleep 0.25
done
if [ "$(echo "$now" | grep -c .)" -eq 4 ] && ! echo "$now" | grep -qx "$victim"; then ok "the killed shard ($victim) is started again"
else bad "the killed shard is started again" "serving: $(echo "$now" | tr '\n' ' ')"; fi
# Its replacement reports on an interval; the sums are read once it has.
sleep 1.5
up=$(stat_of upstream_queries)
hits=$(stat_of cache_hits)
expect "the name asked through every shard again" "$(ask40 host1.example.lab)" "40 198.18.0.77"
expect "goes upstream from none, the new shard's included" "$(stat_of upstream_queries)" "$up"
expect "forty hits" "$(stat_of cache_hits)" "$((hits + 40))"
expect "no shard kept a cache of its own" "$(grep -c 'keeps a cache of its own\|keeps its own' "$SOCKETLEY_DLOG")" 0

# ── one snapshot ────────────────────────────────────────────────────────────
dir=$(find "$HOME" -type d -name 'sh.resolver' 2>/dev/null | head -1)
"$BIN" stop sh >/dev/null 2>&1
for _ in $(seq 1 100); do [ -s "$dir/cache.snap" ] && break; sleep 0.1; done
sleep 0.5
expect "stopped, it writes one cache.snap" "$([ -s "$dir/cache.snap" ] && echo yes)" yes
expect "and no snapshot a shard" "$(ls "$dir" | grep -c '^cache-[0-9]*\.snap$')" 0
# What an older build left: shard 0's snapshot, read in place of cache.snap once, and another shard's, gone unread.
mv "$dir/cache.snap" "$dir/cache-0.snap"
: > "$dir/cache-3.snap"
"$BIN" start sh >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver did not start again"; exit 2; }
sleep 1.5
loaded=$(per_shard snapshot_loaded | awk '$2 > 0 {print $1}' | tr '\n' ' ')
expect "shard 0 alone brings the cache back, from cache-0.snap" "$loaded" "0 "
expect "and leaves no snapshot a shard behind" "$(ls "$dir" | grep -c '^cache-[0-9]*\.snap$')" 0
up=$(stat_of upstream_queries)
expect "the name it had is answered by every shard" "$(ask40 host1.example.lab)" "40 198.18.0.77"
expect "from the cache, upstream asked nothing" "$(stat_of upstream_queries)" "$up"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
