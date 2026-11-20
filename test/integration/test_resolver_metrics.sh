#!/usr/bin/env bash
# Integration test: a resolver's figures on /metrics, under the families of the catalog.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   families   the cache's lookups by result, validations by result, blocked, upstream questions, the cache's bytes,
#              each with its TYPE; queries by transport with dot among them, a DoT question counted as DoT alone
#   values     a miss, a hit and a block of the test's own counted where they belong
#   tops       the names asked most and blocked most in `stats`, with their counts, and in no series of /metrics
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

echo "=== Integration: a resolver's metrics ==="
for c in dig curl kdig openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_metrics
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
PM=9464
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=rs.lab" \
    -addext "subjectAltName=DNS:rs.lab" -keyout "$T/rs.key" -out "$T/rs.pem" >/dev/null 2>&1
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
printf '||ads.example.lab^\n' > "$T/ads.txt"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --blocklist "$T/ads.txt" --dot 853 --tls \
    --cert "$T/rs.pem" --key "$T/rs.key" -s >/dev/null 2>&1
lab_wait 127.0.0.1 853 tcp || { echo "  FATAL: the resolver never bound"; exit 2; }
sleep 1.5
dig +tries=1 +time=5 @127.0.0.1 www.example.lab A >/dev/null 2>&1   # a miss
dig +tries=1 +time=5 @127.0.0.1 www.example.lab A >/dev/null 2>&1   # a hit
dig +tries=1 +time=5 @127.0.0.1 ads.example.lab A >/dev/null 2>&1   # a block
for _ in 1 2 3; do kdig +tls +tls-ca="$T/rs.pem" +tls-hostname=rs.lab +time=5 +retry=0 @127.0.0.1 -p 853 \
    mail.example.lab A >/dev/null 2>&1; done
m=""
for _ in $(seq 1 40); do
    m=$(curl -s -m 8 "http://127.0.0.1:$PM/metrics")
    grep -q 'socketley_dns_queries_total{name="rs",transport="dot"} 3' <<<"$m" && break
    sleep 0.25
done
val() { awk -v k="$1" 'index($0, k) == 1 {print $2; exit}' <<<"$m"; }
for f in "socketley_dns_cache_lookups_total counter" "socketley_dns_validations_total counter" \
         "socketley_dns_blocked_total counter" "socketley_dns_upstream_queries_total counter" \
         "socketley_dns_cache_bytes gauge" "socketley_dns_jobs_busy gauge" "socketley_dns_list_rules gauge"; do
    has "# TYPE ${f% *} ${f#* }" "$m" "# TYPE $f"
done
expect "hits counted as hits: www once over UDP, mail twice over DoT" "$(val 'socketley_dns_cache_lookups_total{name="rs",result="hit"}')" 3
if [ "$(val 'socketley_dns_cache_lookups_total{name="rs",result="miss"}')" -ge 1 ] 2>/dev/null; then
    ok "and a miss as a miss"; else bad "and a miss as a miss" "$(grep cache_lookups <<<"$m")"; fi
expect "the block counted" "$(val 'socketley_dns_blocked_total{name="rs"}')" 1
if [ "$(val 'socketley_dns_upstream_queries_total{name="rs"}')" -ge 1 ] 2>/dev/null; then
    ok "the upstream questions counted"; else bad "the upstream questions counted" "$(grep upstream_queries <<<"$m")"; fi
expect "the list's rules as a gauge" "$(val 'socketley_dns_list_rules{name="rs"}')" 1
expect "three DoT questions under transport=dot" "$(val 'socketley_dns_queries_total{name="rs",transport="dot"}')" 3
expect "and not under tcp as well" "$(val 'socketley_dns_queries_total{name="rs",transport="tcp"}')" 0
expect "three udp" "$(val 'socketley_dns_queries_total{name="rs",transport="udp"}')" 3
# The histograms: every upstream exchange and every question the cache did not hold, and no hit among them.
has "# TYPE socketley_dns_upstream_rtt_seconds histogram" "$m" "# TYPE socketley_dns_upstream_rtt_seconds histogram"
up=$(val 'socketley_dns_upstream_queries_total{name="rs"}')
expect "an upstream round trip timed for each question sent upstream" \
    "$(val 'socketley_dns_upstream_rtt_seconds_count{name="rs"}')" "$up"
expect "the slowest bucket holds them all" "$(val 'socketley_dns_upstream_rtt_seconds_bucket{name="rs",le="+Inf"}')" "$up"
has "# TYPE socketley_dns_resolve_duration_seconds histogram" "$m" "# TYPE socketley_dns_resolve_duration_seconds histogram"
expect "a resolution timed for each miss (www, mail), none for the hits" \
    "$(val 'socketley_dns_resolve_duration_seconds_count{name="rs"}')" 2
sum=$(val 'socketley_dns_resolve_duration_seconds_sum{name="rs"}')
if awk -v s="$sum" 'BEGIN{exit !(s > 0 && s < 10)}'; then ok "and their time summed ($sum s)"; else bad "and their time summed" "'$sum'"; fi
# Extended errors by code: the block's 15.
has "# TYPE socketley_dns_ede_total counter" "$m" "# TYPE socketley_dns_ede_total counter"
expect "an answer with EDE 15 (Blocked) counted under its code" "$(val 'socketley_dns_ede_total{name="rs",code="15"}')" 1
expect "and no code it was not given" "$(grep -c 'socketley_dns_ede_total{name="rs",code="3"}' <<<"$m")" 0

# The tops are stats lines, read from the same snapshot the scrape above waited for, and no series.
st=$("$BIN" stats rs 2>/dev/null)
expect "stats names the names asked most, with their counts" "$(grep '^top_name:' <<<"$st" | head -2 | tr '\n' '|')" \
    "top_name:mail.example.lab. 3|top_name:www.example.lab. 2|"
expect "and the names blocked most" "$(grep '^top_blocked:' <<<"$st" | tr '\n' '|')" "top_blocked:ads.example.lab. 1|"
expect "neither is a series of /metrics" "$(grep -c 'top_name\|top_blocked' <<<"$m")" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
