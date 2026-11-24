#!/usr/bin/env bash
# Integration test: the resolver's filter against a real AdGuard Home, the same rules and the same questions to both.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   rules        one list of AdGuard syntax -- `||name^` and the names below it, `|name^` alone, `@@` allowing,
#                $important over an allow, $badfilter taking a rule away, $dnstype, $client, $denyallow,
#                $dnsrewrite to an address and to NXDOMAIN, a regex, a hosts line, and a name blocked as a CNAME's
#                target -- given to the resolver as --blocklist and to AdGuard Home as its user rules
#   answers      for every question of the list, the rcode and the answer's addresses are AdGuard Home's (both answer a
#                blocked name 0.0.0.0 or ::, as AdGuard Home's default blocking mode and the resolver's null do)
#
# Both forward to one unfiltered resolver of the lab, so the names and their records are the same for both.
# SKIP without `AdGuardHome` (adguard.com/adguard-home, a single binary).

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

echo "=== Integration: the filter against AdGuard Home ==="
for c in dig AdGuardHome; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
for a in 127.0.0.6 127.0.0.7; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate dns_filter_vs_agh
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in up flt $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in up flt $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

cat > "$T/rules.txt" <<'EOF'
||ads.example.lab^
@@||fine.ads.example.lab^
||tracker.example.lab^
||plain.example.lab^$dnstype=AAAA
|wild.example.lab^
/^host[0-9]\./
||www.example.lab^$important
@@||www.example.lab^
||notads.example.lab^
||notads.example.lab^$badfilter
||ads-free.example.lab^$dnsrewrite=10.0.0.9
||x.wild.example.lab^$dnsrewrite=NXDOMAIN
||mail.example.lab^$client=127.0.0.1
||sip.example.lab^$client=10.9.9.9
||other.lab^$denyallow=www.other.lab
0.0.0.0 short.example.lab
EOF

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns up -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
# AdGuard Home trusts its own rules; the resolver lets a list send a name to an address only when the policy says
# `trust` it (a list taken over must not redirect a bank), so the policy says so here.
printf 'trust %s\n' "$T/rules.txt" > "$T/flt.policy"
"$BIN" create dns flt -p 53 --bind 127.0.0.6 --recursion local --forward 127.0.0.1 --blocklist "$T/rules.txt" \
    --policy "$T/flt.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 && lab_wait 127.0.0.6 53 || { echo "  FATAL: the resolvers never bound"; exit 2; }
# The list is read once the runtime serves; the comparison starts once all its rules are in.
for _ in $(seq 1 100); do
    [ "$("$BIN" stats flt 2>/dev/null | awk -F: '$1=="list_compiles"{print $2; exit}')" -ge 1 ] 2>/dev/null && break; sleep 0.1
done

mkdir -p "$T/agh"
{
    cat <<Y
http:
  address: 127.0.0.1:3077
users: []
dns:
  bind_hosts:
    - 127.0.0.7
  port: 53
  ratelimit: 0
  upstream_dns:
    - 127.0.0.1:53
  bootstrap_dns:
    - 127.0.0.1:53
  fallback_dns: []
  cache_size: 0
  enable_dnssec: false
  use_private_ptr_resolvers: false
querylog:
  enabled: false
statistics:
  enabled: false
filters: []
whitelist_filters: []
filtering:
  filtering_enabled: true
  protection_enabled: true
  blocking_mode: default
  parental_enabled: false
  safebrowsing_enabled: false
schema_version: 29
user_rules:
Y
    sed "s/'/''/g; s/.*/  - '&'/" "$T/rules.txt"
} > "$T/agh/AdGuardHome.yaml"
(cd "$T/agh" && exec AdGuardHome --no-check-update -w "$T/agh" -c "$T/agh/AdGuardHome.yaml" > "$T/agh.out" 2>&1) &
PIDS+=($!)
lab_wait 127.0.0.7 53 || { echo "  FATAL: AdGuard Home never bound: $(tail -3 "$T/agh.out")"; exit 2; }
for _ in $(seq 1 100); do
    dig -b 127.0.0.1 +tries=1 +time=1 @127.0.0.7 tracker.example.lab A +short 2>/dev/null | grep -q '^0\.0\.0\.0$' && break; sleep 0.1
done

# An answer as compared: the rcode and the answer's addresses, sorted (CNAMEs and TTLs aside).
seen() {
    local out rc
    # From 127.0.0.1, which --recursion local is (and $client names): a question to 127.0.0.6 would come from it.
    out=$(dig -b 127.0.0.1 +tries=1 +time=5 @"$1" "$2" "$3" 2>&1)
    rc=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out" | head -1)
    printf '%s %s' "$rc" "$(dig -b 127.0.0.1 +tries=1 +time=5 +noall +answer @"$1" "$2" "$3" 2>/dev/null |
        awk '$4 == "A" || $4 == "AAAA" { print $5 }' | sort | tr '\n' ' ')"
}

while read -r n t; do
    [ -n "$n" ] || continue
    a=$(seen 127.0.0.6 "$n" "$t"); b=$(seen 127.0.0.7 "$n" "$t")
    if [ -z "${a%% *}" ]; then bad "$n $t" "no answer from the resolver"
    elif [ "$a" = "$b" ]; then ok "$n $t: $a"
    else bad "$n $t: as AdGuard Home" "resolver '$a' -- AdGuard Home '$b'"; fi
done <<'EOF'
ads.example.lab A
sub.ads.example.lab A
deep.sub.ads.example.lab AAAA
fine.ads.example.lab A
ads-free.example.lab A
notads.example.lab A
tracker.example.lab A
cloak.example.lab A
plain.example.lab A
plain.example.lab AAAA
x.plain.example.lab AAAA
wild.example.lab A
x.wild.example.lab A
host1.example.lab A
host2.example.lab A
www.example.lab A
mail.example.lab A
sip.example.lab A
www.other.lab A
ns.other.lab A
short.example.lab A
example.lab MX
EOF

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
