#!/usr/bin/env bash
# Integration test: AdGuard's DNS modifiers, patterns and expressions, list trust, and the triggers beside the question's
# name, as a client of the resolver sees them.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   modifiers  $dnstype blocks one type only; $ctag one group only; $important wins over an exception; $badfilter takes
#              a rule away; a pattern and an expression block what they match
#   rewrite    $dnsrewrite to an address answers with it from a list the policy trusts, with the block answer from one
#              it does not; $dnsrewrite=NXDOMAIN from either
#   triggers   @ip: an answer holding a listed address is blocked (CNAME cloaking to it too); @client: a listed client is
#   blocked whatever it asks
#   counts     `lists` says how many rules have modifiers and how many rewrites were dropped as untrusted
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

echo "=== Integration: list modifiers, trust and triggers through the resolver ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_filter_mod
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
for a in 10.250.0.40 10.250.0.66; do ip addr add "$a/32" dev lo 2>/dev/null; done

cat > "$T/plain.txt" <<'EOF'
||www.example.lab^$dnstype=AAAA
||mail.example.lab^$ctag=kids
||sip.example.lab^$important
@@||sip.example.lab^
||host1.example.lab^
||host1.example.lab^$badfilter
||ad*.example.lab^
/^chain[0-9]\./
||plain.example.lab^$dnsrewrite=192.0.2.80
||short.example.lab^$dnsrewrite=NXDOMAIN
@ip 198.18.0.71/32
@client 10.250.0.66/32
EOF
printf '||host2.example.lab^$dnsrewrite=192.0.2.81\n' > "$T/trusted.txt"
printf 'group kids\nclient 10.250.0.40 kids\ntrust %s\n' "$T/trusted.txt" > "$T/p.policy"

q() { local from=$1; shift; dig +tries=1 +time=4 -b "$from" @127.0.0.1 "$@" +short 2>/dev/null | tail -1; }
rc() { local from=$1; shift; dig +tries=1 +time=4 -b "$from" @127.0.0.1 "$@" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion 127.0.0.0/8,10.250.0.0/24 --blocklist "$T/plain.txt,$T/trusted.txt" \
    --policy "$T/p.policy" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 2

# ── modifiers ───────────────────────────────────────────────────────────────
expect "\$dnstype=AAAA: A answered" "$(q 127.0.0.1 www.example.lab A)" "198.18.0.1"
expect "and AAAA blocked" "$(q 127.0.0.1 www.example.lab AAAA)" "::"
expect "\$ctag=kids: a kid blocked" "$(q 10.250.0.40 mail.example.lab A)" "0.0.0.0"
expect "and another client not" "$(q 127.0.0.1 mail.example.lab A)" "198.18.0.25"
expect "\$important wins over the exception" "$(q 127.0.0.1 sip.example.lab A)" "0.0.0.0"
expect "\$badfilter takes the rule away" "$(q 127.0.0.1 host1.example.lab A)" "198.18.0.77"
expect "a pattern blocks what it matches" "$(q 127.0.0.1 ads.example.lab A)" "0.0.0.0"
expect "and not what it does not" "$(q 127.0.0.1 notads.example.lab A)" "198.18.0.69"
expect "an expression blocks what it matches" "$(q 127.0.0.1 chain2.example.lab A)" "0.0.0.0"

# ── rewrite ─────────────────────────────────────────────────────────────────
expect "a rewrite from an untrusted list: the block answer" "$(q 127.0.0.1 plain.example.lab A)" "0.0.0.0"
expect "from a trusted list: its address" "$(q 127.0.0.1 host2.example.lab A)" "192.0.2.81"
expect "\$dnsrewrite=NXDOMAIN" "$(rc 127.0.0.1 short.example.lab A)" "NXDOMAIN"

# ── triggers ────────────────────────────────────────────────────────────────
expect "@ip: an answer holding the address blocked" "$(q 127.0.0.1 tracker.example.lab A)" "0.0.0.0"
expect "and a CNAME to it too" "$(q 127.0.0.1 cloak.example.lab A)" "0.0.0.0"
expect "@client: that client blocked whatever it asks" "$(q 10.250.0.66 wild.example.lab A)" "0.0.0.0"
expect "another client not" "$(q 127.0.0.1 wild.example.lab A)" "198.18.0.72"

# ── counts ──────────────────────────────────────────────────────────────────
l=$("$BIN" rs lists 2>/dev/null)
has "lists counts the rules with modifiers" "$l" "with modifiers or patterns"
has "and the rewrites dropped as untrusted" "$l" "1 \$dnsrewrite addresses dropped (not trusted)"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
