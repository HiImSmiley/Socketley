#!/usr/bin/env bash
# Integration test: each way DNSSEC breaks, answered with the Extended DNS Error RFC 8914 names for it; and delv
# validating the resolver's DO answers itself.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   secure       www.good. and NXDOMAIN under good. carry AD
#   bogus        SERVFAIL with: an expired signature EDE 7, one not yet valid EDE 8, a DS with no DNSKEY EDE 9, an
#                unsigned answer EDE 10, a key without the Zone Key flag EDE 11, NXDOMAIN with no NSEC EDE 12, an
#                altered signature EDE 6
#   insecure     a DS of an algorithm or a digest nobody knows: answered without AD, EDE 1 and EDE 2
#   CD           a bogus answer asked with CD comes back, unvalidated, as the authority gave it
#   delv         delv, given the root's anchor, finds the resolver's answer for www.good. fully validated and the
#                expired one failing (SKIP without delv, package bind9-dnsutils)
#
# The zones are lib_broken_zones.py's (dnspython): a root on 127.0.0.60, every child on 127.0.0.61.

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
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: DNSSEC broken each way, and its EDE ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
python3 -c 'import dns.dnssec, cryptography' 2>/dev/null ||
    { echo "  SKIP: dnspython and cryptography are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for a in 127.0.0.60 127.0.0.61; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_dnssec_broken
T="$SOCKETLEY_TMPD"
ZONES=""
cleanup() {
    [ -n "$ZONES" ] && kill "$ZONES" 2>/dev/null
    "$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT

python3 "$HERE/lib_broken_zones.py" "$T" 127.0.0.60 127.0.0.61 > "$T/zones.out" 2>&1 &
ZONES=$!
for _ in $(seq 1 100); do grep -q ready "$T/zones.out" 2>/dev/null && break; sleep 0.1; done
[ -s "$T/anchor" ] || { echo "  FATAL: the zones did not come up: $(tail -3 "$T/zones.out")"; exit 2; }

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.60:53" SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }

q() { dig +tries=1 +time=8 +dnssec "$@" 2>&1; }
st() { sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$1" | head -1; }
ede() { sed -n 's/.*EDE: \([0-9]*\).*/\1/p' <<<"$1" | head -1; }
ad() { grep -q 'flags:[^;]* ad[ ;]' <<<"$1" && echo AD || echo -; }

out=$(q @127.0.0.1 www.good A)
has "good: answered" "$out" "192.0.2.1"
[ "$(ad "$out")" = AD ] && ok "good: AD" || bad "good: AD" "$out"
out=$(q @127.0.0.1 nope.good A)
[ "$(st "$out") $(ad "$out")" = "NXDOMAIN AD" ] && ok "good: NXDOMAIN with AD" || bad "good: NXDOMAIN with AD" "$out"

while read -r zone want_st want_ede what; do
    [ -n "$zone" ] || continue
    name=www.$zone; [ "$zone" = nonsec ] && name=nope.nonsec
    out=$(q @127.0.0.1 "$name" A)
    got="$(st "$out") EDE $(ede "$out")"
    if [ "$got" = "$want_st EDE $want_ede" ]; then ok "$zone ($what): $got"; else bad "$zone ($what)" "got '$got', want '$want_st EDE $want_ede'"; fi
done <<'EOF'
expired SERVFAIL 7 a signature expired
future SERVFAIL 8 a signature not yet valid
nokey SERVFAIL 9 DS but no DNSKEY
nosig SERVFAIL 10 an answer without its RRSIG
nozonebit SERVFAIL 11 a key without the Zone Key flag
nonsec SERVFAIL 12 NXDOMAIN without NSEC
badsig SERVFAIL 6 an altered signature
EOF
for z in unsupalg:1 unsupdigest:2; do
    zone=${z%%:*} code=${z#*:}
    out=$(q @127.0.0.1 "www.$zone" A)
    has "$zone: answered" "$out" "192.0.2.1"
    lacks "$zone: no AD" "$(grep 'flags:' <<<"$out")" " ad"
    [ "$(ede "$out")" = "$code" ] && ok "$zone: EDE $code" || bad "$zone: EDE $code" "$(ede "$out")"
done
has "CD: a bogus answer comes back unvalidated" "$(q +cd @127.0.0.1 www.expired A)" "192.0.2.1"

if command -v delv >/dev/null 2>&1; then
    read -r _ _ _ tag alg dt hex < "$T/anchor"
    printf 'trust-anchors {\n    . static-ds %s %s %s "%s";\n};\n' "$tag" "$alg" "$dt" "$hex" > "$T/delv.keys"
    has "delv: www.good. fully validated through the resolver" \
        "$(delv -a "$T/delv.keys" @127.0.0.1 www.good A 2>&1)" "fully validated"
    lacks "delv: www.expired. not" "$(delv -a "$T/delv.keys" @127.0.0.1 www.expired A 2>&1)" "fully validated"
else
    echo "  SKIP: delv is required for its part (package bind9-dnsutils)"
fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
