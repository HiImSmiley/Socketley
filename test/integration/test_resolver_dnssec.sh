#!/usr/bin/env bash
# Integration test: a dns runtime's resolver validates what it resolves, from a root of the test's own whose DS it is
# given as its anchor.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   secure     an address signed down a chain root -> lab. -> example.lab. carries AD; with DO its RRSIG comes too;
#              a CNAME chain the server gives whole in one answer carries AD too (it was SERVFAIL, EDE 12)
#   negative   NXDOMAIN and NODATA in the signed zone carry AD (their NSEC proof checked)
#   insecure   a delegation the parent proves has no DS is answered without AD
#   bogus      a zone whose parent holds a DS of another key is SERVFAIL with an EDE
#   counted    stats says how many were secure, insecure and bogus
#
# Skipped when dig is not installed.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_dnssec
P=$((SL_PORT_BASE+1740))
R=$((SL_PORT_BASE+1741))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

RUNTIMES="rootns labns exns brokenns unsns rs"
cleanup() {
    for r in $RUNTIMES; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in $RUNTIMES; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: the resolver validates ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"

wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }
# The DS line a runtime prints for its zone, as the parent's zone file holds it.
ds_rr() {
    local line owner tag alg dt hex
    line=$("$BIN" dnssec "$1" 2>/dev/null | awk '$3 == "DS" {print; exit}')
    read -r owner _ _ tag alg dt hex <<<"$line"
    [ -n "$hex" ] || return 1
    printf '%s IN DS \\# %d %04x%02x%02x%s\n' "$owner" $((4 + ${#hex} / 2)) "$tag" "$alg" "$dt" "$hex"
}

cat > "$T/example.zone" <<'EOF'
$ORIGIN example.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.32
www        IN A   192.0.2.1
alias      IN CNAME www
hop1       IN CNAME hop2
hop2       IN CNAME www
EOF
cat > "$T/broken.zone" <<'EOF'
$ORIGIN broken.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.33
www        IN A   192.0.2.2
EOF
cat > "$T/unsigned.zone" <<'EOF'
$ORIGIN unsigned.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.34
www        IN A   192.0.2.3
EOF

"$BIN" create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns brokenns -p "$P" --bind 127.0.0.33 --zone "$T/broken.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns unsns -p "$P" --bind 127.0.0.34 --zone "$T/unsigned.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
ex_ds=$(ds_rr exns) || { echo "  FATAL: example.lab has no DS"; exit 2; }
broken_ds=$(ds_rr brokenns) || { echo "  FATAL: broken.lab has no DS"; exit 2; }
# broken.lab's parent holds a DS of example.lab's key under broken.lab's name: no key of the zone matches it.
wrong_ds=$(printf '%s\n' "$ex_ds" | sed 's/^example\.lab\./broken.lab./')

{
    printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.31\n'
    printf 'example IN NS ns1.example\nns1.example IN A 127.0.0.32\n%s\n' "$ex_ds"
    printf 'broken IN NS ns1.broken\nns1.broken IN A 127.0.0.33\n%s\n' "$wrong_ds"
    printf 'unsigned IN NS ns1.unsigned\nns1.unsigned IN A 127.0.0.34\n'
} > "$T/lab.zone"
"$BIN" create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
lab_ds=$(ds_rr labns) || { echo "  FATAL: lab. has no DS"; exit 2; }
{
    printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\n'
    printf 'lab. IN NS ns.lab.\nns.lab. IN A 127.0.0.31\n%s\n' "$lab_ds"
} > "$T/root.zone"
"$BIN" create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.30 127.0.0.31 127.0.0.32 127.0.0.33 127.0.0.34; do
    wait_port "$a" "$P" || { echo "  FATAL: $a never bound"; exit 2; }
done
"$BIN" dnssec rootns 2>/dev/null | awk '$3 == "DS"' > "$T/anchor"
[ -s "$T/anchor" ] || { echo "  FATAL: the root has no DS"; exit 2; }

"$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver never bound"; exit 2; }
q() { dig +tries=1 +time=8 @127.0.0.1 -p "$R" "$@" 2>&1; }

out=$(q +adflag www.example.lab A)
has "a signed address is answered" "$out" "192.0.2.1"
has "with AD" "$out" " ad"
lacks "and without its RRSIG to a client without DO" "$out" "RRSIG"
out=$(q +dnssec www.example.lab A)
has "a client with DO gets the RRSIG" "$out" "RRSIG"
has "and AD" "$out" " ad"
# A chain the zone's server gives whole in one answer: each link and the address validated, AD.
out=$(q +adflag alias.example.lab A)
has "a signed CNAME and its target in one answer" "$out" "192.0.2.1"
has "with AD (not taken for a negative answer without its NSEC)" "$out" " ad"
out=$(q +adflag hop1.example.lab A)
has "a chain of two in one answer, with AD" "$out" " ad"
out=$(q +adflag missing.example.lab A)
has "a signed NXDOMAIN" "$out" "status: NXDOMAIN"
has "is proven, with AD" "$out" " ad"
out=$(q +adflag www.example.lab AAAA)
has "a signed NODATA" "$out" "ANSWER: 0"
has "is proven, with AD" "$out" " ad"
out=$(q +adflag www.unsigned.lab A)
has "a zone without a DS is answered" "$out" "192.0.2.3"
lacks "without AD" "$out" " ad;"
out=$(q +adflag www.broken.lab A)
has "a zone whose DS names no key of it is SERVFAIL" "$out" "status: SERVFAIL"
has "with an Extended DNS Error" "$out" "EDE:"

# A worker reports its figures between turns, so the last answers' may come a moment after them.
for _ in $(seq 1 30); do
    st=$("$BIN" stats rs 2>/dev/null)
    sec=$(awk -F: '$1=="validated_secure"{print $2}' <<<"$st")
    bog=$(awk -F: '$1=="validated_bogus"{print $2}' <<<"$st")
    [ "${sec:-0}" -gt 0 ] && [ "${bog:-0}" -gt 0 ] && break
    sleep 0.1
done
if [ "${sec:-0}" -gt 0 ] && [ "${bog:-0}" -gt 0 ]; then ok "stats counts secure and bogus answers"; else
    bad "stats counts secure and bogus answers" "secure '$sec' bogus '$bog'"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
