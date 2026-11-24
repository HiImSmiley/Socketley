#!/usr/bin/env bash
# Integration test: an RRSIG's signer must hold the name it signs, or a forger names an unsigned zone and is believed.
#
# An on-path attacker (lib_dns_forger.py) sits in front of example.lab's server, and later lab.'s, in a signed lab
# root -> lab. -> example.lab. with unsigned.lab. beside it. The signer field of an RRSIG is the answerer's to write;
# the validator asks the trust of the zone it names, so one naming unsigned.lab. had a forged set judged insecure and
# served (without AD) where it is bogus.
#
#   control    a genuine answer is secure; a forged one with no RRSIG, or one whose signer is the zone itself or an
#              ancestor of it, is SERVFAIL
#   signer     a forged address whose RRSIG names unsigned.lab. as signer is SERVFAIL, not the forged address
#   denial     a forged NXDOMAIN whose only RRSIG names unsigned.lab. is SERVFAIL, not an NXDOMAIN
#   trust      a forged DS for example.lab. signed "by unsigned.lab." -- in lab.'s referral, where the resolver takes the
#              DS from, and as the answer to a DS question -- makes example.lab. bogus, not insecure: its genuine
#              answers are SERVFAIL rather than served without AD, and an unsigned forgery in it is SERVFAIL
# The forger's log shows each forged question reached it (in any case: the resolver asks in 0x20 case), so a pass is
# not a question that went elsewhere.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_forged_signer
P=$((SL_PORT_BASE+1740))
R=$((SL_PORT_BASE+1741))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

# The zones' servers run under a daemon of their own: a resolver asks the zones its own daemon's dns runtimes serve of
# them directly, as their authority (dns_resolve.cpp), which would take the forgers out of its path -- in the daemon's
# feed from its next tick, so whether it did hung on whether that tick came before the resolver started.
ZONES="rootns labns exns unsns"
ZS="$T/zones.sock"
Z() { SOCKETLEY_SOCKET="$ZS" "$BIN" "$@"; }
FORGERS=""
stop_forgers() { for p in $FORGERS; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; FORGERS=""; }
cleanup() {
    stop_forgers
    "$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1
    for r in $ZONES; do Z stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in $ZONES; do Z remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: a signer must hold what it signs ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"
python3 -c 'import dns.message' 2>/dev/null || skip "dnspython is not installed (python3-dnspython)"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"
SOCKETLEY_SOCKET="$ZS" "$BIN" daemon > "$T/zones-daemon.log" 2>&1 &
for _ in $(seq 1 100); do grep -q "daemon started" "$T/zones-daemon.log" 2>/dev/null && break; sleep 0.1; done
grep -q "daemon started" "$T/zones-daemon.log" || { echo "  FATAL: the zones' daemon did not start"; exit 2; }

wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }
ds_rr() {
    local line owner tag alg dt hex
    line=$(Z dnssec "$1" 2>/dev/null | awk '$3 == "DS" {print; exit}')
    read -r owner _ _ tag alg dt hex <<<"$line"
    [ -n "$hex" ] || return 1
    printf '%s IN DS \\# %d %04x%02x%02x%s\n' "$owner" $((4 + ${#hex} / 2)) "$tag" "$alg" "$dt" "$hex"
}

# example.lab's server is 127.0.0.32 and lab.'s 127.0.0.31; the delegations name 127.0.0.36 and 127.0.0.37, where
# a forger relays to them.
cat > "$T/example.zone" <<'EOF'
$ORIGIN example.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.36
www        IN A   192.0.2.1
bank       IN A   192.0.2.9
w1         IN A   192.0.2.11
EOF
cat > "$T/unsigned.zone" <<'EOF'
$ORIGIN unsigned.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.34
www        IN A   192.0.2.3
EOF
Z create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
Z create dns unsns -p "$P" --bind 127.0.0.34 --zone "$T/unsigned.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
wait_port 127.0.0.32 "$P" && wait_port 127.0.0.34 "$P" || { echo "  FATAL: the zones' servers did not bind"; exit 2; }
ex_ds=$(ds_rr exns) || { echo "  FATAL: example.lab has no DS"; exit 2; }
{
    printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.37\n'
    printf 'example IN NS ns1.example\nns1.example IN A 127.0.0.36\n%s\n' "$ex_ds"
    printf 'unsigned IN NS ns1.unsigned\nns1.unsigned IN A 127.0.0.34\n'
} > "$T/lab.zone"
Z create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
wait_port 127.0.0.31 "$P" || { echo "  FATAL: lab.'s server did not bind"; exit 2; }
lab_ds=$(ds_rr labns) || { echo "  FATAL: lab. has no DS"; exit 2; }
{
    printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\n'
    printf 'lab. IN NS ns.lab.\nns.lab. IN A 127.0.0.37\n%s\n' "$lab_ds"
} > "$T/root.zone"
Z create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
wait_port 127.0.0.30 "$P" || { echo "  FATAL: the root's server did not bind"; exit 2; }
Z dnssec rootns 2>/dev/null | awk '$3 == "DS"' > "$T/anchor"
[ -s "$T/anchor" ] || { echo "  FATAL: the root has no DS to anchor"; exit 2; }

# forgers <rules for lab.'s server> -- <rules for example.lab's>: both relays, started afresh, with a fresh resolver.
forgers() {
    local lab=() ex=() side=lab a
    for a in "$@"; do
        if [ "$a" = -- ]; then side=ex; elif [ $side = lab ]; then lab+=("$a"); else ex+=("$a"); fi
    done
    stop_forgers
    "$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1
    python3 "$HERE/lib_dns_forger.py" 127.0.0.37 "$P" 127.0.0.31 "$T/forged.log" "${lab[@]}" & FORGERS="$FORGERS $!"
    python3 "$HERE/lib_dns_forger.py" 127.0.0.36 "$P" 127.0.0.32 "$T/forged.log" "${ex[@]}" & FORGERS="$FORGERS $!"
    wait_port 127.0.0.37 "$P" && wait_port 127.0.0.36 "$P" || { echo "  FATAL: the forgers did not bind"; exit 2; }
    "$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
    wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver did not bind"; exit 2; }
}
# "<status> <ad|-> <answer...>" for a question to the resolver.
ask() {
    local out st ad an
    out=$(dig +tries=1 +time=8 +adflag @127.0.0.1 -p "$R" "$1" "${2:-A}" 2>&1)
    st=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out")
    ad=-; grep -q 'flags:[a-z ]* ad[ ;]' <<<"$out" && ad=ad
    an=$(awk '/ANSWER SECTION/{f=1;next} f&&NF==0{f=0} f{print $NF}' <<<"$out" | tr '\n' ' ')
    echo "${st:-none} $ad ${an% }"
}
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
reached() { grep -qi "^$1 $2 forged$" "$T/forged.log" && ok "$3: the forger was asked" || bad "$3: the forger was asked" "$(cat "$T/forged.log")"; }

: > "$T/forged.log"
forgers -- w2.example.lab./A/6.6.6.6/- w3.example.lab./A/6.6.6.6/example.lab. w4.example.lab./A/6.6.6.6/unsigned.lab. \
    w5.example.lab./A/6.6.6.6/lab. gone.example.lab./A/NXDOMAIN/unsigned.lab.
expect "a genuine answer in the signed zone is secure" "$(ask w1.example.lab)" "NOERROR ad 192.0.2.11"
expect "a forgery with no RRSIG is SERVFAIL" "$(ask w2.example.lab)" "SERVFAIL - "
expect "a forgery signed by its own zone, with a signature of nothing, is SERVFAIL" "$(ask w3.example.lab)" "SERVFAIL - "
expect "a forgery signed by an ancestor that did not sign it is SERVFAIL" "$(ask w5.example.lab)" "SERVFAIL - "
expect "a forgery whose RRSIG names an unsigned zone as its signer is SERVFAIL" "$(ask w4.example.lab)" "SERVFAIL - "
reached w4.example.lab. A "the unsigned signer"
expect "a forged NXDOMAIN whose only RRSIG names an unsigned zone is SERVFAIL" "$(ask gone.example.lab)" "SERVFAIL - "
reached gone.example.lab. A "the forged denial"

# lab.'s DS for example.lab forged, in its referrals and its answer, signed "by unsigned.lab."; example.lab's for bank
# forged with no RRSIG.
: > "$T/forged.log"
forgers "example.lab./DS/1 13 2 0000000000000000000000000000000000000000000000000000000000000000/unsigned.lab." -- \
    bank.example.lab./A/6.6.6.6/-
expect "after a forged DS, the zone is bogus: a genuine answer is SERVFAIL, not served without AD" \
    "$(ask www.example.lab)" "SERVFAIL - "
reached example.lab. DS "the forged DS"
expect "and an unsigned forgery in it is SERVFAIL" "$(ask bank.example.lab)" "SERVFAIL - "
reached bank.example.lab. A "the unsigned forgery"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
