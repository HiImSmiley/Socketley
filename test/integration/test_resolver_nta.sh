#!/usr/bin/env bash
# Integration test: what a validating resolver trusts besides the root -- negative trust anchors (RFC 7646), islands of
# trust from --trust-anchor -- and what it tells about its own anchors: the root key sentinel (RFC 8509); with the
# NXDOMAIN cut (RFC 8020) beside them.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   nta       a zone made bogus is SERVFAIL; `nta add` has it answered without AD; `nta del` SERVFAIL again; an NTA
#             `--for 2s` runs out by itself; `anchors` and `nta list` show it; socketley_dns_negative_trust_anchors
#   island    a signed zone under an unsigned delegation: insecure without --trust-anchor, secure (AD) with its DS in
#             the file; a file with a line that does not read refuses the start
#   sentinel  root-key-sentinel-is-ta-<the anchor's tag> answered, is-ta of another tag SERVFAIL, not-ta of the anchor's
#             SERVFAIL, not-ta of another answered
#   cut       below a name that does not exist, NXDOMAIN at once: nxdomain_cut counted, nothing asked upstream
#   own       a zone of the machine no parent delegates (home.lan), made after the resolver started: answered from its
#             runtime without AD, never SERVFAIL; `anchors` names it as the machine's own (it was SERVFAIL, EDE 10,
#             until the resolver restarted)
#
# Everything is asked of the lab of lib_lab_dns.sh, signed: nothing goes to the internet.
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

echo "=== Integration: NTAs, islands of trust, the root sentinel, the NXDOMAIN cut ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_nta
T="$SOCKETLEY_TMPD"
RS="rs island bad labex2 labother2 homelan"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

st() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{s+=$2; n++} END{if (n) print s}'; }
rc() { dig +tries=1 +time=5 +dnssec @127.0.0.1 -p "$1" "${@:2}" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }
ad() { dig +tries=1 +time=5 +dnssec @127.0.0.1 -p "$1" "${@:2}" 2>/dev/null | grep -c 'flags:.* ad'; }

# The daemon passes its environment on as it starts: the anchor's path before, its file written by lab_up after.
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
tag=$(awk '{print $4; exit}' "$T/anchor")
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
# The machine's zones (the lab's runtimes) as the resolver's first tick reads them, before anything is cached of them.
for _ in $(seq 1 25); do [ "$(st rs machine_zones_read)" -ge 1 ] 2>/dev/null && break; sleep 0.2; done
expect "the signed lab validates" "$(ad 53 www.example.lab A)" "1"

# ── sentinel ────────────────────────────────────────────────────────────────
other=$(( (tag + 1) % 65536 ))
s5() { printf '%05d' "$1"; }
expect "is-ta of the anchor's tag answered" "$(rc 53 "root-key-sentinel-is-ta-$(s5 "$tag").many.example.lab" A)" "NOERROR"
expect "is-ta of another tag SERVFAIL" "$(rc 53 "root-key-sentinel-is-ta-$(s5 "$other").many.example.lab" A)" "SERVFAIL"
expect "not-ta of the anchor's tag SERVFAIL" "$(rc 53 "root-key-sentinel-not-ta-$(s5 "$tag").many.example.lab" A)" "SERVFAIL"
expect "not-ta of another tag answered" "$(rc 53 "root-key-sentinel-not-ta-$(s5 "$other").many.example.lab" A)" "NOERROR"

# ── the NXDOMAIN cut ────────────────────────────────────────────────────────
expect "a name that does not exist" "$(rc 53 nope.example.lab A)" "NXDOMAIN"
# A worker publishes its figures every quarter second; what the first question set going settles first.
sleep 1.5
up=$(st rs upstream_queries)
sleep 1
expect "nothing more asked meanwhile" "$(st rs upstream_queries)" "$up"
expect "a name below it: NXDOMAIN" "$(rc 53 a.b.nope.example.lab A)" "NXDOMAIN"
sleep 0.6
expect "without asking upstream" "$(st rs upstream_queries)" "$up"
if [ "$(st rs nxdomain_cut)" -ge 1 ] 2>/dev/null; then ok "counted as nxdomain_cut"; else bad "counted as nxdomain_cut" "$(st rs nxdomain_cut)"; fi

# ── NTA: example.lab served by a runtime of another name, signed under its own new keys, so lab.'s DS no longer
# matches ──
"$BIN" stop labex >/dev/null 2>&1; "$BIN" remove labex >/dev/null 2>&1
"$BIN" create dns labex2 -p 53 --bind 127.0.0.42 --zone "$T/example.zone,$T/rev.zone" --dnssec --proxy none --rrl 0 -s \
    >/dev/null 2>&1
lab_wait 127.0.0.42 53
"$BIN" rs flush >/dev/null 2>&1
expect "a bogus zone is SERVFAIL" "$(rc 53 mail.example.lab A)" "SERVFAIL"
"$BIN" rs nta add example.lab --for 2h >/dev/null 2>&1
sleep 1.5
"$BIN" rs flush >/dev/null 2>&1
expect "under an NTA, answered" "$(rc 53 mail.example.lab A)" "NOERROR"
expect "without AD" "$(ad 53 mail.example.lab A)" "0"
has "anchors shows the NTA" "$("$BIN" rs anchors 2>/dev/null)" "example.lab.	negative until"
has "nta list shows it" "$("$BIN" rs nta list 2>/dev/null)" "example.lab"
expect "counted as an NTA" "$(st rs nta)" "1"
"$BIN" rs nta del example.lab >/dev/null 2>&1
sleep 1.5
"$BIN" rs flush >/dev/null 2>&1
expect "nta del: SERVFAIL again" "$(rc 53 mail.example.lab A)" "SERVFAIL"
"$BIN" rs nta add example.lab --for 5s >/dev/null 2>&1
sleep 1.5
"$BIN" rs flush >/dev/null 2>&1
expect "a short NTA in force" "$(rc 53 sip.example.lab A)" "NOERROR"
sleep 5
"$BIN" rs flush >/dev/null 2>&1
expect "and run out by itself" "$(rc 53 sip.example.lab A)" "SERVFAIL"

# ── island: other.lab signed, its parent holding no DS ──────────────────────
"$BIN" stop labother >/dev/null 2>&1; "$BIN" remove labother >/dev/null 2>&1
"$BIN" create dns labother2 -p 53 --bind 127.0.0.43 --zone "$T/other.zone" --dnssec --proxy none --rrl 0 -s >/dev/null 2>&1
lab_wait 127.0.0.43 53
"$BIN" dnssec labother2 2>/dev/null | awk '$3 == "DS" && $1 == "other.lab." {print; exit}' > "$T/island.anchors"
[ -s "$T/island.anchors" ] || { echo "  FATAL: no DS for other.lab"; exit 2; }
"$BIN" rs flush >/dev/null 2>&1
expect "without an anchor of its own, other.lab is insecure" "$(ad 53 www.other.lab A)" "0"
"$BIN" create dns island -p 5310 --bind 127.0.0.1 --recursion local --trust-anchor "$T/island.anchors" -s >/dev/null 2>&1
lab_wait 127.0.0.1 5310 || { echo "  FATAL: island never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
expect "with its DS from --trust-anchor, secure" "$(ad 5310 www.other.lab A)" "1"
has "anchors names the zone's anchor" "$("$BIN" island anchors 2>/dev/null)" "other.lab.	DS"
printf 'other.lab. IN DS what is this\n' > "$T/bad.anchors"
out=$("$BIN" create dns bad -p 5311 --bind 127.0.0.1 --recursion local --trust-anchor "$T/bad.anchors" -s 2>&1)
sleep 1
has "a line that does not read refuses the start" "$out $(grep -i 'trust-anchor' "$SOCKETLEY_DLOG" | tail -2)" "--trust-anchor"
expect "and nothing listens" "$(ss -lun | grep -c '127.0.0.1:5311 ')" "0"

# ── own: the machine's zone under a TLD nobody delegates, made after the resolver ──
printf '$ORIGIN home.lan.\n$TTL 60\n@ IN SOA ns h 1 60 60 60 60\n  IN NS ns\nns IN A 127.0.0.44\nnas IN A 192.168.1.20\n' \
    > "$T/home.lan.zone"
ip addr add 127.0.0.44/32 dev lo 2>/dev/null
"$BIN" create dns homelan -p 53 --bind 127.0.0.44 --zone "$T/home.lan.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
lab_wait 127.0.0.44 53 || bad "the home.lan runtime binds" "-"
got=""
for _ in $(seq 1 30); do got=$(rc 53 nas.home.lan A); [ "$got" = NOERROR ] && break; sleep 0.2; done
expect "a zone of the machine no parent delegates, made after the resolver: answered" "$got" "NOERROR"
expect "without AD" "$(ad 53 nas.home.lan A)" "0"
has "anchors names it as the machine's own undelegated zone" "$("$BIN" rs anchors 2>/dev/null)" "home.lan.	negative, the machine's own undelegated zone"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
