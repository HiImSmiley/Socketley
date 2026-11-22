#!/usr/bin/env bash
# Integration test: --local-root (RFC 8806) -- the root zone transferred, believed by its ZONEMD (RFC 8976) and its
# signatures, and answered from in place of the root's servers until its SOA expire.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   copy      the zone transferred and its serial kept; names under the lab and a TLD that does not exist resolved
#             with no question to the root's server; local_root_answers counted
#   tampered  a transfer whose records do not match its ZONEMD is refused (said in the log), and the root's server is
#             asked as before
#   expired   a copy past its SOA expire is let go and the root's server asked again
#
# The root is lib_signed_root.py (signed, with a ZONEMD, served by AXFR); the rest is lib_lab_dns.sh's lab.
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

echo "=== Integration: --local-root ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import dns.dnssec, dns.zonetypes, cryptography' 2>/dev/null || { echo "  SKIP: dnspython and cryptography are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_local_root
T="$SOCKETLEY_TMPD"
RS="rs rs2 rs3"
ROOT_PID=""
cleanup() {
    [ -n "$ROOT_PID" ] && kill "$ROOT_PID" 2>/dev/null
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

st() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{s+=$2; n++} END{if (n) print s}'; }
q() { dig +tries=1 +time=5 @127.0.0.1 -p "$1" "${@:2}" +short 2>/dev/null | tail -1; }
rc() { dig +tries=1 +time=5 @127.0.0.1 -p "$1" "${@:2}" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }
until_stat() { local r=$1 k=$2 want=$3 secs=$4 i; for i in $(seq 1 $((secs * 2))); do [ "$(st "$r" "$k")" = "$want" ] && return 0; sleep 0.5; done; return 1; }

# The signed root first, on the lab root's address: lab_up's own root then finds the address taken and the lab's
# other servers hang off this one.
ip addr add 127.0.0.40/32 dev lo 2>/dev/null
echo 1 > "$T/phase"
python3 "$HERE/lib_signed_root.py" "$T" 127.0.0.40 lab zonemd > "$T/root.log" 2>&1 &
ROOT_PID=$!
for _ in $(seq 1 100); do [ -e "$T/ready" ] && break; sleep 0.1; done
[ -e "$T/ready" ] || { echo "  FATAL: the signed root did not start: $(tail -3 "$T/root.log")"; exit 2; }
lab_env
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
export SOCKETLEY_DNS_ROOT_XFR="127.0.0.40"
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" stop labroot >/dev/null 2>&1; "$BIN" remove labroot >/dev/null 2>&1

# ── a copy ──────────────────────────────────────────────────────────────────
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --local-root --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
if until_stat rs local_root_transfers 1 30; then ok "the root zone transferred"; else
    bad "the root zone transferred" "$(st rs local_root_transfers); $(grep -i 'root' "$SOCKETLEY_DLOG" | tail -3)"; fi
expect "its serial kept" "$(st rs local_root_serial)" "2026112201"
: > "$T/queries.log"
expect "a name under the lab resolved" "$(q 53 www.example.lab A)" "198.18.0.1"
expect "a TLD that does not exist: NXDOMAIN" "$(rc 53 nope-tld-xyz. A)" "NXDOMAIN"
expect "with no question to the root's server" "$(wc -l < "$T/queries.log")" "0"
sleep 0.5
if [ "$(st rs local_root_answers)" -ge 1 ] 2>/dev/null; then ok "answered from the copy"; else
    bad "answered from the copy" "$(st rs local_root_answers)"; fi

# ── tampered ────────────────────────────────────────────────────────────────
touch "$T/tamper"
"$BIN" create dns rs2 -p 5320 --bind 127.0.0.1 --recursion local --local-root --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5320
sleep 4
expect "a tampered transfer is not taken" "$(st rs2 local_root_transfers)" "0"
has "and the log says why" "$(grep -i 'ZONEMD' "$SOCKETLEY_DLOG" | tail -3)" "ZONEMD does not match"
: > "$T/queries.log"
expect "names still resolve" "$(q 5320 www.example.lab A)" "198.18.0.1"
if [ -s "$T/queries.log" ]; then ok "through the root's server"; else bad "through the root's server" "no question seen"; fi
rm -f "$T/tamper"

# ── expired ─────────────────────────────────────────────────────────────────
touch "$T/short"
"$BIN" create dns rs3 -p 5321 --bind 127.0.0.1 --recursion local --local-root --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5321
if until_stat rs3 local_root_transfers 1 30; then ok "a copy with a 5 s expire transferred"; else
    bad "a copy with a 5 s expire transferred" "$(st rs3 local_root_transfers)"; fi
sleep 7
: > "$T/queries.log"
expect "past its expire, names still resolve" "$(q 5321 mail.example.lab A)" "198.18.0.25"
if [ -s "$T/queries.log" ]; then ok "the root's server asked again"; else bad "the root's server asked again" "no question seen"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
