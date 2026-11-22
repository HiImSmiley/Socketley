#!/usr/bin/env bash
# Integration test: an authoritative runtime checks its zones from outside -- `check`, its stats lines and series, and
# the lines the dashboard's Domains view reads.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   good      a signed zone delegated with the right NS, glue and DS: every check ok (delegation, ns, glue, ds, chain,
#             serial, signatures), a stats line each, the series on /metrics
#   broken    the same zone signed again under new keys while its parent keeps the old DS: ds and chain FAIL, with why
#   dashboard every zone_check_ line reads as the Domains view's pattern takes it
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

echo "=== Integration: a zone checked from outside ==="
for c in dig curl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate dns_zone_check
T="$SOCKETLEY_TMPD"
PM=9468
cleanup() {
    for r in rs labex2 $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs labex2 $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"

# The checks ask through a validating resolver of the lab's.
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
export SOCKETLEY_ACME_DNS_PROBE="127.0.0.1"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }

# ── good ────────────────────────────────────────────────────────────────────
out=$(timeout 60 "$BIN" labex check 2>&1)
for c in delegation ns glue ds chain serial signatures; do
    has "example.lab: $c ok" "$out" "example.lab	$c	ok"
done
sleep 0.6
s=$("$BIN" stats labex 2>/dev/null)
has "a stats line for each" "$s" "zone_check_serial_example.lab:1"
m=""
for _ in $(seq 1 20); do m=$(curl -s -m 8 "http://127.0.0.1:$PM/metrics"); grep -q 'socketley_dns_zone_check_ds' <<<"$m" && break; sleep 0.5; done
has "and a series" "$m" 'socketley_dns_zone_check_ds{name="labex",zone="example.lab"} 1'

# ── dashboard ───────────────────────────────────────────────────────────────
# The Domains view's own pattern (daemon/dashboard_page.inc): every zone_check_ line must read by it.
lines=$(grep '^zone_check_' <<<"$s")
unread=$(grep -cvE '^zone_check_(delegation|ns|glue|ds|chain|serial|signatures)_(.+):([01])$' <<<"$lines")
expect "every check line reads as the dashboard reads it" "$unread" "0"
if [ "$(grep -c . <<<"$lines")" -ge 7 ]; then ok "seven checks for the zone at least"; else bad "seven checks" "$lines"; fi

# ── broken: the zone signed again under new keys, its parent's DS the old one ──
"$BIN" stop labex >/dev/null 2>&1; "$BIN" remove labex >/dev/null 2>&1
"$BIN" create dns labex2 -p 53 --bind 127.0.0.42 --zone "$T/example.zone,$T/rev.zone" --dnssec --proxy none --rrl 0 -s \
    >/dev/null 2>&1
lab_wait 127.0.0.42 53
"$BIN" rs flush >/dev/null 2>&1
out=$(timeout 60 "$BIN" labex2 check 2>&1)
has "the parent's DS no longer names a key: ds FAIL" "$out" "example.lab	ds	FAIL"
has "and the chain does not validate" "$out" "example.lab	chain	FAIL"
has "the rest still ok" "$out" "example.lab	ns	ok"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
