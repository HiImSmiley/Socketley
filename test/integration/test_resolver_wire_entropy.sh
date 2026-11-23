#!/usr/bin/env bash
# Integration test: what a resolver's questions carry against a forger, as an authoritative server sees them on the wire
# (RFC 5452's 0x20, RFC 7873's cookies), and what it does with a server that does not keep a name's case.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   0x20      the names it asks are in mixed case, letter by letter at random: of ten long names, nine at least are
#             not all lower case, and no two alike
#   cookies   every question carries a client cookie of eight bytes, the same to the same server; once the server
#             gave its cookie, the next question carries it back whole
#   case      a server that answers in lower case is asked again in the name's own case, answered, and asked in lower
#             case after
#
# Both servers are lib_wire_authority.py in lib_lab_dns.sh's lab: nothing goes to the internet.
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
atleast() { if [ "${2:-0}" -ge "$3" ] 2>/dev/null; then ok "$1"; else bad "$1" "got '${2:-}', want >= $3"; fi; }

echo "=== Integration: 0x20 and cookies on the wire ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
daemon_isolate resolver_wire_entropy
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

ip addr add 127.0.0.71/32 dev lo 2>/dev/null
ip addr add 127.0.0.72/32 dev lo 2>/dev/null
python3 "$HERE/lib_wire_authority.py" 127.0.0.71 keep.lab "$T/keep.log" keep 2>"$T/keep.err" &
PIDS+=($!)
python3 "$HERE/lib_wire_authority.py" 127.0.0.72 low.lab "$T/low.log" lower 2>"$T/low.err" &
PIDS+=($!)
for _ in $(seq 1 100); do [ -e "$T/keep.log.ready" ] && [ -e "$T/low.log.ready" ] && break; sleep 0.1; done
export LAB_TLD_EXTRA="keep IN NS ns.keep
ns.keep IN A 127.0.0.71
low IN NS ns.low
ns.low IN A 127.0.0.72"
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
q() { dig +tries=1 +time=5 @127.0.0.1 "$1" A +short 2>/dev/null | tail -1; }

# ── 0x20 ────────────────────────────────────────────────────────────────────
for i in 0 1 2 3 4 5 6 7 8 9; do q "abcdefghijklmnopqrstuvwxyz$i.keep.lab" >/dev/null; done
sent=$(grep -i '^abcdefghijklmnopqrstuvwxyz[0-9]\.keep\.lab\. ' "$T/keep.log" | cut -d' ' -f1)
expect "ten questions reached the server" "$(grep -c . <<<"$sent")" "10"
atleast "in mixed case, nine of ten at least" "$(grep -c '[A-Z]' <<<"$sent")" 9
expect "and no two alike" "$(tr 'A-Z' 'a-z' <<<"$sent" | sort -u | wc -l)/$(sort -u <<<"$sent" | wc -l)" "10/10"
expect "answered" "$(q abcdefghijklmnopqrstuvwxyz0.keep.lab)" "198.18.9.1"

# ── cookies ─────────────────────────────────────────────────────────────────
ccs=$(grep -i 'keep\.lab\. ' "$T/keep.log" | sed -n 's/.* cc=\([^ ]*\) .*/\1/p' | sort -u)
expect "one client cookie for this server" "$(grep -c . <<<"$ccs")" "1"
expect "of eight bytes" "${#ccs}" "16"
expect "the first question carries no server cookie" "$(grep -i 'keep\.lab\. ' "$T/keep.log" | head -1 | sed 's/.* sc=//')" "-"
# The server's cookie is its client's eight bytes and sixteen of its own; the next question carries the 24 back.
expect "a later one carries the server's back" \
    "$(grep -i 'keep\.lab\. ' "$T/keep.log" | tail -1 | sed 's/.* sc=//' | wc -c)" "33"

# ── a server that does not keep the case ────────────────────────────────────
expect "a lower-case server's name answered" "$(q abcdefghijklmnopqrstuvwxyz.low.lab)" "198.18.9.1"
first=$(grep -i '^abcdefghijklmnopqrstuvwxyz\.low\.lab\. ' "$T/low.log" | cut -d' ' -f1)
expect "asked twice: in mixed case, then as it is" "$(grep -c . <<<"$first")/$(head -1 <<<"$first" | grep -c '[A-Z]')" "2/1"
expect "the second time in lower case" "$(sed -n 2p <<<"$first")" "abcdefghijklmnopqrstuvwxyz.low.lab."
q xyzxyzxyzxyzxyzxyz.low.lab >/dev/null
expect "and the next name in lower case at once" \
    "$(grep -i '^xyzxyzxyzxyzxyzxyz\.low\.lab\. ' "$T/low.log" | cut -d' ' -f1 | tr '\n' ' ')" "xyzxyzxyzxyzxyzxyz.low.lab. "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
