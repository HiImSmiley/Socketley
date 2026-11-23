#!/usr/bin/env bash
# Integration test: RFC 5011 -- a resolver follows a root that rolls its KSK, the `anchors` verb says each key's
# state, and the state outlives a restart.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   start     the anchor's key valid within seconds of the start, before any question; the root's answers validated (AD)
#   publish   a new KSK is held down (addpend, "trusted in N s"), then valid once the hold-down has passed, and not before
#   revoke    the old KSK revoked by its own signature; answers still validated, now by the new key
#   restart   the state read back from <resolver>/anchors
#   series    trust_anchors_valid in stats
#
# The root is lib_signed_root.py, a signed root of the test's own whose keys it rolls; nothing goes to the internet.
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

echo "=== Integration: RFC 5011, a root that rolls its KSK ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import dns.dnssec, cryptography' 2>/dev/null || { echo "  SKIP: dnspython and cryptography are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_rfc5011
T="$SOCKETLEY_TMPD"
ROOT_PID=""
cleanup() {
    [ -n "$ROOT_PID" ] && kill "$ROOT_PID" 2>/dev/null
    "$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT

ip addr add 127.0.0.40/32 dev lo 2>/dev/null
echo 1 > "$T/phase"
python3 "$HERE/lib_signed_root.py" "$T" 127.0.0.40 > "$T/root.log" 2>&1 &
ROOT_PID=$!
for _ in $(seq 1 100); do [ -e "$T/ready" ] && break; sleep 0.1; done
[ -e "$T/ready" ] || { echo "  FATAL: the signed root did not start: $(tail -3 "$T/root.log")"; exit 2; }
read -r _ K1 _ K2 _ K1R < "$T/tags"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.40:53"
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
export SOCKETLEY_DNS_HOLDDOWN_S=20
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 2 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }

anchors() { "$BIN" rs anchors 2>/dev/null; }
state_of() { anchors | awk -v t="KSK $1" -F'\t' '$2==t{split($3, w, /[ ,]/); print w[1]}'; }
until_state() { local tag=$1 want=$2 secs=$3 i; for i in $(seq 1 $((secs * 2))); do [ "$(state_of "$tag")" = "$want" ] && return 0; sleep 0.5; done; return 1; }
ad() { dig +tries=1 +time=5 +dnssec @127.0.0.1 . SOA 2>/dev/null | grep -c 'flags:.* ad'; }

# ── start ───────────────────────────────────────────────────────────────────
# Learnt by shard 0 at start, before any question: with two shards a client's first one may be the other shard's.
if until_state "$K1" valid 10; then ok "KSK $K1, the anchor's, valid before any question"; else
    bad "KSK $K1 valid before any question" "$(anchors)"; fi
expect "the root's SOA validated" "$(ad)" "1"

# ── publish ─────────────────────────────────────────────────────────────────
echo 2 > "$T/phase"
if until_state "$K2" addpend 30; then ok "the new KSK $K2 held down"; else bad "the new KSK held down" "$(anchors)"; fi
has "with the time left" "$(anchors)" "trusted in"
since=$(date +%s)
if until_state "$K2" valid 60; then
    waited=$(( $(date +%s) - since ))
    ok "KSK $K2 valid once held down ($waited s after it was first seen held down)"
    # Not before the 20 s hold-down (less the half second of polling).
    if [ "$waited" -ge 15 ]; then ok "and not before the hold-down"; else bad "not before the hold-down" "valid after $waited s"; fi
else
    bad "KSK $K2 valid once held down" "$(anchors)"
fi
expect "still validated" "$(ad)" "1"

# ── revoke ──────────────────────────────────────────────────────────────────
echo 3 > "$T/phase"
if until_state "$K1" revoked 30; then ok "KSK $K1 revoked by its own signature"; else bad "KSK $K1 revoked" "$(anchors)"; fi
sleep 1
expect "answers validated by the new key" "$(ad)" "1"
echo 4 > "$T/phase"
sleep 12
expect "with the old key gone, still validated" "$(ad)" "1"
n=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="trust_anchors_valid"{if ($2 > m) m = $2} END{print m+0}')
expect "trust_anchors_valid in stats" "$n" "1"

# ── restart ─────────────────────────────────────────────────────────────────
"$BIN" stop rs >/dev/null 2>&1
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53
sleep 1
expect "after a restart, KSK $K2 still valid" "$(state_of "$K2")" "valid"
expect "and validated at once" "$(ad)" "1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
