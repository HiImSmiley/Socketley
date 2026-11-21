#!/usr/bin/env bash
# Integration test: a resolver keeps its cache across a restart (cache.snap), and answers from it at once.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   kept       stopped, it writes its cache to a file of this user's alone; started again with every authority gone,
#              what it had answered is answered at once from the cache, with each TTL counted down by the time it
#              was down, and the loaded answers counted
#   (an answer whose stale time too ran out while it was down is left out: test_dns_core, which moves the clock)
#   broken     a snapshot cut short or with a byte changed is not read: the cache starts empty, the runtime starts
#              all the same and says why
#   removed    a resolver removed takes its snapshot with it: one made again under its name loads nothing, where it
#              started from what the removed one kept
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

echo "=== Integration: the resolver's cache across a restart ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_snapshot
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

q() { dig +tries=1 +time=6 @127.0.0.1 "$@" 2>&1; }
ttl_of() { awk -v t="${2:-A}" '$4 == t {print $2; exit}' <<<"$1"; }
stat_of() { local v i; for i in $(seq 1 20); do
        v=$("$BIN" stats rs 2>/dev/null | awk -F: -v k="$1" '$1==k {print $2}')
        [ "${v:-0}" -ge "${2:-1}" ] && break; sleep 0.25; done; echo "${v:-0}"; }

# What it answers before the restart: names of a TTL of 300, and one of 5 (with SOA minimum 5 its stale time is
# the resolver's, a day, so it is the fresh life that runs out, not the answer).
expect "www is answered" "$(q +short www.example.lab A)" "198.18.0.1"
expect "mail is answered" "$(q +short mail.example.lab A)" "198.18.0.25"
q +short www.example.lab AAAA >/dev/null
q nope.example.lab A >/dev/null
before=$(ttl_of "$(q www.example.lab A +noall +answer)")

# ── kept ────────────────────────────────────────────────────────────────────
"$BIN" stop rs >/dev/null 2>&1
snap=""
for _ in $(seq 1 50); do snap=$(find "$HOME" -path '*rs.resolver/*' -name 'cache.snap' 2>/dev/null | head -1); [ -n "$snap" ] && break; sleep 0.1; done
expect "stopped, it writes its cache to a file" "$([ -s "$snap" ] && echo yes)" yes
expect "of this user's alone" "$(stat -c %a "$snap" 2>/dev/null)" 600
cp "$snap" "$T/kept.snap" 2>/dev/null
# Every authority gone, so an answer can only come from what was kept.
for r in $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
sleep 3
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never came back"; exit 2; }
out=$(q www.example.lab A +noall +answer +comments)
expect "started again with the authorities gone, www is answered from the cache" "$(awk '$4 == "A" {print $5; exit}' <<<"$out")" "198.18.0.1"
after=$(ttl_of "$out")
if [ -n "$after" ] && [ -n "$before" ] && [ "$after" -lt "$before" ] && [ "$after" -ge $((before - 15)) ]; then
    ok "with its TTL counted down by the time it was down ($before -> $after)"; else
    bad "with its TTL counted down by the time it was down" "before '$before' after '$after'"; fi
case "$out" in *"EDE: 3"*) bad "fresh, not stale" "EDE 3" ;; *) ok "fresh, not stale" ;; esac
expect "mail too" "$(q +short mail.example.lab A)" "198.18.0.25"
expect "the AAAA too" "$(q +short www.example.lab AAAA)" "2001:db8::1"
has "and the NXDOMAIN" "$(q nope.example.lab A)" "status: NXDOMAIN"
if [ "$(stat_of snapshot_loaded 3)" -ge 3 ]; then ok "the loaded answers counted ($(stat_of snapshot_loaded 3))"; else
    bad "the loaded answers counted" "snapshot_loaded $(stat_of snapshot_loaded)"; fi
has "and said in the log" "$(grep 'brought back' "$SOCKETLEY_DLOG")" "answers brought back from the cache's snapshot"

# ── broken ──────────────────────────────────────────────────────────────────
# Each stop writes the file anew, by a rename, so a new inode is the stop's own file being there.
stopped() { local was; was=$(stat -c %i "$snap" 2>/dev/null); "$BIN" stop rs >/dev/null 2>&1
    for _ in $(seq 1 100); do [ -s "$snap" ] && [ "$(stat -c %i "$snap" 2>/dev/null)" != "$was" ] && return 0; sleep 0.1; done
    return 1; }
stopped || { echo "  FATAL: the snapshot was not written anew at the stop"; exit 2; }
python3 - "$snap" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[len(b) // 2] ^= 0x55; open(p, "wb").write(b)
PY
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver did not start with a broken snapshot"; exit 2; }
ok "a snapshot with a byte changed: the runtime starts all the same"
has "and says the snapshot is not read" "$(grep 'not a cache snapshot' "$SOCKETLEY_DLOG")" "the cache starts empty"
has "nothing of it answered: with the authorities gone, SERVFAIL" "$(q www.example.lab A)" "status: SERVFAIL"
stopped || { echo "  FATAL: the snapshot was not written anew at the stop"; exit 2; }
[ -n "$snap" ] && head -c 100 "$snap" > "$snap.cut" && mv "$snap.cut" "$snap"
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver did not start with a cut snapshot"; exit 2; }
expect "a snapshot cut short: started, and nothing loaded" "$(stat_of snapshot_loaded 0)" 0

# ── removed ─────────────────────────────────────────────────────────────────
# The snapshot of the first stop, which held answers, put back where the last stop wrote its own, then the runtime
# removed: nothing of it is left, and one made again under the name loads nothing.
stopped || { echo "  FATAL: the snapshot was not written anew at the stop"; exit 2; }
cp "$T/kept.snap" "$snap"
"$BIN" remove rs >/dev/null 2>&1
left=""
for _ in $(seq 1 50); do left=$(find "$HOME" -path '*rs.resolver/*' -name 'cache*.snap*' 2>/dev/null); [ -z "$left" ] && break; sleep 0.1; done
expect "removed, it leaves no snapshot behind" "$left" ""
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver made again never bound"; exit 2; }
# Its figures published once it has answered a question, which says the count read is this run's.
q www.example.lab A >/dev/null; stat_of resolver_queries 1 >/dev/null
expect "one made again under its name loads nothing" "$(stat_of snapshot_loaded 0)" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
