#!/usr/bin/env bash
# Integration test: two nodes of a cluster, each with the same resolver set up the same way, keep its policy file and
# its local list files alike through the cluster directory.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   device    a device added on n1 is in n2's policy within seconds
#   block     a block made on n2 is answered by n1
#   list      a list file edited on n2 is n1's copy too, compiled in
#   newest    when both change a file, the later change is what both hold
#
# The second node runs in a mount namespace of its own in which the same paths hold its own files, as on another
# machine. Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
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

echo "=== Integration: resolvers of a cluster kept alike ==="
for c in dig unshare; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_cluster
T="$SOCKETLEY_TMPD"
C="$T/cluster"
S2="$T/n2.sock"
N2=""
mkdir -p "$C" "$T/etc" "$T/n2etc" "$T/h2"
n2() { HOME="$T/h2" SOCKETLEY_SOCKET="$S2" "$BIN" "$@"; }
cleanup() {
    n2 stop home >/dev/null 2>&1; n2 remove home >/dev/null 2>&1
    [ -n "$N2" ] && kill "$N2" 2>/dev/null
    for r in home $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in home $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

for d in "$T/etc" "$T/n2etc"; do
    printf 'group kids\n' > "$d/home.policy"
    printf '||ads.example.lab^\n' > "$d/ads.txt"
done
# Both files a minute old, so the first change of either is the newer.
touch -d '1 minute ago' "$T/etc/home.policy" "$T/etc/ads.txt" "$T/n2etc/home.policy" "$T/n2etc/ads.txt"

# Each node names itself and the cluster in its config.lua, which is where a daemon takes them from as it starts.
printf 'daemon = { name = "n1", cluster = "%s" }\n' "$C" > "$T/n1.lua"
printf 'daemon = { name = "n2", cluster = "%s" }\n' "$C" > "$T/n2.lua"
lab_env
SOCKETLEY_CONFIG="$T/n1.lua" daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
# n2: the same paths, its own files behind them.
unshare -m bash -c "mount --bind '$T/n2etc' '$T/etc' && HOME='$T/h2' SOCKETLEY_SOCKET='$S2' SOCKETLEY_CONFIG='$T/n2.lua' exec '$BIN' daemon" \
    > "$T/n2.log" 2>&1 &
N2=$!
for _ in $(seq 1 100); do [ -S "$S2" ] && break; sleep 0.1; done
[ -S "$S2" ] || { echo "  FATAL: n2 never started: $(tail -3 "$T/n2.log")"; exit 2; }

"$BIN" create dns home -p 53 --bind 127.0.0.1 --recursion local --policy "$T/etc/home.policy" \
    --blocklist "$T/etc/ads.txt" --shards 1 -s >/dev/null 2>&1
n2 create dns home -p 53 --bind 127.0.0.2 --recursion local --policy "$T/etc/home.policy" \
    --blocklist "$T/etc/ads.txt" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 && lab_wait 127.0.0.2 53 || { echo "  FATAL: a resolver never bound"; exit 2; }
sleep 2

until_has() { local want=$1 i; shift; for i in $(seq 1 40); do case "$("$@" 2>/dev/null)" in *"$want"*) return 0 ;; esac; sleep 0.25; done; return 1; }
q() { dig +tries=1 +time=4 @"$1" "$2" A +short 2>/dev/null | tail -1; }

# ── device ──────────────────────────────────────────────────────────────────
"$BIN" home device add phone >/dev/null 2>&1
if until_has phone n2 home device list; then ok "a device added on n1 is in n2's policy"; else
    bad "a device added on n1 is in n2's policy" "$(n2 home device list 2>&1)"; fi
has "with the same id" "$(n2 home device list 2>/dev/null)" "$("$BIN" home device list 2>/dev/null | awk '/phone/{print $2; exit}')"

# ── block ───────────────────────────────────────────────────────────────────
n2 home block host1.example.lab >/dev/null 2>&1
got=""; for _ in $(seq 1 40); do got=$(q 127.0.0.1 host1.example.lab); [ "$got" = 0.0.0.0 ] && break; sleep 0.25; done
expect "a block made on n2 is answered by n1" "$got" "0.0.0.0"

# ── list ────────────────────────────────────────────────────────────────────
printf '||ads.example.lab^\n||tracker.example.lab^\n' > "$T/n2etc/ads.txt"
got=""; for _ in $(seq 1 40); do got=$(q 127.0.0.1 tracker.example.lab); [ "$got" = 0.0.0.0 ] && break; sleep 0.25; done
expect "a list edited on n2 is compiled in on n1" "$got" "0.0.0.0"
expect "n1's own file is n2's now" "$(cat "$T/etc/ads.txt")" "$(cat "$T/n2etc/ads.txt")"

# ── newest ──────────────────────────────────────────────────────────────────
printf '||ads.example.lab^\n||mail.example.lab^\n' > "$T/etc/ads.txt"
sleep 1.2
printf '||ads.example.lab^\n||sip.example.lab^\n' > "$T/n2etc/ads.txt"
sleep 4
expect "both changed: n1 holds the later change" "$(cat "$T/etc/ads.txt")" "$(printf '||ads.example.lab^\n||sip.example.lab^')"
expect "and so does n2" "$(cat "$T/n2etc/ads.txt")" "$(printf '||ads.example.lab^\n||sip.example.lab^')"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
