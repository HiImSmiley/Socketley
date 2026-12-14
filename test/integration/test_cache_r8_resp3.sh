#!/usr/bin/env bash
# Integration test: the newer commands' replies in RESP2 and RESP3, and the RESP3 pushes for the newer types
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A reply whose RESP3 form drifts from Redis's (a map where Redis sends an array, a double where it sends a bulk,
#   a set, a null) in JSON, TS, the probabilistic types, FT, vector sets, arrays and field or member deadlines; and a
#   tracking client or a keyspace subscriber under HELLO 3 that is not told what Redis tells it about those types.
#
#   The gold was recorded from redis-server 8.12.2 with its modules, each case file run twice and a line whose reply
#   moved between the runs (a clock, a random member) kept unchecked:
#     lib_resp_cases.py record <redis port> test/data/redis8/resp_cases.jsonl <case files...>
#     lib_resp3_push.py <redis port> > test/data/redis8/resp3_push.gold
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
DATA="$HERE/../data/redis8"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8resp3

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: the newer commands' replies in RESP2 and RESP3, and their RESP3 pushes ==="
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 required"; exit 1; }
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2210))
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }

"$BIN" create cache r8resp3 -p "$P" -s --resp >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }

echo "--- every case line, RESP2 then RESP3, against Redis 8.12.2's replies ---"
python3 "$HERE/lib_resp_cases.py" check "$P" "$DATA/resp_cases.jsonl" > "$WORK/cases.out" 2>&1
res=$(sed -n 's/^RESULT //p' "$WORK/cases.out")
grep -v '^RESULT ' "$WORK/cases.out" | head -60
[ -n "$res" ] || bad "the case driver finished" "$(tail -5 "$WORK/cases.out")"
[ -n "$res" ] && eq "lines answered as Redis answers them" "${res% *}" "${res#* }"

echo "--- tracking and keyspace pushes under HELLO 3, against Redis 8.12.2's ---"
python3 "$HERE/lib_resp3_push.py" "$P" > "$WORK/push.out" 2>&1
if diff "$DATA/resp3_push.gold" "$WORK/push.out" > "$WORK/push.diff"; then
    ok "every push"
else
    bad "every push" "$(grep -c '^[<>]' "$WORK/push.diff") lines differ (< Redis, > this cache)" "$(head -20 "$WORK/push.diff")"
fi
eq "the cache is still there" "$(redis-cli -p "$P" ping)" "PONG"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
