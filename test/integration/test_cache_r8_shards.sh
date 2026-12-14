#!/usr/bin/env bash
# Integration test: the newer commands on --shards 4 answer as Redis 8.12.2 does, CROSSSLOT where Redis Cluster's is
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A newer command (JSON, TS, the probabilistic types, FT, vector sets, arrays, field and member deadlines) that
#   answers on one shard and goes wrong on four: a key looked for on the wrong shard, a gathered reply missing a
#   shard's part, a multi-key command refused where its keys share a slot.  A line passes on standalone Redis's reply
#   or on Redis Cluster's, which is CROSSSLOT where the keys span slots and leaves out what another slot holds.  A
#   blocking command sent to a shard that does not own its key is redirected to the owner, as Redis Cluster's MOVED.
#
#   The golds are from redis-server 8.12.2 in RESP2 and RESP3: test_cache_r8_resp3.sh's standalone one, and
#   resp_cases_cluster.jsonl from one cluster node holding every slot (FT's files left out, as RediSearch refuses
#   an uninitialised cluster).
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
DATA="$HERE/../data/redis8"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8shards

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: the newer commands on --shards 4, as Redis 8.12.2 answers them ==="
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 required"; exit 1; }
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2220))
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

"$BIN" create cache r8shards -p "$P" -s --resp --shards 4 >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$P" || { echo "  FAIL: the sharded cache never answered"; exit 1; }

echo "--- every case line, RESP2 then RESP3, on four shards ---"
python3 "$HERE/lib_resp_cases.py" check "$P" "$DATA/resp_cases.jsonl" --alt "$DATA/resp_cases_cluster.jsonl" --redirect > "$WORK/cases.out" 2>&1
res=$(sed -n 's/^RESULT //p' "$WORK/cases.out")
grep -v '^RESULT ' "$WORK/cases.out" | head -60
[ -n "$res" ] || bad "the case driver finished" "$(tail -5 "$WORK/cases.out")"
# pass, total and redirected: a blocking command on a shard that does not own its key is sent to the owner's cluster
# port, as Redis Cluster sends MOVED, and only those six TS.READ BLOCK lines may be.
read -r pass total redir <<< "$res"
[ -n "$res" ] && eq "lines answered as Redis answers them, or redirected" "$((pass + redir))" "$total"
[ -n "$res" ] && eq "and the redirects are TS.READ BLOCK's on another shard only" "$redir" "6"
eq "the cache is still there" "$(redis-cli -p "$P" ping)" "PONG"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
