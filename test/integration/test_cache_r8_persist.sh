#!/usr/bin/env bash
# Integration test: every newer type survives a restart, DUMP and RESTORE, and a follower, as Redis 8.12.2 keeps it
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A newer type (JSON, TS with a compaction rule, Bloom, Cuckoo, Count-Min, Top-K, t-digest, a vector set with
#   attributes, an FT index, an array, hash field and set member deadlines, a stream with a consumer group) that
#   reads differently after the cache restarts, after each key went through DUMP and RESTORE, or on a follower --
#   on one shard and on four.  Neither is a no-op in Redis: a saved t-digest comes back merged, from a restart and in a
#   replica's first copy alike, and a RESTOREd series comes back without its rules and source, so each reading is
#   compared with Redis's own after the same path.
#
#   The golds are lib_r8_fingerprint.py's readings of redis-server 8.12.2 with its modules:
#     populate, read > fp_base.gold, DEBUG RELOAD, read > fp_reload.gold (a fresh replica's reading is the same),
#     then on a fresh populate: dumprestore, read > fp_dumprestore.gold (a DEBUG RELOAD after it changes nothing)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
DATA="$HERE/../data/redis8"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8persist

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: every newer type through a restart, DUMP/RESTORE and a follower ==="
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 required"; exit 1; }
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 2230))
P4=$((SL_PORT_BASE + 2231))
PL=$((SL_PORT_BASE + 2236))
PF=$((SL_PORT_BASE + 2237))
FP() { python3 "$HERE/lib_r8_fingerprint.py" "$@"; }
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}
# A reading against its gold: one check, the differing keys named.
same() {
    local what=$1 gold=$2 got=$3
    if diff "$gold" "$got" > "$WORK/d" 2>&1; then ok "$what"
    else bad "$what" "$(grep -c '^>' "$WORK/d") of $(wc -l < "$gold") keys read differently" \
             "$(grep '^[<>]' "$WORK/d" | cut -c1-240 | head -8)"; fi
}
restart() { "$BIN" stop "$1" >/dev/null 2>&1; sleep 1.5; "$BIN" start "$1" >/dev/null 2>&1; }

"$BIN" create cache r8p1 -p "$P1" --persistent "$WORK/one.rdb" -s --resp >/dev/null 2>&1 || bad "create" "one shard"
"$BIN" create cache r8p4 -p "$P4" --persistent "$WORK/four.rdb" -s --resp --shards 4 >/dev/null 2>&1 || bad "create" "four shards"
up "$P1" || { echo "  FAIL: the cache never answered"; exit 1; }
sharded_up "$P4" || { echo "  FAIL: the sharded cache never answered"; exit 1; }

for P in "$P1" "$P4"; do
    if [ "$P" = "$P1" ]; then name=r8p1; on="one shard"; else name=r8p4; on="four shards"; fi
    echo "--- $on ---"
    FP populate "$P" >/dev/null
    FP read "$P" > "$WORK/a"
    same "every type reads as Redis's ($on)" "$DATA/fp_base.gold" "$WORK/a"
    restart "$name"
    if [ "$P" = "$P1" ]; then up "$P"; else sharded_up "$P"; fi || bad "comes back ($on)" "nothing on $P"
    FP read "$P" > "$WORK/b"
    same "and as Redis's after a reload ($on)" "$DATA/fp_reload.gold" "$WORK/b"
    out=$(FP dumprestore "$P")
    case "$out" in "moved 27 of 27") ok "DUMP and RESTORE move every key ($on)" ;;
                   *) bad "DUMP and RESTORE move every key ($on)" "$out" ;; esac
    FP read "$P" > "$WORK/c"
    same "and each reads as Redis's after the same round trip ($on)" "$DATA/fp_dumprestore.gold" "$WORK/c"
    restart "$name"
    if [ "$P" = "$P1" ]; then up "$P"; else sharded_up "$P"; fi || bad "comes back again ($on)" "nothing on $P"
    FP read "$P" > "$WORK/d2"
    same "and the same after another restart ($on)" "$DATA/fp_dumprestore.gold" "$WORK/d2"
done

echo "--- a follower ---"
"$BIN" create cache r8pl -p "$PL" -s --resp >/dev/null 2>&1 || bad "create" "the leader"
up "$PL" || bad "the leader comes up" "nothing on $PL"
FP populate "$PL" >/dev/null
"$BIN" create cache r8pf -p "$PF" --replicate "127.0.0.1:$PL" -s --resp >/dev/null 2>&1 || bad "create" "the follower"
up "$PF" || bad "the follower comes up" "nothing on $PF"
for _ in $(seq 1 50); do FP read "$PF" > "$WORK/f"; cmp -s "$WORK/f" "$DATA/fp_reload.gold" && break; sleep 0.2; done
same "a follower's first copy reads as a Redis replica's" "$DATA/fp_reload.gold" "$WORK/f"
# The same writes once more, now as the stream a follower replays.
redis-cli -p "$PL" flushall >/dev/null
for _ in $(seq 1 50); do [ "$(redis-cli -p "$PF" dbsize)" = "0" ] && break; sleep 0.1; done
redis-cli -p "$PL" ft.dropindex idx >/dev/null
for _ in $(seq 1 50); do [ -z "$(redis-cli -p "$PF" ft._list)" ] && break; sleep 0.1; done
FP populate "$PL" >/dev/null
for _ in $(seq 1 50); do FP read "$PF" > "$WORK/g"; cmp -s "$WORK/g" "$DATA/fp_base.gold" && break; sleep 0.2; done
same "and so does what it replays" "$DATA/fp_base.gold" "$WORK/g"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
