#!/usr/bin/env bash
# Integration test: keyspace notifications of the core's commands
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   Every core command fires the events Redis fires, in Redis's order and with its event names and classes (new,
#   overwritten, type_changed, keymiss, expired and each command's own), the Redis 8 commands included; nothing is
#   published while notify-keyspace-events is empty; and on --shards 4 a subscriber on any shard hears them all.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8notify

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: keyspace notifications of the core's commands ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2193))
PS=$((SL_PORT_BASE + 2194))
# One reply as redis-cli prints it, its lines joined by '|' (an error's trailing blank line dropped).
J()  { local o; o=$("$@" 2>&1); printf '%s\n' "$o" | paste -sd'|'; }
R()  { J redis-cli -p "$P" "$@"; }
RS() { J redis-cli -p "$PS" "$@"; }
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

"$BIN" create cache r8notify -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }

# The sequence's events, one "channel key" per line, from a PSUBSCRIBE on the keyevent channels.
run_seq() {
    local P="$1" OUT SUB
    R() { redis-cli -p "$P" "$@" >/dev/null 2>&1; }
    OUT=$(mktemp -p "$WORK")
    redis-cli -p "$P" --csv psubscribe '__keyevent@0__:*' > "$OUT" 2>/dev/null &
    SUB=$!
    sleep 0.3
    R set s v
    R set s w IFEQ v
    R set s x IFEQ nope
    R rpush l a b c
    R set l v
    R getex s ex 100
    R getex nokey
    R getex s persist
    R digest nokey
    R lcs s nokey
    R msetnx m1 1 m2 2
    R msetex 2 m1 1 m3 3 ex 100
    R increx n byint 5 ex 100
    R delex s ifeq x
    R getdel m2
    R rpush q a b c d e
    R lpushx q z
    R rpushx nol z
    R lmpop 1 q left count 2
    R lmove q d right left
    R lmovem q d left right count 2 obo
    R blmove q d left left 0
    R lpos noq a
    R brpoplpush d q 0
    R sort q alpha store sq
    R sort nolist store sq
    R copy sq sq2
    R copy sq sq2 replace
    R bless set sq no-evict
    R bless clear sq no-evict
    R bless get nokey
    R sadd st a b
    R smove st st2 a
    R sinterstore st3 st nokey
    R hset h f v
    R hdel h f
    R zadd z 1 a
    R zadd z incr 2 a
    R zpopmin z
    R xadd x 1-1 a 1
    R xgroup create x g 0
    R rename x x2
    R expire x2 100
    R persist x2
    R del x2 m1 m3
    R incrbyfloat f 1.5
    R append f x
    R setrange f 0 y
    R set e v px 1
    sleep 0.05
    R get e
    sleep 0.3
    kill "$SUB" 2>/dev/null; wait "$SUB" 2>/dev/null
    cut -d, -f3- "$OUT" | tr -d '"' | tr ',' ' '
}

echo "--- 1. off: nothing is published ---"
redis-cli -p "$P" flushall >/dev/null
OFF=$(run_seq "$P")
eq "with notify-keyspace-events empty only the subscription is seen" "$OFF" "1"

echo "--- 2. KEAmn: the reference's events, in its order ---"
redis-cli -p "$P" flushall >/dev/null
redis-cli -p "$P" config set notify-keyspace-events KEAmn >/dev/null
GOT=$(run_seq "$P")
WANT=$(cat <<'EOF'
1
__keyevent@0__:new s
__keyevent@0__:set s
__keyevent@0__:set s
__keyevent@0__:new l
__keyevent@0__:rpush l
__keyevent@0__:set l
__keyevent@0__:expire s
__keyevent@0__:keymiss nokey
__keyevent@0__:persist s
__keyevent@0__:keymiss nokey
__keyevent@0__:keymiss nokey
__keyevent@0__:new m1
__keyevent@0__:set m1
__keyevent@0__:new m2
__keyevent@0__:set m2
__keyevent@0__:expire m1
__keyevent@0__:set m1
__keyevent@0__:new m3
__keyevent@0__:expire m3
__keyevent@0__:set m3
__keyevent@0__:new n
__keyevent@0__:incrby n
__keyevent@0__:expire n
__keyevent@0__:del m2
__keyevent@0__:new q
__keyevent@0__:rpush q
__keyevent@0__:lpush q
__keyevent@0__:lpop q
__keyevent@0__:new d
__keyevent@0__:lpush d
__keyevent@0__:rpop q
__keyevent@0__:rpush d
__keyevent@0__:lpop q
__keyevent@0__:lpush d
__keyevent@0__:lpop q
__keyevent@0__:del q
__keyevent@0__:keymiss noq
__keyevent@0__:new q
__keyevent@0__:lpush q
__keyevent@0__:rpop d
__keyevent@0__:new sq
__keyevent@0__:sortstore sq
__keyevent@0__:keymiss nolist
__keyevent@0__:del sq
__keyevent@0__:keymiss sq
__keyevent@0__:keymiss sq
__keyevent@0__:keymiss nokey
__keyevent@0__:new st
__keyevent@0__:sadd st
__keyevent@0__:srem st
__keyevent@0__:new st2
__keyevent@0__:sadd st2
__keyevent@0__:keymiss nokey
__keyevent@0__:new h
__keyevent@0__:hset h
__keyevent@0__:hdel h
__keyevent@0__:del h
__keyevent@0__:new z
__keyevent@0__:zadd z
__keyevent@0__:zincr z
__keyevent@0__:zpopmin z
__keyevent@0__:del z
__keyevent@0__:new x
__keyevent@0__:xadd x
__keyevent@0__:xgroup-create x
__keyevent@0__:new x2
__keyevent@0__:rename_from x
__keyevent@0__:rename_to x2
__keyevent@0__:expire x2
__keyevent@0__:persist x2
__keyevent@0__:del x2
__keyevent@0__:del m1
__keyevent@0__:del m3
__keyevent@0__:new f
__keyevent@0__:incrbyfloat f
__keyevent@0__:append f
__keyevent@0__:setrange f
__keyevent@0__:new e
__keyevent@0__:set e
__keyevent@0__:expire e
__keyevent@0__:expired e
__keyevent@0__:keymiss e
EOF
)
if [ "$GOT" = "$WANT" ]; then ok; else bad "the events" "differ from the reference's" "$(diff <(echo "$WANT") <(echo "$GOT") | head -20)"; fi

echo "--- 3. Eg only: the generic class alone ---"
redis-cli -p "$P" flushall >/dev/null
redis-cli -p "$P" config set notify-keyspace-events Eg >/dev/null
GOT=$(run_seq "$P" | grep -v '^1$' | sort -u | paste -sd' ')
eq "only generic events" "$GOT" "__keyevent@0__:del h __keyevent@0__:del m1 __keyevent@0__:del m2 __keyevent@0__:del m3 __keyevent@0__:del q __keyevent@0__:del sq __keyevent@0__:del x2 __keyevent@0__:del z __keyevent@0__:expire e __keyevent@0__:expire m1 __keyevent@0__:expire m3 __keyevent@0__:expire n __keyevent@0__:expire s __keyevent@0__:expire x2 __keyevent@0__:persist s __keyevent@0__:persist x2 __keyevent@0__:rename_from x __keyevent@0__:rename_to x2"

echo "--- 4. --shards 4: one subscriber hears every shard ---"
"$BIN" create cache r8notifys -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
redis-cli -p "$PS" config set notify-keyspace-events KEA >/dev/null
redis-cli -p "$PS" --csv psubscribe '__keyevent@0__:*' > "$WORK/sh" 2>/dev/null & SUB=$!
sleep 0.3
for k in a b c d e f g h; do redis-cli -p "$PS" set "$k" v >/dev/null; done
redis-cli -p "$PS" getex a ex 100 >/dev/null
redis-cli -p "$PS" rpush '{t}l' x y >/dev/null
redis-cli -p "$PS" lmpop 1 '{t}l' left count 2 >/dev/null
sleep 0.3
kill "$SUB" 2>/dev/null; wait "$SUB" 2>/dev/null
eq "eight SETs from four shards" "$(grep -c ':set"' "$WORK/sh")" "8"
eq "GETEX's expire" "$(grep -c ':expire","a"' "$WORK/sh")" "1"
eq "LMPOP's lpop and del" "$(grep -E ':(lpop|del)","\{t\}l"' "$WORK/sh" | cut -d, -f3 | paste -sd' ')" '"__keyevent@0__:lpop" "__keyevent@0__:del"'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
