#!/usr/bin/env bash
# Integration test: Redis 8 set member deadlines and the set commands the core lacked (SADDEX, SEXPIRE, SPEXPIRE,
# SEXPIREAT, SPEXPIREAT, STTL, SPTTL, SEXPIRETIME, SPEXPIRETIME, SPERSIST, SINTERCARD, SUNIONCARD, SDIFFCARD)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   Every reply and error of these commands as Redis 8.12.2 gives it; members going when their deadline passes, lazily
#   under a command and actively under the sweep, with Redis's sexpired and del events; SADD, SMOVE and the STOREs
#   keeping or merging deadlines as Redis does; the deadlines and the deletions reaching a follower; the deadlines
#   surviving a restart; and the same answered on --shards 4.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8set

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 set member deadlines (SEXPIRE family, SADDEX, SINTERCARD, SUNIONCARD, SDIFFCARD) ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2752))
FP=$((SL_PORT_BASE + 2753))
PS=$((SL_PORT_BASE + 2754))
# One reply as redis-cli prints it, its lines joined by '|' (an error's trailing blank line dropped).
J()  { local o; o=$("$@" 2>&1); printf '%s\n' "$o" | paste -sd'|'; }
R()  { J redis-cli -p "$P" "$@"; }
FR() { J redis-cli -p "$FP" "$@"; }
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

"$BIN" create cache r8set -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. the reference's answers, line by line ---"
R flushall >/dev/null
eq 'SADD s a b c d' "$(R SADD s a b c d)" '4'
eq 'SEXPIRE s 100 MEMBERS 2 a b' "$(R SEXPIRE s 100 MEMBERS 2 a b)" '1|1'
eq 'STTL s MEMBERS 4 a b c zz' "$(R STTL s MEMBERS 4 a b c zz)" '100|100|-1|-2'
eq 'SEXPIRETIME nokey MEMBERS 1 a' "$(R SEXPIRETIME nokey MEMBERS 1 a)" '-2'
eq 'OBJECT ENCODING s' "$(R OBJECT ENCODING s)" 'listpackex'
eq 'SEXPIRE s 100 NX MEMBERS 2 a c' "$(R SEXPIRE s 100 NX MEMBERS 2 a c)" '0|1'
eq 'SEXPIRE s 200 XX MEMBERS 3 a c zz' "$(R SEXPIRE s 200 XX MEMBERS 3 a c zz)" '1|1|-2'
eq 'SEXPIRE s 50 GT MEMBERS 2 a d' "$(R SEXPIRE s 50 GT MEMBERS 2 a d)" '0|0'
eq 'SEXPIRE s 300 GT MEMBERS 1 a' "$(R SEXPIRE s 300 GT MEMBERS 1 a)" '1'
eq 'SEXPIRE s 400 LT MEMBERS 2 a d' "$(R SEXPIRE s 400 LT MEMBERS 2 a d)" '0|1'
eq 'SEXPIRE s 30 LT MEMBERS 2 a d' "$(R SEXPIRE s 30 LT MEMBERS 2 a d)" '1|1'
eq 'STTL s MEMBERS 4 a b c d' "$(R STTL s MEMBERS 4 a b c d)" '30|100|200|30'
eq 'SPERSIST s MEMBERS 3 a c zz' "$(R SPERSIST s MEMBERS 3 a c zz)" '1|1|-2'
eq 'STTL s MEMBERS 2 a c' "$(R STTL s MEMBERS 2 a c)" '-1|-1'
eq 'SEXPIRE s 0 MEMBERS 1 b' "$(R SEXPIRE s 0 MEMBERS 1 b)" '2'
eq 'SCARD s' "$(R SCARD s)" '3'
eq 'SPEXPIRE s 0 MEMBERS 3 a c d' "$(R SPEXPIRE s 0 MEMBERS 3 a c d)" '2|2|2'
eq 'EXISTS s' "$(R EXISTS s)" '0'
eq 'SADD i 1 2 3' "$(R SADD i 1 2 3)" '3'
eq 'OBJECT ENCODING i' "$(R OBJECT ENCODING i)" 'intset'
eq 'SEXPIRE i 100 MEMBERS 1 2' "$(R SEXPIRE i 100 MEMBERS 1 2)" '1'
eq 'OBJECT ENCODING i' "$(R OBJECT ENCODING i)" 'listpackex'
eq 'SEXPIREAT i 4102444800 MEMBERS 1 1' "$(R SEXPIREAT i 4102444800 MEMBERS 1 1)" '1'
eq 'SEXPIRETIME i MEMBERS 1 1' "$(R SEXPIRETIME i MEMBERS 1 1)" '4102444800'
eq 'SPEXPIREAT i 4102444800123 MEMBERS 1 3' "$(R SPEXPIREAT i 4102444800123 MEMBERS 1 3)" '1'
eq 'SPEXPIRETIME i MEMBERS 1 3' "$(R SPEXPIRETIME i MEMBERS 1 3)" '4102444800123'
eq 'SEXPIRE s abc MEMBERS 1 a' "$(R SEXPIRE s abc MEMBERS 1 a)" 'ERR value is not an integer or out of range'
eq 'SEXPIRE s -1 MEMBERS 1 a' "$(R SEXPIRE s -1 MEMBERS 1 a)" 'ERR invalid expire time, must be >= 0'
eq 'SPEXPIRE s 70368744177664 MEMBERS 1 a' "$(R SPEXPIRE s 70368744177664 MEMBERS 1 a)" 'ERR invalid expire time in '"'"'spexpire'"'"' command'
eq 'SEXPIRE s 100 MEMBERS 0 a' "$(R SEXPIRE s 100 MEMBERS 0 a)" 'ERR Parameter `numMembers` should be greater than 0'
eq 'SEXPIRE s 100 MEMBERS 2 a' "$(R SEXPIRE s 100 MEMBERS 2 a)" 'ERR wrong number of arguments'
eq 'SEXPIRE s 100 MEMBERS 1 a MEMBERS 1 b' "$(R SEXPIRE s 100 MEMBERS 1 a MEMBERS 1 b)" 'ERR MEMBERS keyword specified multiple times'
eq 'SEXPIRE s 100 MEMBERS 1' "$(R SEXPIRE s 100 MEMBERS 1)" 'ERR wrong number of arguments for '"'"'sexpire'"'"' command'
eq 'SEXPIRE s 100 NX XX MEMBERS 1 a' "$(R SEXPIRE s 100 NX XX MEMBERS 1 a)" 'ERR Multiple condition flags specified'
eq 'SEXPIRE s 100 FIELDS 1 a' "$(R SEXPIRE s 100 FIELDS 1 a)" 'ERR unknown argument: FIELDS'
eq 'SEXPIRE s 100 NX' "$(R SEXPIRE s 100 NX)" 'ERR wrong number of arguments for '"'"'sexpire'"'"' command'
eq 'STTL s FIELDS 1 a' "$(R STTL s FIELDS 1 a)" 'ERR Mandatory argument MEMBERS is missing or not at the right position'
eq 'STTL s MEMBERS 0 a' "$(R STTL s MEMBERS 0 a)" 'ERR Number of members must be a positive integer'
eq 'STTL s MEMBERS 2 a' "$(R STTL s MEMBERS 2 a)" 'ERR The `nummembers` parameter must match the number of arguments'
eq 'SET str x' "$(R SET str x)" 'OK'
eq 'SEXPIRE str 100 MEMBERS 1 a' "$(R SEXPIRE str 100 MEMBERS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'STTL str MEMBERS 1 a' "$(R STTL str MEMBERS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SPERSIST str MEMBERS 1 a' "$(R SPERSIST str MEMBERS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SADDEX str MEMBERS 1 a' "$(R SADDEX str MEMBERS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
R flushall >/dev/null
eq 'SADDEX s MEMBERS 2 a b' "$(R SADDEX s MEMBERS 2 a b)" '1'
eq 'STTL s MEMBERS 2 a b' "$(R STTL s MEMBERS 2 a b)" '-1|-1'
eq 'SADDEX s MEMBERS 1 a' "$(R SADDEX s MEMBERS 1 a)" '0'
eq 'SADDEX s EX 100 MEMBERS 2 a c' "$(R SADDEX s EX 100 MEMBERS 2 a c)" '1'
eq 'STTL s MEMBERS 3 a b c' "$(R STTL s MEMBERS 3 a b c)" '100|-1|100'
eq 'OBJECT ENCODING s' "$(R OBJECT ENCODING s)" 'listpackex'
eq 'SADDEX s KEEPTTL MEMBERS 2 a d' "$(R SADDEX s KEEPTTL MEMBERS 2 a d)" '1'
eq 'STTL s MEMBERS 2 a d' "$(R STTL s MEMBERS 2 a d)" '100|-1'
eq 'SADDEX s MEMBERS 1 a' "$(R SADDEX s MEMBERS 1 a)" '1'
eq 'STTL s MEMBERS 1 a' "$(R STTL s MEMBERS 1 a)" '-1'
eq 'SADDEX s MNX MEMBERS 2 a e' "$(R SADDEX s MNX MEMBERS 2 a e)" '0'
eq 'SADDEX s MNX MEMBERS 1 e' "$(R SADDEX s MNX MEMBERS 1 e)" '1'
eq 'SADDEX s MXX MEMBERS 2 a zz' "$(R SADDEX s MXX MEMBERS 2 a zz)" '0'
eq 'SADDEX s MXX EX 50 MEMBERS 2 a b' "$(R SADDEX s MXX EX 50 MEMBERS 2 a b)" '1'
eq 'STTL s MEMBERS 2 a b' "$(R STTL s MEMBERS 2 a b)" '50|50'
eq 'SADDEX nokey MXX MEMBERS 1 a' "$(R SADDEX nokey MXX MEMBERS 1 a)" '0'
eq 'EXISTS nokey' "$(R EXISTS nokey)" '0'
eq 'SADDEX t EXAT 4102444800 MEMBERS 1 a' "$(R SADDEX t EXAT 4102444800 MEMBERS 1 a)" '1'
eq 'SEXPIRETIME t MEMBERS 1 a' "$(R SEXPIRETIME t MEMBERS 1 a)" '4102444800'
eq 'SADDEX s EX 0 MEMBERS 2 c zz' "$(R SADDEX s EX 0 MEMBERS 2 c zz)" '1'
eq 'SISMEMBER s c' "$(R SISMEMBER s c)" '0'
eq 'SADDEX u EX 0 MEMBERS 1 a' "$(R SADDEX u EX 0 MEMBERS 1 a)" '0'
eq 'EXISTS u' "$(R EXISTS u)" '0'
eq 'SADDEX s EX 10 PX 10 MEMBERS 1 a' "$(R SADDEX s EX 10 PX 10 MEMBERS 1 a)" 'ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified'
eq 'SADDEX s MXX MNX MEMBERS 1 a' "$(R SADDEX s MXX MNX MEMBERS 1 a)" 'ERR Only one of MXX or MNX arguments can be specified'
eq 'SADDEX s FXX MEMBERS 1 a' "$(R SADDEX s FXX MEMBERS 1 a)" 'ERR unknown argument: FXX'
eq 'SADDEX s MEMBERS 1 a EX' "$(R SADDEX s MEMBERS 1 a EX)" 'ERR missing expire time'
eq 'SADDEX s EX -5 MEMBERS 1 a' "$(R SADDEX s EX -5 MEMBERS 1 a)" 'ERR invalid expire time, must be >= 0'
eq 'SADDEX s MEMBERS 0 a' "$(R SADDEX s MEMBERS 0 a)" 'ERR invalid number of members'
eq 'SADDEX s MEMBERS 2 a' "$(R SADDEX s MEMBERS 2 a)" 'ERR wrong number of arguments'
eq 'SADDEX s MEMBERS 1 a b' "$(R SADDEX s MEMBERS 1 a b)" 'ERR unknown argument: b'
R flushall >/dev/null
eq 'SADD s a b' "$(R SADD s a b)" '2'
eq 'SEXPIRE s 100 MEMBERS 1 a' "$(R SEXPIRE s 100 MEMBERS 1 a)" '1'
eq 'SADD s a' "$(R SADD s a)" '0'
eq 'STTL s MEMBERS 1 a' "$(R STTL s MEMBERS 1 a)" '100'
eq 'SMOVE s t a' "$(R SMOVE s t a)" '1'
eq 'STTL t MEMBERS 1 a' "$(R STTL t MEMBERS 1 a)" '100'
eq 'SADD x1 m n o' "$(R SADD x1 m n o)" '3'
eq 'SADD x2 m n o' "$(R SADD x2 m n o)" '3'
eq 'SEXPIRE x1 100 MEMBERS 2 m n' "$(R SEXPIRE x1 100 MEMBERS 2 m n)" '1|1'
eq 'SEXPIRE x2 200 MEMBERS 2 m o' "$(R SEXPIRE x2 200 MEMBERS 2 m o)" '1|1'
eq 'SINTERSTORE d1 x1 x2' "$(R SINTERSTORE d1 x1 x2)" '3'
eq 'STTL d1 MEMBERS 3 m n o' "$(R STTL d1 MEMBERS 3 m n o)" '100|100|200'
eq 'SUNIONSTORE d2 x1 x2' "$(R SUNIONSTORE d2 x1 x2)" '3'
eq 'STTL d2 MEMBERS 3 m n o' "$(R STTL d2 MEMBERS 3 m n o)" '200|100|200'
eq 'SDIFFSTORE d3 x1 nokey' "$(R SDIFFSTORE d3 x1 nokey)" '3'
eq 'STTL d3 MEMBERS 3 m n o' "$(R STTL d3 MEMBERS 3 m n o)" '100|100|-1'
eq 'RENAME x1 x3' "$(R RENAME x1 x3)" 'OK'
eq 'STTL x3 MEMBERS 1 m' "$(R STTL x3 MEMBERS 1 m)" '100'
eq 'COPY x3 x4' "$(R COPY x3 x4)" '1'
eq 'STTL x4 MEMBERS 1 m' "$(R STTL x4 MEMBERS 1 m)" '100'
R flushall >/dev/null
eq 'SADD a 1 2 3 4 5' "$(R SADD a 1 2 3 4 5)" '5'
eq 'SADD b 3 4 5 6 7' "$(R SADD b 3 4 5 6 7)" '5'
eq 'SADD c 5 6 7 8' "$(R SADD c 5 6 7 8)" '4'
eq 'SINTERCARD 2 a b' "$(R SINTERCARD 2 a b)" '3'
eq 'SINTERCARD 3 a b c' "$(R SINTERCARD 3 a b c)" '1'
eq 'SINTERCARD 2 a b LIMIT 2' "$(R SINTERCARD 2 a b LIMIT 2)" '2'
eq 'SINTERCARD 2 a nokey' "$(R SINTERCARD 2 a nokey)" '0'
eq 'SUNIONCARD 3 a b c' "$(R SUNIONCARD 3 a b c)" '8'
eq 'SUNIONCARD 3 a b c LIMIT 4' "$(R SUNIONCARD 3 a b c LIMIT 4)" '4'
eq 'SUNIONCARD 3 a b c APPROX' "$(R SUNIONCARD 3 a b c APPROX)" '8'
eq 'SUNIONCARD 3 a b c APPROX LIMIT 3' "$(R SUNIONCARD 3 a b c APPROX LIMIT 3)" '3'
eq 'SDIFFCARD 2 a b' "$(R SDIFFCARD 2 a b)" '2'
eq 'SDIFFCARD 3 a b c' "$(R SDIFFCARD 3 a b c)" '2'
eq 'SDIFFCARD 2 a b LIMIT 1' "$(R SDIFFCARD 2 a b LIMIT 1)" '1'
eq 'SDIFFCARD 2 a a' "$(R SDIFFCARD 2 a a)" '0'
eq 'SINTERCARD 0 a' "$(R SINTERCARD 0 a)" 'ERR numkeys should be greater than 0'
eq 'SINTERCARD 3 a b' "$(R SINTERCARD 3 a b)" 'ERR Number of keys can'"'"'t be greater than number of args'
eq 'SINTERCARD 2 a b LIMIT -1' "$(R SINTERCARD 2 a b LIMIT -1)" 'ERR LIMIT can'"'"'t be negative'
eq 'SINTERCARD 2 a b APPROX' "$(R SINTERCARD 2 a b APPROX)" 'ERR syntax error'
eq 'SUNIONCARD 2 a b FOO' "$(R SUNIONCARD 2 a b FOO)" 'ERR syntax error'
eq 'SDIFFCARD 2 a b APPROX' "$(R SDIFFCARD 2 a b APPROX)" 'ERR syntax error'
eq 'SET str x' "$(R SET str x)" 'OK'
eq 'SINTERCARD 2 nokey str' "$(R SINTERCARD 2 nokey str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SUNIONCARD 2 a str' "$(R SUNIONCARD 2 a str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'

echo "--- 2. members go when their deadline passes ---"
R flushall >/dev/null
R config set notify-keyspace-events KEA >/dev/null
timeout 5 redis-cli -p "$P" --csv psubscribe '__keyevent@0__:*' > "$WORK/ev" 2>&1 & SUB=$!
sleep 0.3
R saddex s EX 100 MEMBERS 2 x y >/dev/null; R spersist s MEMBERS 1 x >/dev/null; R spexpire s 1 MEMBERS 1 y >/dev/null
sleep 0.5
R saddex s MXX KEEPTTL MEMBERS 1 x >/dev/null; R saddex s EX 0 MEMBERS 1 x >/dev/null
R sadd t a >/dev/null; R sexpire t 0 MEMBERS 1 a >/dev/null; R saddex u PX 1 MEMBERS 1 a >/dev/null
sleep 0.5
R config set notify-keyspace-events "" >/dev/null
kill "$SUB" 2>/dev/null; wait "$SUB" 2>/dev/null
eq "the events, as Redis fires them" "$(grep '^"pmessage"' "$WORK/ev" | cut -d, -f3- | paste -sd' ')" \
   '"__keyevent@0__:sadd","s" "__keyevent@0__:sexpire","s" "__keyevent@0__:spersist","s" "__keyevent@0__:sexpire","s" "__keyevent@0__:sexpired","s" "__keyevent@0__:srem","s" "__keyevent@0__:del","s" "__keyevent@0__:sadd","t" "__keyevent@0__:srem","t" "__keyevent@0__:del","t" "__keyevent@0__:sadd","u" "__keyevent@0__:sexpire","u" "__keyevent@0__:sexpired","u" "__keyevent@0__:del","u"'
R sadd lazy a b c >/dev/null
R spexpire lazy 50 MEMBERS 2 a b >/dev/null
sleep 0.2
eq "no read shows a member past its deadline" "$(R sismember lazy a)/$(R smismember lazy a b c)/$(R smembers lazy)/$(R scard lazy)/$(R sintercard 1 lazy)" '0/0|0|1/c/1/1'
R sadd gone a >/dev/null
R spexpire gone 50 MEMBERS 1 a >/dev/null
sleep 0.4
eq "the sweep takes the last member and the key with it" "$(R exists gone)" 0
R sadd many 1 2 >/dev/null
R sexpireat many 4102444800 MEMBERS 1 1 >/dev/null
eq "an intset given a deadline is listpackex, and INFO counts it" "$(R object encoding many)/$(R info keyspace | tr -d '\r' | grep -o 'subexpiry=[0-9]*')" 'listpackex/subexpiry=1'
R eval "redis.call('RESTORE', KEYS[2], 0, redis.call('DUMP', KEYS[1])) return 1" 2 many many2 >/dev/null
eq "DUMP and RESTORE carry the deadlines" "$(R sexpiretime many2 MEMBERS 2 1 2)" '4102444800|-1'
R rename many2 many3 >/dev/null
R copy many3 many4 >/dev/null
eq "RENAME and COPY take them along" "$(R sexpiretime many3 MEMBERS 1 1)/$(R sexpiretime many4 MEMBERS 1 1)" '4102444800/4102444800'

echo "--- 3. a follower is told the deadlines and the deletions ---"
"$BIN" create cache r8setf -p "$FP" --replicate "127.0.0.1:$P" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$FP" || bad "follower" "never answered"
sleep 1
R sadd rep a b c >/dev/null
R sexpireat rep 4102444800 MEMBERS 1 a >/dev/null
R saddex rep EXAT 4102444900 MEMBERS 1 d >/dev/null
R spexpire rep 100 MEMBERS 1 b >/dev/null
R spersist rep MEMBERS 1 zz >/dev/null
sleep 0.6
eq "the follower holds the deadlines and the members" "$(FR sexpiretime rep MEMBERS 4 a b c d)/$(FR scard rep)" '4102444800|-2|-1|4102444900/3'
eq "the full sync carries them" "$(FR sexpiretime many MEMBERS 2 1 2)" '4102444800|-1'
eq "the follower refuses SADDEX" "$(FR saddex rep MEMBERS 1 z | cut -c1-8)" "READONLY"

echo "--- 4. across a restart ---"
R flushall >/dev/null
R sadd keep a b c >/dev/null
R sexpireat keep 4102444800 MEMBERS 1 a >/dev/null
R spexpire keep 300 MEMBERS 1 b >/dev/null
"$BIN" stop r8set >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
sleep 0.5
"$BIN" start r8set >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "a deadline still ahead is back, one that passed is gone" "$(R sexpiretime keep MEMBERS 3 a b c)/$(R scard keep)/$(R object encoding keep)" '4102444800|-2|-1/2/listpackex'

echo "--- 5. --shards 4 ---"
"$BIN" create cache r8sets -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
for k in s1 s2 s3 s4 s5 s6; do RS saddex $k EXAT 4102444800 MEMBERS 1 a >/dev/null; RS sadd $k b >/dev/null; done
eq "every shard keeps its keys' deadlines" "$(for k in s1 s2 s3 s4 s5 s6; do RS sexpiretime $k MEMBERS 2 a b; done | paste -sd' ')" '4102444800|-1 4102444800|-1 4102444800|-1 4102444800|-1 4102444800|-1 4102444800|-1'
RS spexpire s3 1 MEMBERS 1 b >/dev/null
sleep 0.4
eq "and expires them" "$(RS smembers s3)" 'a'
RS sadd '{t}a' 1 2 3 >/dev/null; RS sadd '{t}b' 2 3 4 >/dev/null
eq "the card commands under one tag" "$(RS sintercard 2 '{t}a' '{t}b')/$(RS sunioncard 2 '{t}a' '{t}b')/$(RS sdiffcard 2 '{t}a' '{t}b')/$(RS sunioncard 2 '{t}a' '{t}b' approx)" '2/4/1/4'
eq "and across shards refused" "$(RS sintercard 2 '{x}a' '{y}b' | cut -c1-9)" 'CROSSSLOT'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
