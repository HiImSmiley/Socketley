#!/usr/bin/env bash
# Integration test: Redis 8 sorted set commands (ZRANGE's options, the lex commands, ZRANGESTORE, the set algebra, ZMSCORE, ZRANDMEMBER, ZMPOP, ZMOVE, ZMOVEMEMBER and the blocking BZPOPMIN, BZPOPMAX, BZMPOP, BZMOVE)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   The sorted set commands Redis 8 has and the core lacked, with their errors; the blocking ones parked on an empty
#   set and woken by a ZADD from another client in the order they arrived, the pop reaching a follower as what it did;
#   the sets they built surviving a restart; and the same answered on --shards 4, where keys of two slots are refused.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8zset

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 sorted set commands ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2422))
FP=$((SL_PORT_BASE + 2423))
PS=$((SL_PORT_BASE + 2424))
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

"$BIN" create cache r8zset -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. the reference's answers, line by line ---"
R flushall >/dev/null
eq 'ZADD z 1 a 2 b 3 c 4 d 5 e' "$(R ZADD z 1 a 2 b 3 c 4 d 5 e)" 5
eq 'ZRANGE z 0 -1 REV WITHSCORES' "$(R ZRANGE z 0 -1 REV WITHSCORES)" 'e|5|d|4|c|3|b|2|a|1'
eq 'ZRANGE z (1 3 BYSCORE LIMIT 0 1 WITHSCORES' "$(R ZRANGE z '(1' 3 BYSCORE LIMIT 0 1 WITHSCORES)" 'b|2'
eq 'ZRANGE z +inf -inf BYSCORE REV LIMIT 1 2' "$(R ZRANGE z +inf -inf BYSCORE REV LIMIT 1 2)" 'd|c'
eq 'ZRANGE z 0 -1 LIMIT 0 1' "$(R ZRANGE z 0 -1 LIMIT 0 1)" 'ERR syntax error, LIMIT is only supported in combination with either BYSCORE or BYLEX'
eq 'ZRANGE z [a [c BYLEX WITHSCORES' "$(R ZRANGE z '[a' '[c' BYLEX WITHSCORES)" 'ERR syntax error, WITHSCORES not supported in combination with BYLEX'
eq 'ZRANGE z 0 -1 BYLEX' "$(R ZRANGE z 0 -1 BYLEX)" 'ERR min or max not valid string range item'
eq 'ZRANK z c WITHSCORE' "$(R ZRANK z c WITHSCORE)" '2|3'
eq 'ZREVRANK z c WITHSCORE' "$(R ZREVRANK z c WITHSCORE)" '2|3'
eq 'ZRANK z nope WITHSCORE' "$(R ZRANK z nope WITHSCORE)" ''
eq 'ZRANK z c WITHSCORES' "$(R ZRANK z c WITHSCORES)" 'ERR syntax error'
# A score written out in full, DBL_MAX's 309 digits, is a score; a ZADD carrying more pairs than a listpack holds leaves the set big.
DBLMAX=$(python3 -c "print('%.17f' % 1.7976931348623157e308)")
REP=$(python3 -c "print(' '.join(['1 a'] * 200))")
eq 'ZADD zbig <DBL_MAX in full> dblmax' "$(R ZADD zbig "$DBLMAX" dblmax)" 1
eq 'ZSCORE zbig dblmax' "$(R ZSCORE zbig dblmax)" '1.7976931348623157e+308'
eq 'OBJECT ENCODING zbig' "$(R OBJECT ENCODING zbig)" 'listpack'
eq 'ZADD zrep 1 a' "$(R ZADD zrep 1 a)" 1
# shellcheck disable=SC2086
eq 'ZADD zrep NX <200 repeated pairs>' "$(R ZADD zrep NX $REP)" 0
eq 'OBJECT ENCODING zrep' "$(R OBJECT ENCODING zrep)" 'btree'
eq 'ZCARD zrep' "$(R ZCARD zrep)" 1
eq 'ZADD l 0 a 0 b 0 c 0 d 0 e' "$(R ZADD l 0 a 0 b 0 c 0 d 0 e)" 5
eq 'ZRANGEBYLEX l [b (e' "$(R ZRANGEBYLEX l '[b' '(e')" 'b|c|d'
eq 'ZREVRANGEBYLEX l + - LIMIT 1 2' "$(R ZREVRANGEBYLEX l + - LIMIT 1 2)" 'd|c'
eq 'ZLEXCOUNT l (a [d' "$(R ZLEXCOUNT l '(a' '[d')" 3
eq 'ZRANGEBYLEX l b c' "$(R ZRANGEBYLEX l b c)" 'ERR min or max not valid string range item'
eq 'ZRANGESTORE dst l [b [d BYLEX' "$(R ZRANGESTORE dst l '[b' '[d' BYLEX)" 3
eq 'ZRANGE dst 0 -1' "$(R ZRANGE dst 0 -1)" 'b|c|d'
eq 'ZREMRANGEBYLEX l - (c' "$(R ZREMRANGEBYLEX l - '(c')" 2
eq 'ZRANGE l 0 -1' "$(R ZRANGE l 0 -1)" 'c|d|e'
eq 'ZRANGE z [b [c BYLEX' "$(R ZRANGE z '[b' '[c' BYLEX)" 'b|c'
eq 'ZMSCORE z a nope e' "$(R ZMSCORE z a nope e)" '1||5'
eq 'ZADD u 1 x 2 y 3 z' "$(R ZADD u 1 x 2 y 3 z)" 3
eq 'ZADD v 2 y 3 z 4 w' "$(R ZADD v 2 y 3 z 4 w)" 3
eq 'SADD s z w q' "$(R SADD s z w q)" 3
eq 'ZUNION 2 u v WITHSCORES' "$(R ZUNION 2 u v WITHSCORES)" 'x|1|w|4|y|4|z|6'
eq 'ZUNION 3 u v s WEIGHTS 1 2 3 AGGREGATE MAX WITHSCORES' "$(R ZUNION 3 u v s WEIGHTS 1 2 3 AGGREGATE MAX WITHSCORES)" 'x|1|q|3|y|4|z|6|w|8'
eq 'ZINTER 2 u v AGGREGATE MIN WITHSCORES' "$(R ZINTER 2 u v AGGREGATE MIN WITHSCORES)" 'y|2|z|3'
eq 'ZINTER 2 u s WITHSCORES' "$(R ZINTER 2 u s WITHSCORES)" 'z|4'
eq 'ZDIFF 2 u v WITHSCORES' "$(R ZDIFF 2 u v WITHSCORES)" 'x|1'
eq 'ZINTERCARD 2 u v' "$(R ZINTERCARD 2 u v)" 2
eq 'ZINTERCARD 2 u v LIMIT 1' "$(R ZINTERCARD 2 u v LIMIT 1)" 1
eq 'ZUNIONSTORE out 2 u v WEIGHTS 2 1' "$(R ZUNIONSTORE out 2 u v WEIGHTS 2 1)" 4
eq 'ZRANGE out 0 -1 WITHSCORES' "$(R ZRANGE out 0 -1 WITHSCORES)" 'x|2|w|4|y|6|z|9'
eq 'ZINTERSTORE out 2 u v AGGREGATE COUNT' "$(R ZINTERSTORE out 2 u v AGGREGATE COUNT)" 2
eq 'ZRANGE out 0 -1 WITHSCORES' "$(R ZRANGE out 0 -1 WITHSCORES)" 'y|2|z|2'
eq 'ZDIFFSTORE out 2 u v' "$(R ZDIFFSTORE out 2 u v)" 1
eq 'ZDIFFSTORE out 2 nope v' "$(R ZDIFFSTORE out 2 nope v)" 0
eq 'EXISTS out' "$(R EXISTS out)" 0
eq 'ZUNION 0 u' "$(R ZUNION 0 u)" 'ERR at least 1 input key is needed for '"'"'zunion'"'"' command'
eq 'ZUNION 2 u' "$(R ZUNION 2 u)" 'ERR syntax error'
eq 'ZINTER 1 u WEIGHTS x' "$(R ZINTER 1 u WEIGHTS x)" 'ERR weight value is not a float'
eq 'ZUNION 1 u AGGREGATE FOO' "$(R ZUNION 1 u AGGREGATE FOO)" 'ERR syntax error'
eq 'ZMPOP 2 none u MIN COUNT 2' "$(R ZMPOP 2 none u MIN COUNT 2)" 'u|x|1|y|2'
eq 'ZMPOP 1 v MAX' "$(R ZMPOP 1 v MAX)" 'v|w|4'
eq 'ZMPOP 0 v MAX' "$(R ZMPOP 0 v MAX)" 'ERR numkeys should be greater than 0'
eq 'BZMPOP 0.01 1 none MIN' "$(R BZMPOP 0.01 1 none MIN)" ''
eq 'BZPOPMIN none 0.01' "$(R BZPOPMIN none 0.01)" ''
eq 'BZPOPMAX v 0' "$(R BZPOPMAX v 0)" 'v|z|3'
eq 'BZPOPMIN v 0' "$(R BZPOPMIN v 0)" 'v|y|2'
eq 'ZADD src 1 a 2 b 3 c 4 d' "$(R ZADD src 1 a 2 b 3 c 4 d)" 4
eq 'ZADD dsts 9 b' "$(R ZADD dsts 9 b)" 1
eq 'ZMOVE src dsts MIN COUNT 2' "$(R ZMOVE src dsts MIN COUNT 2)" 'a|1|b|2'
eq 'ZRANGE dsts 0 -1 WITHSCORES' "$(R ZRANGE dsts 0 -1 WITHSCORES)" 'a|1|b|2'
eq 'ZMOVE src dsts BYSCORE (3 +inf' "$(R ZMOVE src dsts BYSCORE '(3' +inf)" 'd|4'
eq 'ZMOVE src dsts MAX' "$(R ZMOVE src dsts MAX)" 'c|3'
eq 'EXISTS src' "$(R EXISTS src)" 0
eq 'ZMOVEMEMBER dsts src MEMBERS 2 a nope NX' "$(R ZMOVEMEMBER dsts src MEMBERS 2 a nope NX)" 'a|1'
eq 'ZMOVEMEMBER dsts src XX MEMBERS 1 b' "$(R ZMOVEMEMBER dsts src XX MEMBERS 1 b)" ''
eq 'ZMOVEMEMBER dsts src MEMBERS 1 a NX XX' "$(R ZMOVEMEMBER dsts src MEMBERS 1 a NX XX)" 'ERR XX and NX options at the same time are not compatible'
eq 'ZMOVEMEMBER dsts src MEMBERS 0 a' "$(R ZMOVEMEMBER dsts src MEMBERS 0 a)" 'ERR Number of members must be a positive integer'
eq 'ZMOVE src dsts BOTH' "$(R ZMOVE src dsts BOTH)" 'ERR syntax error'
eq 'SET str x' "$(R SET str x)" OK
eq 'ZPOPMIN str' "$(R ZPOPMIN str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'ZMPOP 1 str MIN' "$(R ZMPOP 1 str MIN)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'ZRANDMEMBER str' "$(R ZRANDMEMBER str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'ZRANGEBYLEX str - +' "$(R ZRANGEBYLEX str - +)" 'WRONGTYPE Operation against a key holding the wrong kind of value'

eq 'ZRANDMEMBER z 3 has three distinct members' "$(redis-cli -p "$P" zrandmember z 3 | sort -u | wc -l)" 3
eq 'ZRANDMEMBER z -7 has seven' "$(redis-cli -p "$P" zrandmember z -7 | wc -l)" 7
eq 'ZRANDMEMBER z 2 WITHSCORES has pairs' "$(redis-cli -p "$P" zrandmember z 2 withscores | wc -l)" 4
case "$(R zrandmember z)" in a|b|c|d|e) ok ;; *) bad "ZRANDMEMBER z" "not a member" "$(R zrandmember z)" ;; esac
R flushall >/dev/null

echo "--- 2. blocked clients wake in the order they came ---"
"$BIN" create cache r8zsetf -p "$FP" --replicate "127.0.0.1:$P" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$FP" || bad "follower" "never answered"
sleep 0.5
redis-cli -p "$P" bzpopmin q 5 > "$WORK/w1" 2>&1 & W1=$!
sleep 0.3
redis-cli -p "$P" bzmpop 5 1 q max count 2 > "$WORK/w2" 2>&1 & W2=$!
sleep 0.3
redis-cli -p "$P" bzmove q d min 5 > "$WORK/w3" 2>&1 & W3=$!
sleep 0.3
R zadd q 1 a 2 b 3 c 4 d 5 e >/dev/null
wait $W1 $W2 $W3
eq "the first waiter took the lowest" "$(paste -sd'|' "$WORK/w1")" "q|a|1"
eq "the second the two highest" "$(paste -sd'|' "$WORK/w2")" "q|e|5|d|4"
eq "the third moved the next" "$(paste -sd'|' "$WORK/w3")" "b|2"
eq "and what is left" "$(R zrange q 0 -1)/$(R zrange d 0 -1 withscores)" "c/b|2"
FR() { J redis-cli -p "$FP" "$@"; }
for _ in $(seq 1 50); do [ "$(FR zrange d 0 -1)" = "b" ] && break; sleep 0.1; done
eq "the follower holds the same sets" "$(FR zrange q 0 -1)/$(FR zrange d 0 -1 withscores)" "c/b|2"
redis-cli -p "$P" bzpopmax nothing 0.2 > "$WORK/w4" 2>&1
eq "a timeout answers a null" "$(paste -sd'|' "$WORK/w4")" ""
eq "the follower refuses ZMOVE" "$(FR zmove q d min | cut -c1-8)" "READONLY"

echo "--- 3. across a restart ---"
R zadd k1 1 x 2 y 3 z >/dev/null
R zadd k2 2 y 3 z 4 w >/dev/null
R zunionstore u 2 k1 k2 weights 1 10 >/dev/null
R zmovemember k1 m members 1 x >/dev/null
"$BIN" stop r8zset >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
"$BIN" start r8zset >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "the union stored is back" "$(R zrange u 0 -1 withscores)" "x|1|y|22|z|33|w|40"
eq "and the moved member" "$(R zrange k1 0 -1)/$(R zrange m 0 -1 withscores)" "y|z/x|1"
eq "ZRANGEBYLEX on the loaded set" "$(R zrangebylex u - +)" "x|y|z|w"

echo "--- 4. --shards 4 ---"
"$BIN" create cache r8zsets -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
RS zadd '{t}a' 1 x 2 y 3 z >/dev/null
RS zadd '{t}b' 2 y 3 z 4 w >/dev/null
eq "ZINTER under one tag" "$(RS zinter 2 '{t}a' '{t}b' withscores)" "y|4|z|6"
eq "ZUNIONSTORE under one tag" "$(RS zunionstore '{t}u' 2 '{t}a' '{t}b')" "4"
eq "ZMOVE under one tag" "$(RS zmove '{t}a' '{t}b' min)" "x|1"
eq "ZRANGE BYLEX REV" "$(RS zrange '{t}b' + - bylex rev limit 0 2)" "w|z"
eq "ZINTER across slots is refused" "$(RS zinter 2 '{x}a' '{y}b' | cut -c1-9)" "CROSSSLOT"
eq "ZMOVE across slots is refused" "$(RS zmove '{x}a' '{y}b' min | cut -c1-9)" "CROSSSLOT"
eq "ZUNIONSTORE across slots is refused" "$(RS zunionstore '{x}d' 1 '{y}b' | cut -c1-9)" "CROSSSLOT"
OWN=""
for sp in $((PS+1)) $((PS+2)) $((PS+3)) $((PS+4)); do
    case "$(J redis-cli -p "$sp" bzpopmin '{t}e' 0.01)" in MOVED*|ERR*|*refused*) ;; *) OWN=$sp ;; esac
done
[ -n "$OWN" ] && ok || bad "the owning shard's port" "no shard port took a blocking command on {t}"
redis-cli -p "${OWN:-$PS}" bzpopmin '{t}e' 5 > "$WORK/s1" 2>&1 & S1=$!
sleep 0.3
RS zadd '{t}e' 7 z >/dev/null
wait $S1
eq "a ZADD on a shard wakes BZPOPMIN" "$(paste -sd'|' "$WORK/s1")" "{t}e|z|7"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
