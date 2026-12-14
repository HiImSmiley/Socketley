#!/usr/bin/env bash
# Integration test: Redis 8 list commands (LPOS, LPUSHX, RPUSHX, LMPOP, LMOVEM and the blocking BLMPOP, BLMOVE, BRPOPLPUSH, BLMOVEM)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   The list commands Redis 8 has and the core lacked, with their errors; the blocking ones parked on an empty list and
#   woken by a push from another client in the order they arrived; the pop a woken client made reaching a follower as
#   what it did; the lists they built surviving a restart; and the same answered on --shards 4.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8list

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 list commands (LPOS, LPUSHX, RPUSHX, LMPOP, LMOVEM and the blocking BLMPOP, BLMOVE, BRPOPLPUSH, BLMOVEM) ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2178))
PS=$((SL_PORT_BASE + 2180))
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

"$BIN" create cache r8list -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- the reference's answers, line by line ---"
R flushall >/dev/null
eq 'RPUSH l a b c 1 2 3 c c' "$(R RPUSH l a b c 1 2 3 c c)" 8
eq 'LPOS l c' "$(R LPOS l c)" 2
eq 'LPOS l c RANK 1' "$(R LPOS l c RANK 1)" 2
eq 'LPOS l c RANK 2' "$(R LPOS l c RANK 2)" 6
eq 'LPOS l c RANK -1' "$(R LPOS l c RANK -1)" 7
eq 'LPOS l c RANK -2' "$(R LPOS l c RANK -2)" 6
eq 'LPOS l c COUNT 0' "$(R LPOS l c COUNT 0)" '2|6|7'
eq 'LPOS l c COUNT 2' "$(R LPOS l c COUNT 2)" '2|6'
eq 'LPOS l c COUNT 2 RANK -1' "$(R LPOS l c COUNT 2 RANK -1)" '7|6'
eq 'LPOS l c COUNT 0 MAXLEN 3' "$(R LPOS l c COUNT 0 MAXLEN 3)" 2
eq 'LPOS l c COUNT 0 MAXLEN 1' "$(R LPOS l c COUNT 0 MAXLEN 1)" ''
eq 'LPOS l c RANK -1 MAXLEN 2' "$(R LPOS l c RANK -1 MAXLEN 2)" 7
eq 'LPOS l x' "$(R LPOS l x)" ''
eq 'LPOS l x COUNT 1' "$(R LPOS l x COUNT 1)" ''
eq 'LPOS l c RANK 0' "$(R LPOS l c RANK 0)" 'ERR RANK can'"'"'t be zero: use 1 to start from the first match, 2 from the second ... or use negative to start from the end of the list'
eq 'LPOS l c RANK -9223372036854775808' "$(R LPOS l c RANK -9223372036854775808)" 'ERR value is out of range, value must between -9223372036854775807 and 9223372036854775807'
eq 'LPOS l c COUNT -1' "$(R LPOS l c COUNT -1)" 'ERR COUNT can'"'"'t be negative'
eq 'LPOS l c MAXLEN -1' "$(R LPOS l c MAXLEN -1)" 'ERR MAXLEN can'"'"'t be negative'
eq 'LPOS l c RANK x' "$(R LPOS l c RANK x)" 'ERR value is not an integer or out of range'
eq 'LPOS l c FOO 1' "$(R LPOS l c FOO 1)" 'ERR syntax error'
eq 'LPOS l c COUNT' "$(R LPOS l c COUNT)" 'ERR syntax error'
eq 'LPOS nokey c' "$(R LPOS nokey c)" ''
eq 'LPOS nokey c COUNT 1' "$(R LPOS nokey c COUNT 1)" ''
eq 'SET s v' "$(R SET s v)" OK
eq 'LPOS s v' "$(R LPOS s v)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LPOS l' "$(R LPOS l)" 'ERR wrong number of arguments for '"'"'lpos'"'"' command'
R flushall >/dev/null
eq 'LPUSHX l a' "$(R LPUSHX l a)" 0
eq 'EXISTS l' "$(R EXISTS l)" 0
eq 'RPUSHX l a' "$(R RPUSHX l a)" 0
eq 'RPUSH l x' "$(R RPUSH l x)" 1
eq 'LPUSHX l a b' "$(R LPUSHX l a b)" 3
eq 'RPUSHX l c d' "$(R RPUSHX l c d)" 5
eq 'LRANGE l 0 -1' "$(R LRANGE l 0 -1)" 'b|a|x|c|d'
eq 'SET s v' "$(R SET s v)" OK
eq 'LPUSHX s a' "$(R LPUSHX s a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'RPUSHX s a' "$(R RPUSHX s a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LPUSHX l' "$(R LPUSHX l)" 'ERR wrong number of arguments for '"'"'lpushx'"'"' command'
R flushall >/dev/null
eq 'RPUSH l a b c d e' "$(R RPUSH l a b c d e)" 5
eq 'LMPOP 1 l LEFT' "$(R LMPOP 1 l LEFT)" 'l|a'
eq 'LMPOP 1 l RIGHT COUNT 2' "$(R LMPOP 1 l RIGHT COUNT 2)" 'l|e|d'
eq 'LMPOP 2 nokey l LEFT COUNT 10' "$(R LMPOP 2 nokey l LEFT COUNT 10)" 'l|b|c'
eq 'EXISTS l' "$(R EXISTS l)" 0
eq 'LMPOP 1 l LEFT' "$(R LMPOP 1 l LEFT)" ''
eq 'LMPOP 0 l LEFT' "$(R LMPOP 0 l LEFT)" 'ERR numkeys should be greater than 0'
eq 'LMPOP -1 l LEFT' "$(R LMPOP -1 l LEFT)" 'ERR numkeys should be greater than 0'
eq 'LMPOP x l LEFT' "$(R LMPOP x l LEFT)" 'ERR numkeys should be greater than 0'
eq 'LMPOP 2 l LEFT' "$(R LMPOP 2 l LEFT)" 'ERR syntax error'
eq 'LMPOP 1 l MIDDLE' "$(R LMPOP 1 l MIDDLE)" 'ERR syntax error'
eq 'LMPOP 1 l LEFT COUNT 0' "$(R LMPOP 1 l LEFT COUNT 0)" 'ERR count should be greater than 0'
eq 'LMPOP 1 l LEFT COUNT -1' "$(R LMPOP 1 l LEFT COUNT -1)" 'ERR count should be greater than 0'
eq 'LMPOP 1 l LEFT COUNT x' "$(R LMPOP 1 l LEFT COUNT x)" 'ERR count should be greater than 0'
eq 'LMPOP 1 l LEFT FOO 1' "$(R LMPOP 1 l LEFT FOO 1)" 'ERR syntax error'
eq 'LMPOP 1 l LEFT COUNT 1 COUNT 2' "$(R LMPOP 1 l LEFT COUNT 1 COUNT 2)" 'ERR syntax error'
eq 'SET s v' "$(R SET s v)" OK
eq 'LMPOP 1 s LEFT' "$(R LMPOP 1 s LEFT)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'RPUSH m x' "$(R RPUSH m x)" 1
eq 'LMPOP 2 s m LEFT' "$(R LMPOP 2 s m LEFT)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LMPOP 1' "$(R LMPOP 1)" 'ERR wrong number of arguments for '"'"'lmpop'"'"' command'
R flushall >/dev/null
eq 'RPUSH l a b c' "$(R RPUSH l a b c)" 3
eq 'BLMPOP 0 1 l LEFT COUNT 2' "$(R BLMPOP 0 1 l LEFT COUNT 2)" 'l|a|b'
eq 'BLMPOP 0.01 1 nokey LEFT' "$(R BLMPOP 0.01 1 nokey LEFT)" ''
eq 'BLMPOP 0.01 2 nokey l RIGHT' "$(R BLMPOP 0.01 2 nokey l RIGHT)" 'l|c'
eq 'BLMPOP -1 1 l LEFT' "$(R BLMPOP -1 1 l LEFT)" 'ERR timeout is negative'
eq 'BLMPOP x 1 l LEFT' "$(R BLMPOP x 1 l LEFT)" 'ERR timeout is not a float or out of range'
eq 'BLMPOP 0 0 l LEFT' "$(R BLMPOP 0 0 l LEFT)" 'ERR numkeys should be greater than 0'
eq 'BLMPOP 0 1 l LEFT COUNT 0' "$(R BLMPOP 0 1 l LEFT COUNT 0)" 'ERR count should be greater than 0'
R flushall >/dev/null
eq 'RPUSH l a b c' "$(R RPUSH l a b c)" 3
eq 'BLMOVE l d LEFT RIGHT 0' "$(R BLMOVE l d LEFT RIGHT 0)" a
eq 'BLMOVE l d RIGHT LEFT 0' "$(R BLMOVE l d RIGHT LEFT 0)" c
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'c|a'
eq 'BLMOVE nokey d LEFT LEFT 0.01' "$(R BLMOVE nokey d LEFT LEFT 0.01)" ''
eq 'BLMOVE l d UP LEFT 0' "$(R BLMOVE l d UP LEFT 0)" 'ERR syntax error'
eq 'BLMOVE l d LEFT LEFT -1' "$(R BLMOVE l d LEFT LEFT -1)" 'ERR timeout is negative'
eq 'BLMOVE l d LEFT LEFT x' "$(R BLMOVE l d LEFT LEFT x)" 'ERR timeout is not a float or out of range'
eq 'SET s v' "$(R SET s v)" OK
eq 'BLMOVE s d LEFT LEFT 0' "$(R BLMOVE s d LEFT LEFT 0)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'BLMOVE l s LEFT LEFT 0' "$(R BLMOVE l s LEFT LEFT 0)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'BRPOPLPUSH l d 0' "$(R BRPOPLPUSH l d 0)" b
eq 'BRPOPLPUSH nokey d 0.01' "$(R BRPOPLPUSH nokey d 0.01)" ''
eq 'BRPOPLPUSH l d -1' "$(R BRPOPLPUSH l d -1)" 'ERR timeout is negative'
eq 'BRPOPLPUSH s d 0' "$(R BRPOPLPUSH s d 0)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'b|c|a'
eq 'EXISTS l' "$(R EXISTS l)" 0
R flushall >/dev/null
eq 'RPUSH l a b c d e' "$(R RPUSH l a b c d e)" 5
eq 'LMOVEM l d LEFT RIGHT' "$(R LMOVEM l d LEFT RIGHT)" a
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" a
eq 'LMOVEM l d LEFT RIGHT COUNT 2' "$(R LMOVEM l d LEFT RIGHT COUNT 2)" 'ERR syntax error'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" a
eq 'LMOVEM l d LEFT LEFT COUNT 2 OBO' "$(R LMOVEM l d LEFT LEFT COUNT 2 OBO)" 'c|b'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'c|b|a'
eq 'RPUSH l x y z' "$(R RPUSH l x y z)" 5
eq 'LMOVEM l d RIGHT LEFT COUNT 2 BULK' "$(R LMOVEM l d RIGHT LEFT COUNT 2 BULK)" 'y|z'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'y|z|c|b|a'
eq 'LMOVEM l d RIGHT RIGHT COUNT 2 OBO' "$(R LMOVEM l d RIGHT RIGHT COUNT 2 OBO)" 'x|e'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'y|z|c|b|a|x|e'
eq 'RPUSH l p q' "$(R RPUSH l p q)" 3
eq 'LMOVEM l d LEFT RIGHT EXACTLY 3' "$(R LMOVEM l d LEFT RIGHT EXACTLY 3)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT EXACTLY 2' "$(R LMOVEM l d LEFT RIGHT EXACTLY 2)" 'ERR syntax error'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'y|z|c|b|a|x|e'
eq 'EXISTS l' "$(R EXISTS l)" 1
eq 'LMOVEM nokey d LEFT RIGHT' "$(R LMOVEM nokey d LEFT RIGHT)" ''
eq 'LMOVEM nokey d LEFT RIGHT COUNT 2' "$(R LMOVEM nokey d LEFT RIGHT COUNT 2)" 'ERR syntax error'
eq 'LMOVEM nokey d LEFT RIGHT EXACTLY 2' "$(R LMOVEM nokey d LEFT RIGHT EXACTLY 2)" 'ERR syntax error'
eq 'RPUSH l a b c' "$(R RPUSH l a b c)" 6
eq 'LMOVEM l l LEFT RIGHT COUNT 2' "$(R LMOVEM l l LEFT RIGHT COUNT 2)" 'ERR syntax error'
eq 'LRANGE l 0 -1' "$(R LRANGE l 0 -1)" 'd|p|q|a|b|c'
eq 'LMOVEM l l RIGHT LEFT COUNT 2 BULK' "$(R LMOVEM l l RIGHT LEFT COUNT 2 BULK)" 'b|c'
eq 'LRANGE l 0 -1' "$(R LRANGE l 0 -1)" 'b|c|d|p|q|a'
eq 'LMOVEM l l LEFT LEFT COUNT 10' "$(R LMOVEM l l LEFT LEFT COUNT 10)" 'ERR syntax error'
eq 'LRANGE l 0 -1' "$(R LRANGE l 0 -1)" 'b|c|d|p|q|a'
eq 'LMOVEM l d LEFT RIGHT COUNT 0' "$(R LMOVEM l d LEFT RIGHT COUNT 0)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT COUNT -1' "$(R LMOVEM l d LEFT RIGHT COUNT -1)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT COUNT x' "$(R LMOVEM l d LEFT RIGHT COUNT x)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT EXACTLY 0' "$(R LMOVEM l d LEFT RIGHT EXACTLY 0)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT COUNT 1 EXACTLY 1' "$(R LMOVEM l d LEFT RIGHT COUNT 1 EXACTLY 1)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT OBO' "$(R LMOVEM l d LEFT RIGHT OBO)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT BULK' "$(R LMOVEM l d LEFT RIGHT BULK)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT COUNT' "$(R LMOVEM l d LEFT RIGHT COUNT)" 'ERR syntax error'
eq 'LMOVEM l d LEFT RIGHT FOO' "$(R LMOVEM l d LEFT RIGHT FOO)" 'ERR syntax error'
eq 'LMOVEM l d UP RIGHT' "$(R LMOVEM l d UP RIGHT)" 'ERR syntax error'
eq 'SET s v' "$(R SET s v)" OK
eq 'LMOVEM s d LEFT RIGHT' "$(R LMOVEM s d LEFT RIGHT)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LMOVEM l s LEFT RIGHT' "$(R LMOVEM l s LEFT RIGHT)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'LMOVEM l d LEFT' "$(R LMOVEM l d LEFT)" 'ERR wrong number of arguments for '"'"'lmovem'"'"' command'
R flushall >/dev/null
eq 'RPUSH l a b c d' "$(R RPUSH l a b c d)" 4
eq 'BLMOVEM l d LEFT RIGHT 0' "$(R BLMOVEM l d LEFT RIGHT 0)" a
eq 'BLMOVEM l d LEFT RIGHT 0 COUNT 2 BULK' "$(R BLMOVEM l d LEFT RIGHT 0 COUNT 2 BULK)" 'b|c'
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'a|b|c'
eq 'BLMOVEM nokey d LEFT RIGHT 0.01' "$(R BLMOVEM nokey d LEFT RIGHT 0.01)" ''
eq 'BLMOVEM nokey d LEFT RIGHT 0.01 EXACTLY 2' "$(R BLMOVEM nokey d LEFT RIGHT 0.01 EXACTLY 2)" 'ERR syntax error'
eq 'BLMOVEM l d LEFT RIGHT 0.01 EXACTLY 5' "$(R BLMOVEM l d LEFT RIGHT 0.01 EXACTLY 5)" 'ERR syntax error'
eq 'BLMOVEM l d LEFT RIGHT -1' "$(R BLMOVEM l d LEFT RIGHT -1)" 'ERR timeout is negative'
eq 'BLMOVEM l d LEFT RIGHT x' "$(R BLMOVEM l d LEFT RIGHT x)" 'ERR timeout is not a float or out of range'
eq 'BLMOVEM l d LEFT RIGHT' "$(R BLMOVEM l d LEFT RIGHT)" 'ERR wrong number of arguments for '"'"'blmovem'"'"' command'
R flushall >/dev/null

echo "--- 2. blocked clients wake in the order they came ---"
FP=$((SL_PORT_BASE + 2179))
"$BIN" create cache r8listf -p "$FP" --replicate "127.0.0.1:$P" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$FP" || bad "follower" "never answered"
R flushall >/dev/null
sleep 0.5
redis-cli -p "$P" blmpop 5 1 q left count 1 > "$WORK/w1" 2>&1 & W1=$!
sleep 0.3
redis-cli -p "$P" blmove q d left right 5 > "$WORK/w2" 2>&1 & W2=$!
sleep 0.3
redis-cli -p "$P" brpoplpush q d2 5 > "$WORK/w3" 2>&1 & W3=$!
sleep 0.3
redis-cli -p "$P" blmovem q d3 left right 5 count 2 obo > "$WORK/w4" 2>&1 & W4=$!
sleep 0.3
R rpush q a b c d e f >/dev/null
wait $W1 $W2 $W3 $W4
eq "the first waiter took the head" "$(paste -sd'|' "$WORK/w1")" "q|a"
eq "the second the next" "$(paste -sd'|' "$WORK/w2")" "b"
eq "the third the tail" "$(paste -sd'|' "$WORK/w3")" "f"
eq "the fourth two more" "$(paste -sd'|' "$WORK/w4")" "c|d"
eq "and what is left" "$(R lrange q 0 -1)" "e"
eq "where they went" "$(R lrange d 0 -1)/$(R lrange d2 0 -1)/$(R lrange d3 0 -1)" "b/f/c|d"
FR() { J redis-cli -p "$FP" "$@"; }
for _ in $(seq 1 50); do [ "$(FR lrange d3 0 -1)" = "c|d" ] && break; sleep 0.1; done
eq "the follower holds the same lists" "$(FR lrange q 0 -1)/$(FR lrange d 0 -1)/$(FR lrange d2 0 -1)/$(FR lrange d3 0 -1)" "e/b/f/c|d"
redis-cli -p "$P" blmpop 0.2 1 nothing left > "$WORK/w5" 2>&1
eq "a timeout answers a null array" "$(paste -sd'|' "$WORK/w5")" ""
eq "the follower refuses LPUSHX" "$(FR lpushx q z | cut -c1-8)" "READONLY"

echo "--- 2b. a circle of BRPOPLPUSHes comes round once ---"
redis-cli -p "$P" brpoplpush c1 c2 5 > "$WORK/c1" 2>&1 & C1=$!
sleep 0.3
redis-cli -p "$P" brpoplpush c2 c1 5 > "$WORK/c2" 2>&1 & C2=$!
sleep 0.3
R rpush c1 foo >/dev/null
wait $C1 $C2
eq "both were answered" "$(cat "$WORK/c1")/$(cat "$WORK/c2")" "foo/foo"
eq "and the element is back where it started" "$(R lrange c1 0 -1)/$(R lrange c2 0 -1)" "foo/"
eq "the cache still answers" "$(R ping)" "PONG"

echo "--- 3. across a restart ---"
R rpush keep x y z >/dev/null
R lmovem keep moved left right count 2 bulk >/dev/null
"$BIN" stop r8list >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
"$BIN" start r8list >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "the lists LMOVEM left are back" "$(R lrange keep 0 -1)/$(R lrange moved 0 -1)" "z/x|y"
eq "LPOS on the loaded list" "$(R lpos moved y)" "1"

echo "--- 4. --shards 4 ---"
"$BIN" create cache r8lists -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
RS rpush '{t}l' a b c d >/dev/null
eq "LPOS" "$(RS lpos '{t}l' c)" "2"
eq "LMPOP" "$(RS lmpop 2 '{t}x' '{t}l' right count 2)" "{t}l|d|c"
eq "LMOVEM under one tag" "$(RS lmovem '{t}l' '{t}m' left left count 2 bulk)|$(RS lrange '{t}m' 0 -1)" "a|b|a|b"
eq "LMOVEM across shards is refused" "$(RS lmovem '{x}l' '{y}m' left left | cut -c1-9)" "CROSSSLOT"
# A blocking command waits on the shard that owns its keys, at that shard's own port.
OWN=""
for sp in $((PS+1)) $((PS+2)) $((PS+3)) $((PS+4)); do
    case "$(J redis-cli -p "$sp" blmove '{t}e' '{t}f' left left 0.01)" in MOVED*|ERR*|*refused*) ;; *) OWN=$sp ;; esac
done
[ -n "$OWN" ] && ok || bad "the owning shard's port" "no shard port took a blocking command on {t}"
redis-cli -p "${OWN:-$PS}" blmove '{t}e' '{t}f' left left 5 > "$WORK/s1" 2>&1 & S1=$!
sleep 0.3
RS lpushx '{t}e' z >/dev/null
RS rpush '{t}e' z >/dev/null
wait $S1
eq "a push on a shard wakes BLMOVE" "$(paste -sd'|' "$WORK/s1")|$(RS lrange '{t}f' 0 -1)" "z|z"

echo "--- 5. LPOP and RPOP with a count, as Redis 8.12.2 answers them ---"
# The first reply line as it came, since redis-cli prints a null array and an empty one alike.
RAW() {
    exec 3<>"/dev/tcp/127.0.0.1/$P"
    local a l
    printf '*%d\r\n' $# >&3
    for a; do printf '$%d\r\n%s\r\n' ${#a} "$a" >&3; done
    IFS= read -r -t 2 l <&3
    exec 3>&-
    printf '%s' "${l%$'\r'}"
}
eq "LPOP of no key with count 0 is a null array" "$(RAW lpop nolist 0)" '*-1'
eq "RPOP of no key with count 3 is a null array" "$(RAW rpop nolist 3)" '*-1'
R rpush cl a >/dev/null
eq "LPOP count 0 of a list is an empty array" "$(RAW lpop cl 0)" '*0'
eq "LPOP with two counts" "$(R lpop cl 1 2)" "ERR wrong number of arguments for 'lpop' command"
eq "LPOP count -1" "$(R lpop cl -1)" "ERR value is out of range, must be positive"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
