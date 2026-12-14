#!/usr/bin/env bash
# Integration test: Redis 8 hash field deadlines and the hash commands the core lacked (HEXPIRE, HPEXPIRE, HEXPIREAT,
# HPEXPIREAT, HTTL, HPTTL, HEXPIRETIME, HPEXPIRETIME, HPERSIST, HGETDEL, HGETEX, HSETEX, HINCRBYFLOAT, HRANDFIELD,
# HSCAN NOVALUES, HIMPORT)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   Every reply and error of these commands as Redis 8.12.2 gives it; fields going when their deadline passes, lazily
#   under a command and actively under the sweep, with Redis's hexpired and del events; the deadlines and the
#   deletions reaching a follower; the deadlines surviving a restart; and the same answered on --shards 4.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8hash

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 hash field deadlines (HEXPIRE family, HGETDEL, HGETEX, HSETEX, HINCRBYFLOAT, HRANDFIELD, HIMPORT) ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2742))
FP=$((SL_PORT_BASE + 2743))
PS=$((SL_PORT_BASE + 2744))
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
# Several commands on one connection, as HIMPORT's fieldsets need, their replies joined by '|'.
S()  { printf '%s\n' "$@" | redis-cli -p "$P" 2>&1 | paste -sd'|'; }
SS() { printf '%s\n' "$@" | redis-cli -p "$PS" 2>&1 | paste -sd'|'; }

"$BIN" create cache r8hash -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. the reference's answers, line by line ---"
R flushall >/dev/null
eq 'HSET h a 1 b 2 c 3 d 4' "$(R HSET h a 1 b 2 c 3 d 4)" '4'
eq 'HEXPIRE h 100 FIELDS 2 a b' "$(R HEXPIRE h 100 FIELDS 2 a b)" '1|1'
eq 'HTTL h FIELDS 4 a b c zz' "$(R HTTL h FIELDS 4 a b c zz)" '100|100|-1|-2'
eq 'HEXPIRETIME nokey FIELDS 1 a' "$(R HEXPIRETIME nokey FIELDS 1 a)" '-2'
eq 'OBJECT ENCODING h' "$(R OBJECT ENCODING h)" 'listpackex'
eq 'HEXPIRE h 100 NX FIELDS 2 a c' "$(R HEXPIRE h 100 NX FIELDS 2 a c)" '0|1'
eq 'HEXPIRE h 200 XX FIELDS 3 a c zz' "$(R HEXPIRE h 200 XX FIELDS 3 a c zz)" '1|1|-2'
eq 'HEXPIRE h 50 GT FIELDS 2 a d' "$(R HEXPIRE h 50 GT FIELDS 2 a d)" '0|0'
eq 'HEXPIRE h 300 GT FIELDS 1 a' "$(R HEXPIRE h 300 GT FIELDS 1 a)" '1'
eq 'HEXPIRE h 400 LT FIELDS 2 a d' "$(R HEXPIRE h 400 LT FIELDS 2 a d)" '0|1'
eq 'HEXPIRE h 30 LT FIELDS 2 a d' "$(R HEXPIRE h 30 LT FIELDS 2 a d)" '1|1'
eq 'HTTL h FIELDS 4 a b c d' "$(R HTTL h FIELDS 4 a b c d)" '30|100|200|30'
eq 'HPERSIST h FIELDS 3 a c zz' "$(R HPERSIST h FIELDS 3 a c zz)" '1|1|-2'
eq 'HTTL h FIELDS 2 a c' "$(R HTTL h FIELDS 2 a c)" '-1|-1'
eq 'HEXPIRE h 0 FIELDS 1 b' "$(R HEXPIRE h 0 FIELDS 1 b)" '2'
eq 'HGETALL h' "$(R HGETALL h)" 'd|4|c|3|a|1'
eq 'HPEXPIRE h 0 FIELDS 3 a c d' "$(R HPEXPIRE h 0 FIELDS 3 a c d)" '2|2|2'
eq 'EXISTS h' "$(R EXISTS h)" '0'
eq 'HEXPIRE nokey 100 FIELDS 2 a b' "$(R HEXPIRE nokey 100 FIELDS 2 a b)" '-2|-2'
eq 'HSET h a 1' "$(R HSET h a 1)" '1'
eq 'HEXPIREAT h 4102444800 FIELDS 1 a' "$(R HEXPIREAT h 4102444800 FIELDS 1 a)" '1'
eq 'HEXPIRETIME h FIELDS 1 a' "$(R HEXPIRETIME h FIELDS 1 a)" '4102444800'
eq 'HPEXPIREAT h 4102444800123 FIELDS 1 a' "$(R HPEXPIREAT h 4102444800123 FIELDS 1 a)" '1'
eq 'HPEXPIRETIME h FIELDS 1 a' "$(R HPEXPIRETIME h FIELDS 1 a)" '4102444800123'
eq 'HEXPIRETIME h FIELDS 1 a' "$(R HEXPIRETIME h FIELDS 1 a)" '4102444801'
eq 'HEXPIRE h abc FIELDS 1 a' "$(R HEXPIRE h abc FIELDS 1 a)" 'ERR value is not an integer or out of range'
eq 'HEXPIRE h -1 FIELDS 1 a' "$(R HEXPIRE h -1 FIELDS 1 a)" 'ERR invalid expire time, must be >= 0'
eq 'HEXPIRE h 70368744178 FIELDS 1 a' "$(R HEXPIRE h 70368744178 FIELDS 1 a)" 'ERR invalid expire time in '"'"'hexpire'"'"' command'
eq 'HPEXPIREAT h 70368744177664 FIELDS 1 a' "$(R HPEXPIREAT h 70368744177664 FIELDS 1 a)" 'ERR invalid expire time in '"'"'hpexpireat'"'"' command'
eq 'HEXPIRE h 100 FIELDS 0 a' "$(R HEXPIRE h 100 FIELDS 0 a)" 'ERR Parameter `numFields` should be greater than 0'
eq 'HEXPIRE h 100 FIELDS 2 a' "$(R HEXPIRE h 100 FIELDS 2 a)" 'ERR wrong number of arguments'
eq 'HEXPIRE h 100 FIELDS 1 a FIELDS 1 b' "$(R HEXPIRE h 100 FIELDS 1 a FIELDS 1 b)" 'ERR FIELDS keyword specified multiple times'
eq 'HEXPIRE h 100 FIELDS 1' "$(R HEXPIRE h 100 FIELDS 1)" 'ERR wrong number of arguments for '"'"'hexpire'"'"' command'
eq 'HEXPIRE h 100 NX XX FIELDS 1 a' "$(R HEXPIRE h 100 NX XX FIELDS 1 a)" 'ERR Multiple condition flags specified'
eq 'HEXPIRE h 100 FOO FIELDS 1 a' "$(R HEXPIRE h 100 FOO FIELDS 1 a)" 'ERR unknown argument: FOO'
eq 'HEXPIRE h 100 NX' "$(R HEXPIRE h 100 NX)" 'ERR wrong number of arguments for '"'"'hexpire'"'"' command'
eq 'HEXPIRE h FIELDS 1 a 100' "$(R HEXPIRE h FIELDS 1 a 100)" 'ERR value is not an integer or out of range'
eq 'HTTL h fieldz 1 a' "$(R HTTL h fieldz 1 a)" 'ERR Mandatory argument FIELDS is missing or not at the right position'
eq 'HTTL h FIELDS 0 a' "$(R HTTL h FIELDS 0 a)" 'ERR Number of fields must be a positive integer'
eq 'HTTL h FIELDS 2 a' "$(R HTTL h FIELDS 2 a)" 'ERR The `numfields` parameter must match the number of arguments'
eq 'SET s x' "$(R SET s x)" 'OK'
eq 'HEXPIRE s 100 FIELDS 1 a' "$(R HEXPIRE s 100 FIELDS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'HTTL s FIELDS 1 a' "$(R HTTL s FIELDS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'HPERSIST s FIELDS 1 a' "$(R HPERSIST s FIELDS 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
R flushall >/dev/null
eq 'HSET h a 1 b 2 c 3' "$(R HSET h a 1 b 2 c 3)" '3'
eq 'HGETDEL h FIELDS 2 a zz' "$(R HGETDEL h FIELDS 2 a zz)" '1'
eq 'HGETDEL h FIELDS 3 b b c' "$(R HGETDEL h FIELDS 3 b b c)" '2||3'
eq 'EXISTS h' "$(R EXISTS h)" '0'
eq 'HGETDEL h FIELDS 2 a' "$(R HGETDEL h FIELDS 2 a)" 'ERR The `numfields` parameter must match the number of arguments'
eq 'HGETDEL h FOO 1 a' "$(R HGETDEL h FOO 1 a)" 'ERR Mandatory argument FIELDS is missing or not at the right position'
R flushall >/dev/null
eq 'HSET h a 1 b 2 c 3' "$(R HSET h a 1 b 2 c 3)" '3'
eq 'HGETEX h EX 100 FIELDS 2 a zz' "$(R HGETEX h EX 100 FIELDS 2 a zz)" '1'
eq 'HTTL h FIELDS 2 a b' "$(R HTTL h FIELDS 2 a b)" '100|-1'
eq 'HGETEX h EXAT 4102444800 FIELDS 1 b' "$(R HGETEX h EXAT 4102444800 FIELDS 1 b)" '2'
eq 'HEXPIRETIME h FIELDS 1 b' "$(R HEXPIRETIME h FIELDS 1 b)" '4102444800'
eq 'HGETEX h PERSIST FIELDS 3 a b c' "$(R HGETEX h PERSIST FIELDS 3 a b c)" '1|2|3'
eq 'HTTL h FIELDS 3 a b c' "$(R HTTL h FIELDS 3 a b c)" '-1|-1|-1'
eq 'HGETEX h EX 0 FIELDS 1 c' "$(R HGETEX h EX 0 FIELDS 1 c)" '3'
eq 'HGETALL h' "$(R HGETALL h)" 'b|2|a|1'
eq 'HGETEX nokey EX 10 FIELDS 2 a b' "$(R HGETEX nokey EX 10 FIELDS 2 a b)" ''
eq 'HGETEX h EX 10 PERSIST FIELDS 1 a' "$(R HGETEX h EX 10 PERSIST FIELDS 1 a)" 'ERR Only one of EX, PX, EXAT, PXAT or PERSIST arguments can be specified'
eq 'HGETEX h KEEPTTL FIELDS 1 a' "$(R HGETEX h KEEPTTL FIELDS 1 a)" 'ERR unknown argument: KEEPTTL'
eq 'HGETEX h FIELDS 1 a EX' "$(R HGETEX h FIELDS 1 a EX)" 'ERR missing expire time'
eq 'HGETEX h EX -1 FIELDS 1 a' "$(R HGETEX h EX -1 FIELDS 1 a)" 'ERR invalid expire time, must be >= 0'
eq 'HGETEX h FIELDS 0 a' "$(R HGETEX h FIELDS 0 a)" 'ERR invalid number of fields'
eq 'HGETEX h FIELDS 1 a b' "$(R HGETEX h FIELDS 1 a b)" 'ERR unknown argument: b'
R flushall >/dev/null
eq 'HSETEX h FIELDS 2 a 1 b 2' "$(R HSETEX h FIELDS 2 a 1 b 2)" '1'
eq 'HSETEX h EX 100 FIELDS 1 a 10' "$(R HSETEX h EX 100 FIELDS 1 a 10)" '1'
eq 'HTTL h FIELDS 2 a b' "$(R HTTL h FIELDS 2 a b)" '100|-1'
eq 'HSETEX h FIELDS 1 a 11' "$(R HSETEX h FIELDS 1 a 11)" '1'
eq 'HTTL h FIELDS 1 a' "$(R HTTL h FIELDS 1 a)" '-1'
eq 'HSETEX h EX 100 FIELDS 1 a 12' "$(R HSETEX h EX 100 FIELDS 1 a 12)" '1'
eq 'HSETEX h KEEPTTL FIELDS 1 a 13' "$(R HSETEX h KEEPTTL FIELDS 1 a 13)" '1'
eq 'HTTL h FIELDS 1 a' "$(R HTTL h FIELDS 1 a)" '100'
eq 'HSETEX h FNX FIELDS 2 a 1 c 3' "$(R HSETEX h FNX FIELDS 2 a 1 c 3)" '0'
eq 'HSETEX h FNX FIELDS 1 c 3' "$(R HSETEX h FNX FIELDS 1 c 3)" '1'
eq 'HSETEX h FXX FIELDS 2 a 1 d 4' "$(R HSETEX h FXX FIELDS 2 a 1 d 4)" '0'
eq 'HSETEX h FXX EX 50 FIELDS 2 a 1 b 2' "$(R HSETEX h FXX EX 50 FIELDS 2 a 1 b 2)" '1'
eq 'HTTL h FIELDS 3 a b c' "$(R HTTL h FIELDS 3 a b c)" '50|50|-1'
eq 'HSETEX nokey FXX FIELDS 1 a 1' "$(R HSETEX nokey FXX FIELDS 1 a 1)" '0'
eq 'HSETEX h EX 0 FIELDS 1 c 9' "$(R HSETEX h EX 0 FIELDS 1 c 9)" '1'
eq 'HGETALL h' "$(R HGETALL h)" 'a|1|b|2'
eq 'HSETEX h EX 10 KEEPTTL FIELDS 1 a 1' "$(R HSETEX h EX 10 KEEPTTL FIELDS 1 a 1)" 'ERR Only one of EX, PX, EXAT, PXAT or KEEPTTL arguments can be specified'
eq 'HSETEX h FXX FNX FIELDS 1 a 1' "$(R HSETEX h FXX FNX FIELDS 1 a 1)" 'ERR Only one of FXX or FNX arguments can be specified'
eq 'HSETEX h FIELDS 2 a 1' "$(R HSETEX h FIELDS 2 a 1)" 'ERR wrong number of arguments'
eq 'HSETEX h FIELDS 1 a 1 b 2' "$(R HSETEX h FIELDS 1 a 1 b 2)" 'ERR unknown argument: b'
eq 'HSETEX h EX 10 2 a 1 b 2' "$(R HSETEX h EX 10 2 a 1 b 2)" 'ERR unknown argument: 2'
R flushall >/dev/null
eq 'HINCRBYFLOAT h f 10.5' "$(R HINCRBYFLOAT h f 10.5)" '10.5'
eq 'HINCRBYFLOAT h f 0.1' "$(R HINCRBYFLOAT h f 0.1)" '10.6'
eq 'HINCRBYFLOAT h f -5' "$(R HINCRBYFLOAT h f -5)" '5.6'
eq 'HINCRBYFLOAT h f 1e3' "$(R HINCRBYFLOAT h f 1e3)" '1005.59999999999999998'
eq 'HSET h s abc' "$(R HSET h s abc)" '1'
eq 'HINCRBYFLOAT h s 1' "$(R HINCRBYFLOAT h s 1)" 'ERR hash value is not a float'
eq 'HINCRBYFLOAT h f abc' "$(R HINCRBYFLOAT h f abc)" 'ERR value is not a valid float'
eq 'HINCRBYFLOAT h f inf' "$(R HINCRBYFLOAT h f inf)" 'ERR value is NaN or Infinity'
eq 'HSET h big 1.7e308' "$(R HSET h big 1.7e308)" '1'
eq 'HINCRBYFLOAT h big 1.7e308' "$(R HINCRBYFLOAT h big 1.7e308)" '340000000000000000006273556050395193590540427779388267466087171526404912102411641988123739177800600673957047683771263425322806997836001586961457274820033393094901317200013624802610872515245814124760542925564488876540887382670905522638137419003805178364056052028734561012664811529831035124023358619554802565120'
eq 'HEXPIRE h 100 FIELDS 1 f' "$(R HEXPIRE h 100 FIELDS 1 f)" '1'
eq 'HINCRBYFLOAT h f 1' "$(R HINCRBYFLOAT h f 1)" '1006.59999999999999998'
eq 'HTTL h FIELDS 1 f' "$(R HTTL h FIELDS 1 f)" '100'
eq 'HSET h f 5' "$(R HSET h f 5)" '0'
eq 'HTTL h FIELDS 1 f' "$(R HTTL h FIELDS 1 f)" '-1'
R flushall >/dev/null
eq 'HRANDFIELD nokey' "$(R HRANDFIELD nokey)" ''
eq 'HRANDFIELD nokey 5' "$(R HRANDFIELD nokey 5)" ''
eq 'HSET h a 1' "$(R HSET h a 1)" '1'
eq 'HRANDFIELD h' "$(R HRANDFIELD h)" 'a'
eq 'HRANDFIELD h -3' "$(R HRANDFIELD h -3)" 'a|a|a'
eq 'HRANDFIELD h -2 WITHVALUES' "$(R HRANDFIELD h -2 WITHVALUES)" 'a|1|a|1'
eq 'HRANDFIELD h 5 WITHVALUES' "$(R HRANDFIELD h 5 WITHVALUES)" 'a|1'
eq 'HRANDFIELD h 0' "$(R HRANDFIELD h 0)" ''
eq 'HRANDFIELD h 1 withvalue' "$(R HRANDFIELD h 1 withvalue)" 'ERR syntax error'
eq 'HRANDFIELD h x' "$(R HRANDFIELD h x)" 'ERR value is not an integer or out of range'
eq 'HRANDFIELD h 9223372036854775807 WITHVALUES' "$(R HRANDFIELD h 9223372036854775807 WITHVALUES)" 'ERR value is out of range'
R flushall >/dev/null
eq 'HSET h a 1' "$(R HSET h a 1)" '1'
eq 'HSCAN h 0 NOVALUES' "$(R HSCAN h 0 NOVALUES)" '0|a'
eq 'SADD st a' "$(R SADD st a)" '1'
eq 'SSCAN st 0 NOVALUES' "$(R SSCAN st 0 NOVALUES)" 'ERR NOVALUES option can only be used in HSCAN'

echo "--- 2. HIMPORT on one connection ---"
R flushall >/dev/null
eq "PREPARE, SET, the template order, a new field, a deadline, the errors, DISCARD" \
   "$(S 'HIMPORT PREPARE fs b a ccc dd' 'HIMPORT SET k fs 1 2 3 4' 'OBJECT ENCODING k' 'HGETALL k' 'HSET k zz 5' 'HGETALL k' 'HEXPIRE k 100 FIELDS 1 a' 'OBJECT ENCODING k' 'HIMPORT SET k2 nofs 1' 'HIMPORT SET k2 fs 1' 'HIMPORT DISCARD fs' 'HIMPORT DISCARDALL')" \
   'OK|OK|template-listpack|a|2|b|1|dd|4|ccc|3|1|a|2|b|1|dd|4|zz|5|ccc|3|1|listpackex|ERR no such fieldset||ERR value count does not match fieldset field count||1|0'
eq "a fieldset is the connection's own" "$(R HIMPORT SET k3 fs 1 2 3 4)" 'ERR no such fieldset'
eq "INFO counts one template per field set and the hashes made from them" \
   "$(printf '%s\n' 'HIMPORT PREPARE fs x y z' 'HIMPORT SET r1 fs 1 2 3' 'HIMPORT SET r2 fs 1 2 3' 'HIMPORT PREPARE fs2 z x y' 'HSET r1 w 1' 'INFO stats' | redis-cli -p "$P" | tr -d '\r' | grep -E '^hash_template' | paste -sd'|')" \
   'hash_templates:2|hash_template_keys:2'
eq "HMGET refuses a key of another type" "$(R set str x >/dev/null; R hmget str a b)" 'WRONGTYPE Operation against a key holding the wrong kind of value'

echo "--- 3. fields go when their deadline passes ---"
R flushall >/dev/null
R config set notify-keyspace-events KEA >/dev/null
timeout 5 redis-cli -p "$P" --csv psubscribe '__keyevent@0__:*' > "$WORK/ev" 2>&1 & SUB=$!
sleep 0.3
R hset n a 1 b 2 c 3 >/dev/null; R hexpire n 100 FIELDS 1 a >/dev/null; R hpersist n FIELDS 1 a >/dev/null
R hpexpire n 1 FIELDS 1 b >/dev/null; sleep 0.5
R hgetex n EX 100 FIELDS 1 c >/dev/null; R hsetex n PX 1 FIELDS 1 d 4 >/dev/null; sleep 0.5
R hgetdel n FIELDS 2 a c >/dev/null
R hset k a 1 >/dev/null; R hexpire k 0 FIELDS 1 a >/dev/null; R hincrbyfloat k f 1.5 >/dev/null; R hsetex k EX 0 FIELDS 1 f 2 >/dev/null
sleep 0.3
R config set notify-keyspace-events "" >/dev/null
kill "$SUB" 2>/dev/null; wait "$SUB" 2>/dev/null
eq "the events, as Redis fires them" "$(grep '^"pmessage"' "$WORK/ev" | cut -d, -f3- | paste -sd' ')" \
   '"__keyevent@0__:hset","n" "__keyevent@0__:hexpire","n" "__keyevent@0__:hpersist","n" "__keyevent@0__:hexpire","n" "__keyevent@0__:hexpired","n" "__keyevent@0__:hexpire","n" "__keyevent@0__:hset","n" "__keyevent@0__:hexpire","n" "__keyevent@0__:hexpired","n" "__keyevent@0__:hdel","n" "__keyevent@0__:del","n" "__keyevent@0__:hset","k" "__keyevent@0__:hdel","k" "__keyevent@0__:del","k" "__keyevent@0__:hincrbyfloat","k" "__keyevent@0__:hset","k" "__keyevent@0__:hdel","k" "__keyevent@0__:del","k"'
R hset lazy a 1 b 2 c 3 >/dev/null
R hpexpire lazy 50 FIELDS 2 a b >/dev/null
sleep 0.2
eq "no read shows a field past its deadline" "$(R hget lazy a)/$(R hmget lazy a b c)/$(R hgetall lazy)/$(R hlen lazy)/$(R hexists lazy b)" '/||3/c|3/1/0'
R hset gone a 1 >/dev/null
R hpexpire gone 50 FIELDS 1 a >/dev/null
sleep 0.4
eq "the sweep takes the last field and the key with it" "$(R exists gone)" 0
eq "INFO counts what expired and the keys that still hold deadlines" \
   "$(redis-cli -p "$P" info stats | tr -d '\r' | grep -c '^expired_subkeys:[1-9]')/$(R info keyspace | tr -d '\r' | grep -o 'subexpiry=[0-9]*')" '1/subexpiry=0'
R hset many f1 1 f2 2 >/dev/null
R hexpireat many 4102444800 FIELDS 1 f1 >/dev/null
eq "subexpiry counts a key with a deadline" "$(R info keyspace | tr -d '\r' | grep -o 'subexpiry=[0-9]*')" 'subexpiry=1'
R eval "redis.call('RESTORE', KEYS[2], 0, redis.call('DUMP', KEYS[1])) return 1" 2 many many2 >/dev/null
eq "DUMP and RESTORE carry the deadlines" "$(R hexpiretime many2 FIELDS 2 f1 f2)/$(R object encoding many2)" '4102444800|-1/listpackex'
R rename many2 many3 >/dev/null
eq "RENAME takes them along" "$(R hexpiretime many3 FIELDS 2 f1 f2)" '4102444800|-1'
R copy many3 many4 >/dev/null
eq "and COPY copies them" "$(R hexpiretime many4 FIELDS 2 f1 f2)/$(R object encoding many4)" '4102444800|-1/listpackex'

echo "--- 4. a follower is told the deadlines and the deletions ---"
"$BIN" create cache r8hashf -p "$FP" --replicate "127.0.0.1:$P" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$FP" || bad "follower" "never answered"
sleep 1
R hset rep a 1 b 2 c 3 >/dev/null
R hexpireat rep 4102444800 FIELDS 1 a >/dev/null
R hsetex rep EXAT 4102444900 FIELDS 1 d 4 >/dev/null
R hpexpire rep 100 FIELDS 1 b >/dev/null
R hincrbyfloat rep c 0.5 >/dev/null
R hgetdel rep FIELDS 1 zz >/dev/null
sleep 0.6
eq "the follower holds the deadlines and the values" "$(FR hexpiretime rep FIELDS 4 a b c d)/$(FR hgetall rep)" '4102444800|-2|-1|4102444900/a|1|d|4|c|3.5'
eq "the full sync carries them" "$(FR hexpiretime many FIELDS 2 f1 f2)" '4102444800|-1'
eq "the follower refuses HEXPIRE" "$(FR hexpire rep 10 FIELDS 1 a | cut -c1-8)" "READONLY"

echo "--- 5. across a restart ---"
R flushall >/dev/null
R hset keep a 1 b 2 c 3 >/dev/null
R hexpireat keep 4102444800 FIELDS 1 a >/dev/null
R hpexpire keep 300 FIELDS 1 b >/dev/null
R sadd keepset x >/dev/null
"$BIN" stop r8hash >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
sleep 0.5
"$BIN" start r8hash >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "a deadline still ahead is back, one that passed is gone" "$(R hexpiretime keep FIELDS 3 a b c)/$(R hgetall keep)/$(R object encoding keep)" '4102444800|-2|-1/a|1|c|3/listpackex'

echo "--- 6. --shards 4 ---"
"$BIN" create cache r8hashs -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
for k in h1 h2 h3 h4 h5 h6; do RS hset $k a 1 b 2 >/dev/null; RS hexpire $k 100 FIELDS 1 a >/dev/null; done
eq "every shard keeps its keys' deadlines" "$(for k in h1 h2 h3 h4 h5 h6; do RS httl $k FIELDS 2 a b; done | paste -sd' ')" '100|-1 100|-1 100|-1 100|-1 100|-1 100|-1'
RS hpexpire h3 1 FIELDS 1 b >/dev/null
sleep 0.4
eq "and expires them" "$(RS hgetall h3)" 'a|1'
eq "HIMPORT SET reaches the shard owning the key" "$(SS 'HIMPORT PREPARE fs b a' 'HIMPORT SET x1 fs 1 2' 'HIMPORT SET x2 fs 1 2' 'HIMPORT SET x3 fs 1 2' 'HIMPORT SET x4 fs 1' 'HGETALL x1' 'HGETALL x2' 'OBJECT ENCODING x3')" \
   'OK|OK|OK|OK|ERR value count does not match fieldset field count||a|2|b|1|a|2|b|1|template-listpack'
eq "RENAME under one tag keeps the deadlines" "$( { RS hset '{t}a' f 1 >/dev/null; RS hexpire '{t}a' 100 FIELDS 1 f >/dev/null; RS rename '{t}a' '{t}b'; RS httl '{t}b' FIELDS 1 f; } | paste -sd'|')" 'OK|100'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
