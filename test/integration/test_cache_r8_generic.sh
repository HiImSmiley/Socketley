#!/usr/bin/env bash
# Integration test: Redis 8 generic commands (SORT, SORT_RO, COPY DB, MIGRATE, BLESS, FLUSHALL ASYNC|SYNC)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   SORT and SORT_RO with BY, GET (a hash's field too), LIMIT, ALPHA and STORE; COPY's DB, which with one database
#   answers as Redis configured with `databases 1` does; MIGRATE carrying keys to another cache for real; BLESS's
#   marks, which eviction passes over and which survive a restart; and FLUSHALL/FLUSHDB's ASYNC and SYNC.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8generic

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 generic commands (SORT, SORT_RO, COPY DB, MIGRATE, BLESS, FLUSHALL ASYNC|SYNC) ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2185))
PS=$((SL_PORT_BASE + 2188))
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

"$BIN" create cache r8generic -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- the reference's answers, line by line ---"
R flushall >/dev/null
eq 'RPUSH l 3 1 2 10 -5 2.5' "$(R RPUSH l 3 1 2 10 -5 2.5)" 6
eq 'SORT l' "$(R SORT l)" '-5|1|2|2.5|3|10'
eq 'SORT l DESC' "$(R SORT l DESC)" '10|3|2.5|2|1|-5'
eq 'SORT l LIMIT 1 2' "$(R SORT l LIMIT 1 2)" '1|2'
eq 'SORT l LIMIT 1 -1' "$(R SORT l LIMIT 1 -1)" '1|2|2.5|3|10'
eq 'SORT l LIMIT -5 2' "$(R SORT l LIMIT -5 2)" '-5|1'
eq 'SORT l LIMIT 10 2' "$(R SORT l LIMIT 10 2)" ''
eq 'SORT l DESC LIMIT 0 3' "$(R SORT l DESC LIMIT 0 3)" '10|3|2.5'
eq 'SORT l ALPHA' "$(R SORT l ALPHA)" '-5|1|10|2|2.5|3'
eq 'SORT l ALPHA DESC' "$(R SORT l ALPHA DESC)" '3|2.5|2|10|1|-5'
eq 'SORT_RO l' "$(R SORT_RO l)" '-5|1|2|2.5|3|10'
eq 'SORT_RO l DESC LIMIT 0 2' "$(R SORT_RO l DESC LIMIT 0 2)" '10|3'
eq 'SORT l BY nosort' "$(R SORT l BY nosort)" '3|1|2|10|-5|2.5'
eq 'SORT l BY nosort DESC' "$(R SORT l BY nosort DESC)" '2.5|-5|10|2|1|3'
eq 'SORT l BY nosort LIMIT 1 2' "$(R SORT l BY nosort LIMIT 1 2)" '1|2'
eq 'SORT l BY nosort DESC LIMIT 1 2' "$(R SORT l BY nosort DESC LIMIT 1 2)" '-5|10'
eq 'SORT l BY nosort LIMIT 10 2' "$(R SORT l BY nosort LIMIT 10 2)" ''
eq 'SORT l LIMIT x 1' "$(R SORT l LIMIT x 1)" 'ERR value is not an integer or out of range'
eq 'SORT l LIMIT 0' "$(R SORT l LIMIT 0)" 'ERR syntax error'
eq 'SORT l FOO' "$(R SORT l FOO)" 'ERR syntax error'
eq 'SORT l STORE' "$(R SORT l STORE)" 'ERR syntax error'
eq 'SORT_RO l STORE d' "$(R SORT_RO l STORE d)" 'ERR syntax error'
eq 'RPUSH w b A a B é e _ 1' "$(R RPUSH w b A a B 'é' e _ 1)" 8
eq 'SORT w ALPHA' "$(R SORT w ALPHA)" '1|A|B|_|a|b|e|é'
eq 'SORT w' "$(R SORT w)" 'ERR One or more scores can'"'"'t be converted into double'
eq 'SORT w ALPHA LIMIT 2 3' "$(R SORT w ALPHA LIMIT 2 3)" 'B|_|a'
R flushall >/dev/null
eq 'RPUSH l 1 2 3' "$(R RPUSH l 1 2 3)" 3
eq 'SET w_1 30' "$(R SET w_1 30)" OK
eq 'SET w_2 10' "$(R SET w_2 10)" OK
eq 'SET w_3 20' "$(R SET w_3 20)" OK
eq 'SORT l BY w_*' "$(R SORT l BY 'w_*')" '2|3|1'
eq 'SORT l BY w_* DESC' "$(R SORT l BY 'w_*' DESC)" '1|3|2'
eq 'SORT l BY w_* GET #' "$(R SORT l BY 'w_*' GET '#')" '2|3|1'
eq 'SORT l BY w_* GET w_* GET #' "$(R SORT l BY 'w_*' GET 'w_*' GET '#')" '10|2|20|3|30|1'
eq 'SET o_1 one' "$(R SET o_1 one)" OK
eq 'SET o_3 three' "$(R SET o_3 three)" OK
eq 'SORT l BY w_* GET o_*' "$(R SORT l BY 'w_*' GET 'o_*')" '|three|one'
eq 'SORT l GET o_* GET #' "$(R SORT l GET 'o_*' GET '#')" 'one|1||2|three|3'
eq 'SORT l BY w_* ALPHA' "$(R SORT l BY 'w_*' ALPHA)" '2|3|1'
eq 'HSET h_1 f z' "$(R HSET h_1 f z)" 1
eq 'HSET h_2 f x' "$(R HSET h_2 f x)" 1
eq 'HSET h_3 f y' "$(R HSET h_3 f y)" 1
eq 'SORT l BY h_*->f ALPHA' "$(R SORT l BY 'h_*->f' ALPHA)" '2|3|1'
eq 'SORT l BY h_*->f ALPHA GET h_*->f' "$(R SORT l BY 'h_*->f' ALPHA GET 'h_*->f')" 'x|y|z'
eq 'SORT l BY h_*->f' "$(R SORT l BY 'h_*->f')" 'ERR One or more scores can'"'"'t be converted into double'
eq 'SORT l GET h_*->f GET h_*->nof' "$(R SORT l GET 'h_*->f' GET 'h_*->nof')" 'z||x||y'
eq 'SORT l BY nokey_*' "$(R SORT l BY 'nokey_*')" '1|2|3'
eq 'SORT l BY nokey_* ALPHA' "$(R SORT l BY 'nokey_*' ALPHA)" '1|2|3'
eq 'SORT l GET nokey' "$(R SORT l GET nokey)" ''
eq 'SORT l BY w_* STORE d' "$(R SORT l BY 'w_*' STORE d)" 3
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" '2|3|1'
eq 'TYPE d' "$(R TYPE d)" list
eq 'SORT l BY w_* GET o_* STORE d' "$(R SORT l BY 'w_*' GET 'o_*' STORE d)" 3
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" '|three|one'
eq 'SORT nokey STORE d' "$(R SORT nokey STORE d)" 0
eq 'EXISTS d' "$(R EXISTS d)" 0
eq 'SADD dd 1' "$(R SADD dd 1)" 1
eq 'SORT l STORE dd' "$(R SORT l STORE dd)" 3
eq 'TYPE dd' "$(R TYPE dd)" list
eq 'SORT l LIMIT 5 5 STORE dd' "$(R SORT l LIMIT 5 5 STORE dd)" 0
eq 'EXISTS dd' "$(R EXISTS dd)" 0
R flushall >/dev/null
eq 'SADD s 5 3 9 1' "$(R SADD s 5 3 9 1)" 4
eq 'SORT s' "$(R SORT s)" '1|3|5|9'
eq 'SORT s DESC' "$(R SORT s DESC)" '9|5|3|1'
eq 'SORT s LIMIT 0 2' "$(R SORT s LIMIT 0 2)" '1|3'
eq 'SORT s BY nosort STORE d' "$(R SORT s BY nosort STORE d)" 4
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" '1|3|5|9'
R SORT s BY nosort >/dev/null
eq 'ZADD z 3 a 1 b 2 c' "$(R ZADD z 3 a 1 b 2 c)" 3
eq 'SORT z ALPHA' "$(R SORT z ALPHA)" 'a|b|c'
eq 'SORT z BY nosort' "$(R SORT z BY nosort)" 'b|c|a'
eq 'SORT z BY nosort DESC' "$(R SORT z BY nosort DESC)" 'a|c|b'
eq 'SORT z BY nosort LIMIT 1 1' "$(R SORT z BY nosort LIMIT 1 1)" c
eq 'SORT z BY nosort DESC LIMIT 1 1' "$(R SORT z BY nosort DESC LIMIT 1 1)" c
eq 'SORT z BY nosort STORE d' "$(R SORT z BY nosort STORE d)" 3
eq 'LRANGE d 0 -1' "$(R LRANGE d 0 -1)" 'b|c|a'
eq 'SORT z' "$(R SORT z)" 'ERR One or more scores can'"'"'t be converted into double'
eq 'RPUSH nn a b' "$(R RPUSH nn a b)" 2
eq 'SORT nn' "$(R SORT nn)" 'ERR One or more scores can'"'"'t be converted into double'
eq 'SET str v' "$(R SET str v)" OK
eq 'SORT str' "$(R SORT str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'HSET hh f v' "$(R HSET hh f v)" 1
eq 'SORT hh' "$(R SORT hh)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SORT nokey' "$(R SORT nokey)" ''
eq 'SORT nokey ALPHA DESC LIMIT 0 1' "$(R SORT nokey ALPHA DESC LIMIT 0 1)" ''
eq SORT "$(R SORT)" 'ERR wrong number of arguments for '"'"'sort'"'"' command'
R flushall >/dev/null
eq 'SET a 1' "$(R SET a 1)" OK
eq 'COPY a b DB 0' "$(R COPY a b DB 0)" 1
eq 'GET b' "$(R GET b)" 1
eq 'COPY a b DB 0' "$(R COPY a b DB 0)" 0
eq 'COPY a b DB 0 REPLACE' "$(R COPY a b DB 0 REPLACE)" 1
R COPY a c DB 1 >/dev/null
eq 'COPY a c DB -1' "$(R COPY a c DB -1)" 'ERR DB index is out of range'
eq 'COPY a c DB x' "$(R COPY a c DB x)" 'ERR value is not an integer or out of range'
eq 'COPY a a' "$(R COPY a a)" 'ERR source and destination objects are the same'
eq 'COPY a a DB 0' "$(R COPY a a DB 0)" 'ERR source and destination objects are the same'
R COPY nokey x DB 1 >/dev/null
eq 'COPY nokey x' "$(R COPY nokey x)" 0
eq 'COPY a c FOO' "$(R COPY a c FOO)" 'ERR syntax error'
eq 'COPY a c DB' "$(R COPY a c DB)" 'ERR syntax error'
eq 'COPY a c REPLACE REPLACE' "$(R COPY a c REPLACE REPLACE)" 1
R COPY >/dev/null
eq 'RPUSH l x' "$(R RPUSH l x)" 1
eq 'COPY a l' "$(R COPY a l)" 0
eq 'COPY a l REPLACE' "$(R COPY a l REPLACE)" 1
eq 'TYPE l' "$(R TYPE l)" string
R flushall >/dev/null
eq 'SET a 1' "$(R SET a 1)" OK
eq 'FLUSHALL ASYNC' "$(R FLUSHALL ASYNC)" OK
eq DBSIZE "$(R DBSIZE)" 0
eq 'SET a 1' "$(R SET a 1)" OK
eq 'FLUSHALL SYNC' "$(R FLUSHALL SYNC)" OK
eq DBSIZE "$(R DBSIZE)" 0
eq 'SET a 1' "$(R SET a 1)" OK
eq 'FLUSHDB ASYNC' "$(R FLUSHDB ASYNC)" OK
eq 'SET a 1' "$(R SET a 1)" OK
eq 'FLUSHDB sync' "$(R FLUSHDB sync)" OK
eq DBSIZE "$(R DBSIZE)" 0
eq 'FLUSHALL FOO' "$(R FLUSHALL FOO)" 'ERR syntax error'
eq 'FLUSHALL ASYNC SYNC' "$(R FLUSHALL ASYNC SYNC)" 'ERR syntax error'
eq 'FLUSHDB x' "$(R FLUSHDB x)" 'ERR syntax error'
eq FLUSHALL "$(R FLUSHALL)" OK
R flushall >/dev/null
eq 'SET k v' "$(R SET k v)" OK
eq 'BLESS SET k NO-EVICT' "$(R BLESS SET k NO-EVICT)" 1
eq 'BLESS SET k NO-EVICT' "$(R BLESS SET k NO-EVICT)" 0
eq 'BLESS SET k no-evict' "$(R BLESS SET k no-evict)" 0
eq 'BLESS GET k' "$(R BLESS GET k)" NO-EVICT
eq 'BLESS SCAN 0 NO-EVICT' "$(R BLESS SCAN 0 NO-EVICT)" '0|k'
eq 'BLESS SCAN 0 NO-EVICT COUNT 10' "$(R BLESS SCAN 0 NO-EVICT COUNT 10)" '0|k'
eq 'SET k v2' "$(R SET k v2)" OK
eq 'BLESS GET k' "$(R BLESS GET k)" NO-EVICT
eq 'APPEND k x' "$(R APPEND k x)" 3
eq 'BLESS GET k' "$(R BLESS GET k)" NO-EVICT
eq 'RENAME k k2' "$(R RENAME k k2)" OK
eq 'BLESS GET k2' "$(R BLESS GET k2)" NO-EVICT
eq 'BLESS GET k' "$(R BLESS GET k)" 'ERR no such key'
eq 'COPY k2 k3' "$(R COPY k2 k3)" 1
eq 'BLESS GET k3' "$(R BLESS GET k3)" NO-EVICT
eq 'BLESS CLEAR k3 NO-EVICT' "$(R BLESS CLEAR k3 NO-EVICT)" 1
eq 'BLESS CLEAR k3 NO-EVICT' "$(R BLESS CLEAR k3 NO-EVICT)" 0
eq 'BLESS GET k3' "$(R BLESS GET k3)" ''
R BLESS SCAN 0 NO-EVICT >/dev/null
eq 'DEL k2' "$(R DEL k2)" 1
eq 'BLESS GET k2' "$(R BLESS GET k2)" 'ERR no such key'
eq 'BLESS SCAN 0 NO-EVICT' "$(R BLESS SCAN 0 NO-EVICT)" 0
eq 'BLESS SET nokey NO-EVICT' "$(R BLESS SET nokey NO-EVICT)" 'ERR no such key'
eq 'BLESS CLEAR nokey NO-EVICT' "$(R BLESS CLEAR nokey NO-EVICT)" 'ERR no such key'
eq 'BLESS GET nokey' "$(R BLESS GET nokey)" 'ERR no such key'
eq 'BLESS SET k3 FOO' "$(R BLESS SET k3 FOO)" 'ERR syntax error'
eq 'BLESS SET k3' "$(R BLESS SET k3)" 'ERR wrong number of arguments for '"'"'bless|set'"'"' command'
eq 'BLESS SET k3 NO-EVICT x' "$(R BLESS SET k3 NO-EVICT x)" 'ERR wrong number of arguments for '"'"'bless|set'"'"' command'
eq 'BLESS GET k3 x' "$(R BLESS GET k3 x)" 'ERR wrong number of arguments for '"'"'bless|get'"'"' command'
eq 'BLESS GET' "$(R BLESS GET)" 'ERR wrong number of arguments for '"'"'bless|get'"'"' command'
eq 'BLESS CLEAR k3' "$(R BLESS CLEAR k3)" 'ERR wrong number of arguments for '"'"'bless|clear'"'"' command'
eq 'BLESS SCAN 0 NO-EVICT COUNT 0' "$(R BLESS SCAN 0 NO-EVICT COUNT 0)" 'ERR value is out of range, value must between 1 and 9223372036854775807'
eq 'BLESS SCAN 0 NO-EVICT COUNT x' "$(R BLESS SCAN 0 NO-EVICT COUNT x)" 'ERR value is not an integer or out of range'
eq 'BLESS SCAN 0 NO-EVICT COUNT' "$(R BLESS SCAN 0 NO-EVICT COUNT)" 'ERR syntax error'
eq 'BLESS SCAN 0 NO-EVICT FOO 1' "$(R BLESS SCAN 0 NO-EVICT FOO 1)" 'ERR syntax error'
eq 'BLESS SCAN 0 NO-EVICT COUNT 1 x' "$(R BLESS SCAN 0 NO-EVICT COUNT 1 x)" 'ERR syntax error'
eq 'BLESS SCAN 0 FOO' "$(R BLESS SCAN 0 FOO)" 'ERR syntax error'
eq 'BLESS SCAN x NO-EVICT' "$(R BLESS SCAN x NO-EVICT)" 'ERR invalid cursor'
eq 'BLESS SCAN -1 NO-EVICT' "$(R BLESS SCAN -1 NO-EVICT)" 'ERR invalid cursor'
eq 'BLESS SCAN 0' "$(R BLESS SCAN 0)" 'ERR wrong number of arguments for '"'"'bless|scan'"'"' command'
eq 'BLESS FOO' "$(R BLESS FOO)" 'ERR unknown subcommand '"'"'FOO'"'"'. Try BLESS HELP.'
eq 'BLESS HELP' "$(R BLESS HELP)" 'ERR unknown subcommand '"'"'HELP'"'"'. Try BLESS HELP.'
eq 'BLESS foo a b c' "$(R BLESS foo a b c)" 'ERR unknown subcommand '"'"'foo'"'"'. Try BLESS HELP.'
eq BLESS "$(R BLESS)" 'ERR wrong number of arguments for '"'"'bless'"'"' command'
eq 'RPUSH bl a' "$(R RPUSH bl a)" 1
eq 'BLESS SET bl NO-EVICT' "$(R BLESS SET bl NO-EVICT)" 1
eq 'SET bl v' "$(R SET bl v)" OK
eq 'BLESS GET bl' "$(R BLESS GET bl)" NO-EVICT
eq 'BLESS SET bl NO-EVICT' "$(R BLESS SET bl NO-EVICT)" 0
eq 'EXPIRE bl 1000' "$(R EXPIRE bl 1000)" 1
eq 'BLESS GET bl' "$(R BLESS GET bl)" NO-EVICT
R flushall >/dev/null
eq 'SET a 1' "$(R SET a 1)" OK
eq MIGRATE "$(R MIGRATE)" 'ERR wrong number of arguments for '"'"'migrate'"'"' command'
eq 'MIGRATE 127.0.0.1 1 a 0 x' "$(R MIGRATE 127.0.0.1 1 a 0 x)" 'ERR value is not an integer or out of range'
eq 'MIGRATE 127.0.0.1 1 a x 100' "$(R MIGRATE 127.0.0.1 1 a x 100)" 'ERR value is not an integer or out of range'
eq 'MIGRATE 127.0.0.1 1 nokey 0 100' "$(R MIGRATE 127.0.0.1 1 nokey 0 100)" NOKEY
eq 'MIGRATE 127.0.0.1 1 "" 0 100 KEYS nokey nokey2' "$(R MIGRATE 127.0.0.1 1 '' 0 100 KEYS nokey nokey2)" NOKEY
eq 'MIGRATE 127.0.0.1 1 a 0 100 KEYS a' "$(R MIGRATE 127.0.0.1 1 a 0 100 KEYS a)" 'ERR When using MIGRATE KEYS option, the key argument must be set to the empty string'
eq 'MIGRATE 127.0.0.1 1 a 0 100 FOO' "$(R MIGRATE 127.0.0.1 1 a 0 100 FOO)" 'ERR syntax error'
eq 'MIGRATE 127.0.0.1 1 a 0 100 AUTH' "$(R MIGRATE 127.0.0.1 1 a 0 100 AUTH)" 'ERR syntax error'
eq 'MIGRATE 127.0.0.1 1 a 0 100 AUTH2 u' "$(R MIGRATE 127.0.0.1 1 a 0 100 AUTH2 u)" 'ERR syntax error'
R MIGRATE 127.0.0.1 1 a 0 100 >/dev/null

echo "--- 2. COPY's DB as with one database ---"
R flushall >/dev/null; R set a 1 >/dev/null
eq "COPY ... DB 0" "$(R copy a b db 0)" "1"
eq "COPY ... DB 1" "$(R copy a c db 1)" "ERR DB index is out of range"
eq "COPY ... DB -1" "$(R copy a c db -1)" "ERR DB index is out of range"

echo "--- 3. MIGRATE to another cache ---"
MP=$((SL_PORT_BASE + 2186))
"$BIN" create cache r8genm -p "$MP" -s >/dev/null 2>&1 || bad "create a target" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$MP" || bad "target" "never answered"
M() { J redis-cli -p "$MP" "$@"; }
R flushall >/dev/null
R set k1 v1 >/dev/null; R rpush k2 a b >/dev/null; R set k3 v3 px 100000 >/dev/null
eq "MIGRATE one key" "$(R migrate 127.0.0.1 "$MP" k1 0 1000)" "OK"
eq "it left here" "$(R exists k1)" "0"
eq "and arrived" "$(M get k1)" "v1"
eq "MIGRATE KEYS with COPY" "$(R migrate 127.0.0.1 "$MP" '' 0 1000 copy keys k2 k3)" "OK"
eq "they stayed here" "$(R exists k2 k3)" "2"
eq "and arrived there" "$(M lrange k2 0 -1)" "a|b"
T=$(M pttl k3); [ "$T" -gt 90000 ] 2>/dev/null && ok || bad "with the deadline" "pttl '$T'"
eq "a key already there" "$(R migrate 127.0.0.1 "$MP" k2 0 1000 | cut -c1-40)" "ERR Target instance replied with error: "
eq "REPLACE takes it over" "$(R migrate 127.0.0.1 "$MP" k2 0 1000 replace)|$(R exists k2)" "OK|0"
eq "nothing to send" "$(R migrate 127.0.0.1 "$MP" nokey 0 1000)" "NOKEY"

echo "--- 4. BLESS: eviction passes over a blessed key ---"
EP=$((SL_PORT_BASE + 2187))
"$BIN" create cache r8gene -p "$EP" --maxmemory 2M --eviction allkeys-lru -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$EP" || bad "evicting cache" "never answered"
E() { J redis-cli -p "$EP" "$@"; }
E set holy 1 >/dev/null
E bless set holy no-evict >/dev/null
E set plain 1 >/dev/null
V=$(head -c 2000 /dev/zero | tr '\0' x)
for i in $(seq 1 3000); do echo "SET f$i $V"; done | redis-cli -p "$EP" > /dev/null 2>&1
eq "the plain key was evicted" "$(E exists plain)" "0"
eq "the blessed one was not" "$(E get holy)" "1"
eq "INFO counts it" "$(redis-cli -p "$EP" info stats | tr -d '\r' | grep '^blessed_keys:')" "blessed_keys:1"

echo "--- 5. BLESS across a restart ---"
R flushall >/dev/null
R set b1 v >/dev/null; R bless set b1 no-evict >/dev/null; R set b2 v >/dev/null
"$BIN" stop r8generic >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
"$BIN" start r8generic >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "the mark is back" "$(R bless get b1)" "NO-EVICT"
eq "and only on its key" "$(R bless get b2)" ""
eq "BLESS SCAN finds it" "$(R bless scan 0 no-evict)" "0|b1"

echo "--- 6. --shards 4 ---"
"$BIN" create cache r8gens -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
RS rpush '{t}l' 3 1 2 >/dev/null
RS mset '{t}w_1' 30 '{t}w_2' 10 '{t}w_3' 20 >/dev/null
eq "SORT" "$(RS sort '{t}l')" "1|2|3"
eq "SORT BY a pattern under the key's tag" "$(RS sort '{t}l' by '{t}w_*')" "2|3|1"
eq "SORT BY a pattern that may reach any shard is refused" "$(RS sort '{t}l' by 'w_*')" "ERR BY option of SORT denied in Cluster mode when keys formed by the pattern may be in different slots."
eq "SORT ... STORE under one tag" "$(RS sort '{t}l' desc store '{t}d')|$(RS lrange '{t}d' 0 -1)" "3|3|2|1"
eq "COPY under one tag" "$(RS copy '{t}l' '{t}c')" "1"
eq "BLESS on a shard" "$(RS bless set '{t}l' no-evict)|$(RS bless get '{t}l')" "1|NO-EVICT"
eq "FLUSHALL ASYNC empties every shard" "$(RS flushall async)|$(RS dbsize)" "OK|0"

# ─── a deadline past 2262, which a nanosecond clock cannot hold ─────────────
R set far v >/dev/null
eq "EXPIREAT in the year 3021" "$(R expireat far 33177117420)|$(R expiretime far)" "1|33177117420"
eq "PEXPIREAT near 2^63" "$(R pexpireat far 9223370399119966)|$(R pexpiretime far)" "1|9223370399119966"
eq "its TTL counts from now" "$([ "$(R pttl far)" -gt 9221000000000000 ] && echo yes)" "yes"
eq "EXPIRETIME rounds as Redis does" "$(R pexpireat far 1999999999600)|$(R expiretime far)|$(R pexpireat far 9223372036854775807)|$(R expiretime far)" \
   "1|2000000000|1|9223372036854776"
R pexpireat far 9223370399119966 >/dev/null
eq "RENAME carries it" "$(R rename far far2)|$(R pexpiretime far2)" "OK|9223370399119966"
eq "COPY carries it" "$(R copy far2 far3)|$(R pexpiretime far3)" "1|9223370399119966"
eq "a second key keeps its own" "$(R set far4 v)|$(R expireat far4 33177117420)|$(R expiretime far4)|$(R pexpiretime far2)" \
   "OK|1|33177117420|9223370399119966"
eq "EXPIRE with an overflowing count is refused as Redis does" "$(R expire far4 9223372036854775807)" \
   "ERR invalid expire time in 'expire' command"
eq "a dump keeps it" "$(R save)|$(R debug reload)|$(R expiretime far4)|$(R pexpiretime far2)" "OK|OK|33177117420|9223370399119966"
R del far2 far3 far4 >/dev/null

echo "--- OBJECT REFCOUNT, DEBUG HTSTATS-KEY and lazyfreed_objects, as Redis 8.12.2 gives them ---"
R set rc 5 >/dev/null; R rpush rcl a >/dev/null
eq "OBJECT REFCOUNT of a small integer is 1, no value being shared" "$(R object refcount rc)|$(R incr rc >/dev/null; R object refcount rc)|$(R object refcount rcl)" "1|1|1"
eq "DEBUG HTSTATS-KEY of no key" "$(R debug htstats-key nokey)" "ERR no such key"
R sadd hsmall a b >/dev/null
eq "DEBUG HTSTATS-KEY of a listpack" "$(R debug htstats-key hsmall)" "ERR The value stored at the specified key is not represented using an hash table"
R config set set-max-listpack-entries 0 >/dev/null; R sadd hbig $(seq 1 100) a >/dev/null; R config set set-max-listpack-entries 128 >/dev/null
eq "DEBUG HTSTATS-KEY of a hashtable names the table and its elements" \
   "$(redis-cli -p "$P" debug htstats-key hbig | sed -n '1p;3p' | paste -sd'|')" "Hash table 0 stats (main hash table):| number of elements: 101"
eq "and FULL its slots" "$(redis-cli -p "$P" debug htstats-key hbig full | grep -c 'different slots\|max chain length')" "2"
lazyfreed() { redis-cli -p "$P" info memory | tr -d '\r' | sed -n 's/^lazyfreed_objects://p'; }
bighash() { local i; for i in $(seq 1 1024); do echo "HSET $1 $i value"; done | redis-cli -p "$P" >/dev/null; }
eq "INFO names lazyfreed_objects" "$(lazyfreed | grep -c '^[0-9][0-9]*$')" "1"
R config set lazyfree-lazy-user-del yes >/dev/null; bighash lz1; b=$(lazyfreed); R del lz1 >/dev/null
eq "DEL of a 1024-field hash under lazyfree-lazy-user-del counts one" "$(( $(lazyfreed) - b ))" "1"
R config set lazyfree-lazy-user-del no >/dev/null; bighash lz2; b=$(lazyfreed); R del lz2 >/dev/null
eq "and without it none" "$(( $(lazyfreed) - b ))" "0"
bighash lz3; b=$(lazyfreed); R unlink lz3 >/dev/null; R sadd lzs 1 >/dev/null; R unlink lzs >/dev/null
eq "UNLINK counts the big hash and not the small set" "$(( $(lazyfreed) - b ))" "1"
R debug set-active-expire 0 >/dev/null
b=$(R dbsize); R psetex lazy1 300 a >/dev/null; R psetex lazy2 300 a >/dev/null; R psetex lazy3 300 a >/dev/null
sleep 1.2
eq "DEBUG SET-ACTIVE-EXPIRE 0 leaves expired keys to their lookups" "$(( $(R dbsize) - b ))|$(R mget lazy1 lazy2 lazy3)|$(( $(R dbsize) - b ))" "3||0"
R debug set-active-expire 1 >/dev/null
eq "CONFIG RESETSTAT zeroes it" "$(R config resetstat >/dev/null; lazyfreed)" "0"

echo "--- an unknown command, in MULTI too, and a flush against a watch, as Redis 8.12.2 answers ---"
# The first reply line as it came.
RAW() {
    exec 3<>"/dev/tcp/127.0.0.1/$P"
    local a l
    printf '*%d\r\n' $# >&3
    for a; do printf '$%d\r\n%s\r\n' ${#a} "$a" >&3; done
    IFS= read -r -t 2 l <&3
    exec 3>&-
    printf '%s' "${l%$'\r'}"
}
eq "an unknown command alone" "$(RAW nosuchc)" "-ERR unknown command 'nosuchc'"
eq "and with the arguments it began with" "$(RAW nosuchc a bc)" "-ERR unknown command 'nosuchc', with args beginning with: 'a' 'bc' "
long=$(printf 'x%.0s' $(seq 1 130))
eq "cut at 128 bytes of arguments" "$(RAW nosuchc "$long" b)" "-ERR unknown command 'nosuchc', with args beginning with: '${long:0:128}' "
eq "inside MULTI it is refused and aborts the EXEC" \
   "$(printf 'DEL mx1\r\nMULTI\r\nSET mx1 1\r\nNOSUCH a\r\nEXEC\r\nEXISTS mx1\r\n' | redis-cli -p "$P" | paste -sd'|')" \
   "0|OK|QUEUED|ERR unknown command 'NOSUCH', with args beginning with: 'a' ||EXECABORT Transaction discarded because of previous errors.||0"
eq "FLUSHALL leaves a watch on a missing key alone" \
   "$(printf 'DEL wx\r\nWATCH wx\r\nFLUSHALL\r\nMULTI\r\nPING\r\nEXEC\r\n' | redis-cli -p "$P" | paste -sd'|')" "0|OK|OK|OK|QUEUED|PONG"
R debug set-active-expire 0 >/dev/null
eq "and FLUSHDB a watch on a key already past its deadline" \
   "$(R set sx foo px 1 >/dev/null; sleep 0.05; printf 'WATCH sx\r\nFLUSHDB\r\nMULTI\r\nPING\r\nEXEC\r\n' | redis-cli -p "$P" | paste -sd'|')" "OK|OK|OK|QUEUED|PONG"
R debug set-active-expire 1 >/dev/null
eq "while a live watched key still aborts" \
   "$(R set lx 1 >/dev/null; printf 'WATCH lx\r\nFLUSHALL\r\nMULTI\r\nPING\r\nEXEC\r\n' | redis-cli -p "$P" | paste -sd'|')" "OK|OK|OK|QUEUED|"
eq "over maxmemory a write is refused while queueing and aborts the EXEC, a read queued" \
   "$(printf 'SET mo0 xxxxxxxxxxxx\r\nCONFIG SET maxmemory 1\r\nMULTI\r\nSET mo1 1\r\nLPUSH mo2 a\r\nGET mo0\r\nEXEC\r\nCONFIG SET maxmemory 0\r\nEXISTS mo1\r\n' | redis-cli -p "$P" | paste -sd'|')" \
   "OK|OK|OK|OOM command not allowed when used memory > 'maxmemory'.||OOM command not allowed when used memory > 'maxmemory'.||QUEUED|EXECABORT Transaction discarded because of previous errors.||OK|0"
R del mo0 >/dev/null

echo "--- lazyfreed_objects for a flush, the server's own deletes and a stream, as Redis 8.12.2 counts them ---"
# The count one shell line leaves behind, from a zeroed counter.
lz() { R config resetstat >/dev/null; eval "$1" >/dev/null 2>&1; sleep 0.1; lazyfreed; }
two() { R set lza 1 >/dev/null; R set lzb 2 >/dev/null; }
bigset() { R del "$1" >/dev/null; R sadd "$1" $(seq -f m%g 1 200) >/dev/null; }
eq "FLUSHALL, FLUSHDB SYNC and FLUSHALL ASYNC count every key, an empty one none" \
   "$(lz 'two; R flushall')|$(lz 'two; R flushdb sync')|$(lz 'two; R flushall async')|$(lz 'R flushall')" "2|2|2|0"
eq "in MULTI and in a script only ASYNC does" \
   "$(lz "two; printf 'MULTI\r\nFLUSHALL\r\nEXEC\r\n' | redis-cli -p $P")|$(lz "two; printf 'MULTI\r\nFLUSHALL ASYNC\r\nEXEC\r\n' | redis-cli -p $P")|$(lz "two; R eval 'redis.call(\"flushall\")' 0")" "0|2|0"
R config set lazyfree-lazy-user-flush yes >/dev/null
eq "and under lazyfree-lazy-user-flush no word as well, while SYNC still does not" \
   "$(lz "two; printf 'MULTI\r\nFLUSHALL\r\nEXEC\r\n' | redis-cli -p $P")|$(lz "two; printf 'MULTI\r\nFLUSHALL SYNC\r\nEXEC\r\n' | redis-cli -p $P")" "2|0"
R config set lazyfree-lazy-user-flush no >/dev/null
eq "a 200-member set overwritten by SET counts nothing by default" "$(lz 'bigset lzs; R set lzs x')" "0"
R config set lazyfree-lazy-server-del yes >/dev/null
eq "and under lazyfree-lazy-server-del SET, MSET, RENAME, COPY REPLACE and SORT STORE over it count one each" \
   "$(lz 'bigset lzs; R set lzs x')|$(lz 'bigset lzs; R mset lzs x')|$(lz 'bigset lzs; R set lzt 1; R rename lzt lzs')|$(lz 'bigset lzs; R set lzt 1; R copy lzt lzs replace')|$(lz 'bigset lzs; R rpush lzl 3 1; R sort lzl store lzs')" \
   "1|1|1|1|1"
R config set lazyfree-lazy-server-del no >/dev/null
R config set lazyfree-lazy-expire yes >/dev/null
eq "under lazyfree-lazy-expire a set past its deadline counts one, swept or looked up" \
   "$(lz 'bigset lzs; R pexpire lzs 50; sleep 0.6')|$(lz 'R debug set-active-expire 0; bigset lzs; R pexpire lzs 10; sleep 0.05; R scard lzs; R debug set-active-expire 1')" "1|1"
R config set lazyfree-lazy-expire no >/dev/null
R config set stream-node-max-entries 5 >/dev/null
eq "a stream of 200 blocks counts one when UNLINKed, one entry with a destroyed group none" \
   "$(lz 'R del lzx; for j in $(seq 0 999); do echo "XADD lzx $j-1 f $j"; done | redis-cli -p $P; R xgroup create lzx g 0; R xreadgroup group g a count 2 streams lzx ">"; R unlink lzx')|$(lz 'R del lzy; R xadd lzy "*" a b; R xgroup create lzy g "\$"; R xgroup destroy lzy g; R unlink lzy')" "1|0"
R config set stream-node-max-entries 100 >/dev/null

echo "--- COMMAND GETKEYSANDFLAGS for SORT's STORE and a key count past the arguments, as Redis 8.12.2 answers ---"
eq "SORT's source reads and its STORE key is overwritten" "$(R command getkeysandflags sort k1 store k2)" \
   "k1|RO|access|k2|OW|update"
eq "a ZINTERSTORE whose numkeys runs past its arguments names no keys" \
   "$(R command getkeysandflags zinterstore zz 1443677133621497600 asdf)|$(R command getkeys zinterstore zz 3 a b)" \
   "ERR Invalid arguments specified for command|ERR Invalid arguments specified for command"
eq "and one inside them names them all" "$(R command getkeys zinterstore zz 2 a b)" "zz|a|b"

echo "--- a glob past a thousand runs of stars matches nothing, as Redis 8.12.2's nesting limit answers ---"
globs() {
    local n=$1 k p
    k=$(printf 'a%.0s' $(seq 1 "$n")); p=$(printf '*?%.0s' $(seq 1 "$n"))
    R del "$k" >/dev/null; R set "$k" 1 >/dev/null
    echo "$(R keys "$p" | grep -c a)/$(R keys "${p}*" | grep -c a)"
    R del "$k" >/dev/null
}
eq "a thousand runs still match, with a trailing star too" "$(globs 1000)" "1/1"
eq "a thousand and one do not" "$(globs 1001)" "0/0"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
