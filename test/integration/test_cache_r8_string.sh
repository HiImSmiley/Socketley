#!/usr/bin/env bash
# Integration test: Redis 8 string commands (SET options, GETEX, LCS, DELEX, DIGEST, INCREX, MSETEX, MSETNX)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   SET's newer options (EXAT, PXAT, IFEQ, IFNE, IFDEQ, IFDNE) and the string commands Redis 8 added, each with its
#   errors; SET, MSET, SETEX and the rest replacing a key of another type as Redis does instead of refusing it; the
#   deadlines they set surviving a restart; and the same commands answered on --shards 4.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line, so a reply that drifts from
#   Redis's (an error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8string

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 string commands (SET options, GETEX, LCS, DELEX, DIGEST, INCREX, MSETEX, MSETNX) ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2172))
PS=$((SL_PORT_BASE + 2173))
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

"$BIN" create cache r8string -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- the reference's answers, line by line ---"
R flushall >/dev/null
eq 'SET k v EXAT 4102444800' "$(R SET k v EXAT 4102444800)" OK
R TTL k >/dev/null
R PTTL k >/dev/null
eq 'SET k v PXAT 4102444800000' "$(R SET k v PXAT 4102444800000)" OK
R TTL k >/dev/null
eq 'SET k v EXAT 1' "$(R SET k v EXAT 1)" OK
eq 'EXISTS k' "$(R EXISTS k)" 0
eq 'SET k v PXAT 1' "$(R SET k v PXAT 1)" OK
eq 'GET k' "$(R GET k)" ''
eq 'SET k v EXAT 0' "$(R SET k v EXAT 0)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v EXAT -1' "$(R SET k v EXAT -1)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v EXAT abc' "$(R SET k v EXAT abc)" 'ERR value is not an integer or out of range'
eq 'SET k v PXAT 0' "$(R SET k v PXAT 0)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v EX 10 EXAT 4102444800' "$(R SET k v EX 10 EXAT 4102444800)" 'ERR syntax error'
eq 'SET k v EXAT 4102444800 KEEPTTL' "$(R SET k v EXAT 4102444800 KEEPTTL)" 'ERR syntax error'
eq 'SET k v EX 0' "$(R SET k v EX 0)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v EX 9223372036854775807' "$(R SET k v EX 9223372036854775807)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v PX 9223372036854775807' "$(R SET k v PX 9223372036854775807)" 'ERR invalid expire time in '"'"'set'"'"' command'
eq 'SET k v EXAT 9223372036854775807' "$(R SET k v EXAT 9223372036854775807)" 'ERR invalid expire time in '"'"'set'"'"' command'
R flushall >/dev/null
eq 'SET k v' "$(R SET k v)" OK
eq 'SET k w IFEQ v' "$(R SET k w IFEQ v)" OK
eq 'GET k' "$(R GET k)" w
eq 'SET k x IFEQ v' "$(R SET k x IFEQ v)" ''
eq 'GET k' "$(R GET k)" w
eq 'SET k x IFNE w' "$(R SET k x IFNE w)" ''
eq 'SET k x IFNE zz' "$(R SET k x IFNE zz)" OK
eq 'GET k' "$(R GET k)" x
eq 'SET nk a IFEQ b' "$(R SET nk a IFEQ b)" ''
eq 'SET nk a IFNE b' "$(R SET nk a IFNE b)" OK
eq 'GET nk' "$(R GET nk)" a
eq 'SET k y IFEQ x GET' "$(R SET k y IFEQ x GET)" x
eq 'SET k z IFNE q GET' "$(R SET k z IFNE q GET)" y
eq 'SET k a IFEQ z NX' "$(R SET k a IFEQ z NX)" 'ERR syntax error'
eq 'SET k a IFEQ z XX' "$(R SET k a IFEQ z XX)" 'ERR syntax error'
eq 'SET k a IFNE z NX' "$(R SET k a IFNE z NX)" 'ERR syntax error'
eq 'DIGEST k' "$(R DIGEST k)" 54a7d9dde88eadb0
eq 'SET k b IFDEQ 0000000000000000' "$(R SET k b IFDEQ 0000000000000000)" ''
eq 'SET k b IFDEQ abc' "$(R SET k b IFDEQ abc)" 'ERR must be exactly 16 hexadecimal characters'
eq 'SET k b IFDNE 0000000000000000' "$(R SET k b IFDNE 0000000000000000)" OK
eq 'GET k' "$(R GET k)" b
eq 'SET k c IFDEQ ffffffffffffffff' "$(R SET k c IFDEQ ffffffffffffffff)" ''
eq 'DIGEST k' "$(R DIGEST k)" 575a0b1c44d8843f
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'SET l a IFEQ b' "$(R SET l a IFEQ b)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SET l a IFNE b' "$(R SET l a IFNE b)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SET l a IFDEQ 0000000000000000' "$(R SET l a IFDEQ 0000000000000000)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
R flushall >/dev/null
eq 'RPUSH s x' "$(R RPUSH s x)" 1
eq 'SET s y' "$(R SET s y)" OK
eq 'TYPE s' "$(R TYPE s)" string
eq 'GET s' "$(R GET s)" y
eq 'SADD s2 a' "$(R SADD s2 a)" 1
eq 'SET s2 v GET' "$(R SET s2 v GET)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'TYPE s2' "$(R TYPE s2)" set
eq 'HSET h f v' "$(R HSET h f v)" 1
eq 'SET h v NX' "$(R SET h v NX)" ''
eq 'SET h v XX' "$(R SET h v XX)" OK
eq 'TYPE h' "$(R TYPE h)" string
eq 'GET h' "$(R GET h)" v
eq 'ZADD z 1 a' "$(R ZADD z 1 a)" 1
eq 'SETEX z 100 v' "$(R SETEX z 100 v)" OK
eq 'TYPE z' "$(R TYPE z)" string
R TTL z >/dev/null
eq 'XADD x 1-1 a b' "$(R XADD x 1-1 a b)" 1-1
eq 'PSETEX x 100000 v' "$(R PSETEX x 100000 v)" OK
eq 'TYPE x' "$(R TYPE x)" string
eq 'RPUSH m1 a' "$(R RPUSH m1 a)" 1
eq 'SADD m2 a' "$(R SADD m2 a)" 1
eq 'MSET m1 1 m2 2' "$(R MSET m1 1 m2 2)" OK
eq 'MGET m1 m2' "$(R MGET m1 m2)" '1|2'
eq 'TYPE m2' "$(R TYPE m2)" string
eq 'RPUSH g a' "$(R RPUSH g a)" 1
eq 'GETSET g v' "$(R GETSET g v)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'TYPE g' "$(R TYPE g)" list
eq 'RPUSH n a' "$(R RPUSH n a)" 1
eq 'SETNX n v' "$(R SETNX n v)" 0
eq 'TYPE n' "$(R TYPE n)" list
eq 'SET n v KEEPTTL' "$(R SET n v KEEPTTL)" OK
eq 'TYPE n' "$(R TYPE n)" string
eq 'RPUSH ka a' "$(R RPUSH ka a)" 1
eq 'EXPIRE ka 1000' "$(R EXPIRE ka 1000)" 1
eq 'SET ka v KEEPTTL' "$(R SET ka v KEEPTTL)" OK
eq 'TYPE ka' "$(R TYPE ka)" string
R TTL ka >/dev/null
eq 'RPUSH sx a' "$(R RPUSH sx a)" 1
eq 'SET sx v GET NX' "$(R SET sx v GET NX)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SET sx v GET XX' "$(R SET sx v GET XX)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'SETEX sx 0 v' "$(R SETEX sx 0 v)" 'ERR invalid expire time in '"'"'setex'"'"' command'
eq 'SETEX sx -1 v' "$(R SETEX sx -1 v)" 'ERR invalid expire time in '"'"'setex'"'"' command'
eq 'SETEX sx abc v' "$(R SETEX sx abc v)" 'ERR value is not an integer or out of range'
eq 'PSETEX sx 0 v' "$(R PSETEX sx 0 v)" 'ERR invalid expire time in '"'"'psetex'"'"' command'
eq 'SETEX sx 9223372036854775807 v' "$(R SETEX sx 9223372036854775807 v)" 'ERR invalid expire time in '"'"'setex'"'"' command'
eq 'PSETEX sx 9223372036854775807 v' "$(R PSETEX sx 9223372036854775807 v)" 'ERR invalid expire time in '"'"'psetex'"'"' command'
eq 'SETEX sx 9223372036854775 v' "$(R SETEX sx 9223372036854775 v)" 'ERR invalid expire time in '"'"'setex'"'"' command'
R flushall >/dev/null
eq 'SET k hello' "$(R SET k hello)" OK
eq 'GETEX k' "$(R GETEX k)" hello
eq 'GETEX k EX 100' "$(R GETEX k EX 100)" hello
R TTL k >/dev/null
eq 'GETEX k PERSIST' "$(R GETEX k PERSIST)" hello
R TTL k >/dev/null
eq 'GETEX k PX 100000' "$(R GETEX k PX 100000)" hello
R PTTL k >/dev/null
eq 'GETEX k EXAT 4102444800' "$(R GETEX k EXAT 4102444800)" hello
R TTL k >/dev/null
eq 'GETEX k PXAT 4102444800000' "$(R GETEX k PXAT 4102444800000)" hello
R TTL k >/dev/null
eq 'GETEX k EX 0' "$(R GETEX k EX 0)" 'ERR invalid expire time in '"'"'getex'"'"' command'
eq 'GETEX k EX -1' "$(R GETEX k EX -1)" 'ERR invalid expire time in '"'"'getex'"'"' command'
eq 'GETEX k EX abc' "$(R GETEX k EX abc)" 'ERR value is not an integer or out of range'
eq 'GETEX k EX 10 PX 10' "$(R GETEX k EX 10 PX 10)" 'ERR syntax error'
eq 'GETEX k PERSIST EX 10' "$(R GETEX k PERSIST EX 10)" 'ERR syntax error'
eq 'GETEX k FOO' "$(R GETEX k FOO)" 'ERR syntax error'
eq 'GETEX k EX' "$(R GETEX k EX)" 'ERR syntax error'
eq 'GETEX nokey' "$(R GETEX nokey)" ''
eq 'GETEX nokey EX 10' "$(R GETEX nokey EX 10)" ''
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'GETEX l' "$(R GETEX l)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq 'GETEX k EXAT 1' "$(R GETEX k EXAT 1)" hello
eq 'EXISTS k' "$(R EXISTS k)" 0
eq GETEX "$(R GETEX)" 'ERR wrong number of arguments for '"'"'getex'"'"' command'
R flushall >/dev/null
eq 'SET a ohmytext' "$(R SET a ohmytext)" OK
eq 'SET b mynewtext' "$(R SET b mynewtext)" OK
eq 'LCS a b' "$(R LCS a b)" mytext
eq 'LCS a b LEN' "$(R LCS a b LEN)" 6
eq 'LCS a b IDX' "$(R LCS a b IDX)" 'matches|4|7|5|8|2|3|0|1|len|6'
eq 'LCS a b IDX MINMATCHLEN 4' "$(R LCS a b IDX MINMATCHLEN 4)" 'matches|4|7|5|8|len|6'
eq 'LCS a b IDX MINMATCHLEN 4 WITHMATCHLEN' "$(R LCS a b IDX MINMATCHLEN 4 WITHMATCHLEN)" 'matches|4|7|5|8|4|len|6'
eq 'LCS a b IDX WITHMATCHLEN' "$(R LCS a b IDX WITHMATCHLEN)" 'matches|4|7|5|8|4|2|3|0|1|2|len|6'
eq 'LCS a b LEN IDX' "$(R LCS a b LEN IDX)" 'ERR If you want both the length and indexes, please just use IDX.'
eq 'LCS a b FOO' "$(R LCS a b FOO)" 'ERR syntax error'
eq 'LCS a b MINMATCHLEN' "$(R LCS a b MINMATCHLEN)" 'ERR syntax error'
eq 'LCS a b MINMATCHLEN x' "$(R LCS a b MINMATCHLEN x)" 'ERR value is not an integer or out of range'
eq 'LCS a nokey' "$(R LCS a nokey)" ''
eq 'LCS nokey nokey2 LEN' "$(R LCS nokey nokey2 LEN)" 0
eq 'LCS nokey nokey2 IDX' "$(R LCS nokey nokey2 IDX)" 'matches||len|0'
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'LCS a l' "$(R LCS a l)" 'ERR The specified keys must contain string values'
eq 'LCS a' "$(R LCS a)" 'ERR wrong number of arguments for '"'"'lcs'"'"' command'
eq 'SET c ""' "$(R SET c '')" OK
eq 'LCS a c IDX' "$(R LCS a c IDX)" 'matches||len|0'
eq 'SET d1 "ACCGGTCGAGTGCGCGGAAGCCGGCCGAA"' "$(R SET d1 ACCGGTCGAGTGCGCGGAAGCCGGCCGAA)" OK
eq 'SET d2 "GTCGTTCGGAATGCCGTTGCTCTGTAAA"' "$(R SET d2 GTCGTTCGGAATGCCGTTGCTCTGTAAA)" OK
eq 'LCS d1 d2' "$(R LCS d1 d2)" GTCGTCGGAAGCCGGCCGAA
eq 'LCS d1 d2 IDX WITHMATCHLEN' "$(R LCS d1 d2 IDX WITHMATCHLEN)" 'matches|27|28|26|27|2|26|26|23|23|1|25|25|21|21|1|23|24|18|19|2|19|22|12|15|4|14|18|6|10|5|9|10|3|4|2|4|6|0|2|3|len|20'
eq 'LCS d1 d2 IDX MINMATCHLEN 3' "$(R LCS d1 d2 IDX MINMATCHLEN 3)" 'matches|19|22|12|15|14|18|6|10|4|6|0|2|len|20'
R flushall >/dev/null
eq 'SET k v' "$(R SET k v)" OK
eq 'DIGEST k' "$(R DIGEST k)" f7042be43fb80714
eq 'DIGEST nokey' "$(R DIGEST nokey)" ''
eq 'SET e ""' "$(R SET e '')" OK
eq 'DIGEST e' "$(R DIGEST e)" 2d06800538d394c2
eq 'SET n 12345' "$(R SET n 12345)" OK
eq 'DIGEST n' "$(R DIGEST n)" f34099ede96b5581
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'DIGEST l' "$(R DIGEST l)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq DIGEST "$(R DIGEST)" 'ERR wrong number of arguments for '"'"'digest'"'"' command'
eq 'DIGEST a b' "$(R DIGEST a b)" 'ERR wrong number of arguments for '"'"'digest'"'"' command'
R flushall >/dev/null
eq 'SET k v' "$(R SET k v)" OK
eq 'DELEX k' "$(R DELEX k)" 1
eq 'EXISTS k' "$(R EXISTS k)" 0
eq 'DELEX nokey' "$(R DELEX nokey)" 0
eq 'SET k v' "$(R SET k v)" OK
eq 'DELEX k IFEQ w' "$(R DELEX k IFEQ w)" 0
eq 'DELEX k IFEQ v' "$(R DELEX k IFEQ v)" 1
eq 'EXISTS k' "$(R EXISTS k)" 0
eq 'SET k v' "$(R SET k v)" OK
eq 'DELEX k IFNE v' "$(R DELEX k IFNE v)" 0
eq 'DELEX k IFNE w' "$(R DELEX k IFNE w)" 1
eq 'SET k v' "$(R SET k v)" OK
eq 'DELEX k IFDEQ 0000000000000000' "$(R DELEX k IFDEQ 0000000000000000)" 0
eq 'DELEX k IFDNE 0000000000000000' "$(R DELEX k IFDNE 0000000000000000)" 1
eq 'SET k v' "$(R SET k v)" OK
eq 'DELEX k IFDEQ abc' "$(R DELEX k IFDEQ abc)" 'ERR must be exactly 16 hexadecimal characters'
eq 'DELEX k FOO v' "$(R DELEX k FOO v)" 'ERR Invalid condition. Use IFEQ, IFNE, IFDEQ, or IFDNE'
eq 'DELEX k IFEQ' "$(R DELEX k IFEQ)" 'ERR wrong number of arguments for '"'"'delex'"'"' command'
eq 'DELEX k IFEQ v extra' "$(R DELEX k IFEQ v extra)" 'ERR wrong number of arguments for '"'"'delex'"'"' command'
eq 'DELEX nokey IFEQ v' "$(R DELEX nokey IFEQ v)" 0
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'DELEX l' "$(R DELEX l)" 1
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'DELEX l IFEQ a' "$(R DELEX l IFEQ a)" 'ERR Key should be of string type if conditions are specified'
eq DELEX "$(R DELEX)" 'ERR wrong number of arguments for '"'"'delex'"'"' command'
R flushall >/dev/null
eq 'MSETNX a 1 b 2' "$(R MSETNX a 1 b 2)" 1
eq 'MGET a b' "$(R MGET a b)" '1|2'
eq 'MSETNX a 1 c 3' "$(R MSETNX a 1 c 3)" 0
eq 'EXISTS c' "$(R EXISTS c)" 0
eq 'MSETNX a' "$(R MSETNX a)" 'ERR wrong number of arguments for '"'"'msetnx'"'"' command'
eq 'MSETNX a 1 b' "$(R MSETNX a 1 b)" 'ERR wrong number of arguments for '"'"'msetnx'"'"' command'
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'MSETNX l 1 d 2' "$(R MSETNX l 1 d 2)" 0
eq 'MSETNX d 1 d 2' "$(R MSETNX d 1 d 2)" 1
eq 'GET d' "$(R GET d)" 2
R flushall >/dev/null
eq 'MSETEX 2 a 1 b 2' "$(R MSETEX 2 a 1 b 2)" 1
eq 'MGET a b' "$(R MGET a b)" '1|2'
R TTL a >/dev/null
eq 'MSETEX 2 a 1 b 2 EX 100' "$(R MSETEX 2 a 1 b 2 EX 100)" 1
R TTL a >/dev/null
R TTL b >/dev/null
eq 'MSETEX 2 a 1 b 2 PX 100000' "$(R MSETEX 2 a 1 b 2 PX 100000)" 1
R PTTL b >/dev/null
eq 'MSETEX 1 c 3 NX' "$(R MSETEX 1 c 3 NX)" 1
eq 'MSETEX 1 c 3 NX' "$(R MSETEX 1 c 3 NX)" 0
eq 'MSETEX 2 c 4 e 5 XX' "$(R MSETEX 2 c 4 e 5 XX)" 0
eq 'MSETEX 1 c 4 XX' "$(R MSETEX 1 c 4 XX)" 1
eq 'GET c' "$(R GET c)" 4
eq 'MSETEX 1 c 5 KEEPTTL' "$(R MSETEX 1 c 5 KEEPTTL)" 1
eq 'MSETEX 1 a 5 KEEPTTL' "$(R MSETEX 1 a 5 KEEPTTL)" 1
R TTL a >/dev/null
eq 'MSETEX 1 a 5 EXAT 4102444800' "$(R MSETEX 1 a 5 EXAT 4102444800)" 1
R TTL a >/dev/null
eq 'MSETEX 1 a 5 PXAT 1' "$(R MSETEX 1 a 5 PXAT 1)" 1
eq 'EXISTS a' "$(R EXISTS a)" 0
eq 'MSETEX 0 a 1' "$(R MSETEX 0 a 1)" 'ERR invalid numkeys value'
eq 'MSETEX -1 a 1' "$(R MSETEX -1 a 1)" 'ERR invalid numkeys value'
eq 'MSETEX x a 1' "$(R MSETEX x a 1)" 'ERR invalid numkeys value'
eq 'MSETEX 2 a 1' "$(R MSETEX 2 a 1)" 'ERR wrong number of key-value pairs'
eq 'MSETEX 1 a 1 b 2' "$(R MSETEX 1 a 1 b 2)" 'ERR syntax error'
eq 'MSETEX 1 a 1 EX 10 PX 10' "$(R MSETEX 1 a 1 EX 10 PX 10)" 'ERR syntax error'
eq 'MSETEX 1 a 1 NX XX' "$(R MSETEX 1 a 1 NX XX)" 'ERR syntax error'
eq 'MSETEX 1 a 1 EX 0' "$(R MSETEX 1 a 1 EX 0)" 'ERR invalid expire time in '"'"'msetex'"'"' command'
eq 'MSETEX 1 a 1 FOO' "$(R MSETEX 1 a 1 FOO)" 'ERR syntax error'
eq 'MSETEX 1 a 1 EX' "$(R MSETEX 1 a 1 EX)" 'ERR syntax error'
eq 'MSETEX 1' "$(R MSETEX 1)" 'ERR wrong number of arguments for '"'"'msetex'"'"' command'
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'MSETEX 1 l 1' "$(R MSETEX 1 l 1)" 1
eq 'TYPE l' "$(R TYPE l)" string
R flushall >/dev/null
eq 'SET n 10' "$(R SET n 10)" OK
eq 'INCREX n' "$(R INCREX n)" '11|1'
eq 'INCREX n BYINT 5' "$(R INCREX n BYINT 5)" '16|5'
eq 'INCREX n BYFLOAT 1.5' "$(R INCREX n BYFLOAT 1.5)" '17.5|1.5'
eq 'GET n' "$(R GET n)" 17.5
eq 'SET n 10' "$(R SET n 10)" OK
eq 'INCREX n BYINT -100 LBOUND 0' "$(R INCREX n BYINT -100 LBOUND 0)" '10|0'
eq 'INCREX n BYINT -100 LBOUND 0 SATURATE' "$(R INCREX n BYINT -100 LBOUND 0 SATURATE)" '0|-10'
eq 'INCREX n BYINT 100 UBOUND 50' "$(R INCREX n BYINT 100 UBOUND 50)" '0|0'
eq 'INCREX n BYINT 100 UBOUND 50 SATURATE' "$(R INCREX n BYINT 100 UBOUND 50 SATURATE)" '50|50'
eq 'GET n' "$(R GET n)" 50
eq 'INCREX nk ENX' "$(R INCREX nk ENX)" 'ERR ENX flag requires an expiration'
eq 'INCREX nk BYINT 1 EX 100' "$(R INCREX nk BYINT 1 EX 100)" '1|1'
R TTL nk >/dev/null
eq 'INCREX nk BYINT 1 ENX EX 10' "$(R INCREX nk BYINT 1 ENX EX 10)" '2|1'
R TTL nk >/dev/null
eq 'INCREX nk PERSIST' "$(R INCREX nk PERSIST)" '3|1'
R TTL nk >/dev/null
eq 'INCREX nk BYINT 1 PX 100000' "$(R INCREX nk BYINT 1 PX 100000)" '4|1'
eq 'INCREX nk BYINT 1 EXAT 4102444800' "$(R INCREX nk BYINT 1 EXAT 4102444800)" '5|1'
R TTL nk >/dev/null
eq 'INCREX nk BYINT 1 PXAT 4102444800000' "$(R INCREX nk BYINT 1 PXAT 4102444800000)" '6|1'
eq 'INCREX nk BYINT 9223372036854775807' "$(R INCREX nk BYINT 9223372036854775807)" '6|0'
eq 'INCREX nk BYINT x' "$(R INCREX nk BYINT x)" 'ERR Increment is not an integer or out of range'
eq 'INCREX nk BYFLOAT x' "$(R INCREX nk BYFLOAT x)" 'ERR Increment is not a valid float'
eq 'INCREX nk BYINT 1 BYFLOAT 1' "$(R INCREX nk BYINT 1 BYFLOAT 1)" 'ERR syntax error'
eq 'INCREX nk LBOUND 10 UBOUND 5' "$(R INCREX nk LBOUND 10 UBOUND 5)" 'ERR LBOUND can'"'"'t be greater than UBOUND'
eq 'INCREX nk FOO' "$(R INCREX nk FOO)" 'ERR syntax error'
eq 'INCREX nk EX 0' "$(R INCREX nk EX 0)" 'ERR invalid expire time in '"'"'increx'"'"' command'
eq 'INCREX nk EX 1 PX 1' "$(R INCREX nk EX 1 PX 1)" 'ERR syntax error'
eq 'INCREX nk PERSIST EX 10' "$(R INCREX nk PERSIST EX 10)" 'ERR syntax error'
eq 'SET f 1.5' "$(R SET f 1.5)" OK
eq 'INCREX f' "$(R INCREX f)" 'ERR value is not an integer or out of range'
eq 'INCREX f BYINT 1' "$(R INCREX f BYINT 1)" 'ERR value is not an integer or out of range'
eq 'INCREX f BYFLOAT 0.25' "$(R INCREX f BYFLOAT 0.25)" '1.75|0.25'
eq 'INCREX f BYFLOAT 10 UBOUND 5' "$(R INCREX f BYFLOAT 10 UBOUND 5)" '1.75|0'
eq 'INCREX f BYFLOAT 10 UBOUND 5 SATURATE' "$(R INCREX f BYFLOAT 10 UBOUND 5 SATURATE)" '5|3.25'
eq 'SET s abc' "$(R SET s abc)" OK
eq 'INCREX s' "$(R INCREX s)" 'ERR value is not an integer or out of range'
eq 'RPUSH l a' "$(R RPUSH l a)" 1
eq 'INCREX l' "$(R INCREX l)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
eq INCREX "$(R INCREX)" 'ERR wrong number of arguments for '"'"'increx'"'"' command'

echo "--- deadlines ---"
R flushall >/dev/null
R set a v exat 4102444800 >/dev/null
T=$(R ttl a); [ "$T" -gt 2000000000 ] 2>/dev/null && ok || bad "EXAT sets its deadline" "ttl '$T'"
R set b v >/dev/null
R getex b ex 100 >/dev/null
T=$(R ttl b); [ "$T" -ge 99 ] 2>/dev/null && [ "$T" -le 100 ] && ok || bad "GETEX EX sets 100 s" "ttl '$T'"
R msetex 2 c 1 d 2 px 100000 >/dev/null
T=$(R pttl d); [ "$T" -gt 90000 ] 2>/dev/null && ok || bad "MSETEX PX sets every key's deadline" "pttl '$T'"
R increx n byint 7 ex 200 >/dev/null
T=$(R ttl n); [ "$T" -ge 199 ] 2>/dev/null && ok || bad "INCREX EX sets its deadline" "ttl '$T'"
R rpush other x >/dev/null
eq "SET over a list" "$(R set other v)" "OK"
eq "which is a string now" "$(R type other)" "string"

echo "--- 2. across a restart ---"
"$BIN" stop r8string >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
"$BIN" start r8string >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "the EXAT key is back" "$(R get a)" "v"
T=$(R ttl a); [ "$T" -gt 2000000000 ] 2>/dev/null && ok || bad "and its deadline" "ttl '$T'"
eq "MSETEX's keys are back" "$(R mget c d)" "1|2"
T=$(R ttl d); [ "$T" -gt 80 ] 2>/dev/null && [ "$T" -le 100 ] && ok || bad "with their deadline" "ttl '$T'"
eq "INCREX's value is back" "$(R get n)" "7"
eq "the replaced key is a string" "$(R get other)" "v"

echo "--- 3. --shards 4 ---"
"$BIN" create cache r8strings -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
eq "SET IFEQ on a shard" "$(RS set '{t}a' v)|$(RS set '{t}a' w ifeq v)|$(RS get '{t}a')" "OK|OK|w"
eq "DIGEST" "$(RS digest '{t}a')" "$(R set zz w >/dev/null; R digest zz)"
eq "MSETNX under one tag" "$(RS msetnx '{t}b' 1 '{t}c' 2)" "1"
eq "MSETNX across shards is refused" "$(RS msetnx '{x}b' 1 '{y}c' 2 | cut -c1-9)" "CROSSSLOT"
eq "LCS under one tag" "$(RS set '{t}l1' ohmytext >/dev/null; RS set '{t}l2' mynewtext >/dev/null; RS lcs '{t}l1' '{t}l2')" "mytext"
eq "GETEX PERSIST" "$(RS set '{t}g' v ex 100 >/dev/null; RS getex '{t}g' persist)|$(RS ttl '{t}g')" "v|-1"
eq "DELEX IFNE" "$(RS delex '{t}g' ifne x)|$(RS exists '{t}g')" "1|0"
eq "INCREX" "$(RS increx '{t}n' byfloat 1.5)" "1.5|1.5"
eq "MSETEX" "$(RS msetex 2 '{t}m1' a '{t}m2' b nx)|$(RS mget '{t}m1' '{t}m2')" "1|a|b"
eq "SET over a list on a shard" "$(RS rpush '{t}o' x >/dev/null; RS set '{t}o' v)|$(RS type '{t}o')" "OK|string"

# ─── BITRANGEINTARRAY's LIMIT, a byte page and an empty one ─────────────────
printf '\xff\x81\x00\x00\x00\x00\x00\xff\xff\x40' | redis-cli -p "$P" -x set bra >/dev/null
eq "BITRANGEINTARRAY LIMIT 9" "$(R bitrangeintarray bra 0 -1 limit 9)" "0|1|2|3|4|5|6|7|8|15"
eq "BITRANGEINTARRAY BIT LIMIT 9" "$(R bitrangeintarray bra 0 -1 bit limit 9)" "0|1|2|3|4|5|6|7|8"
eq "BITRANGEINTARRAY LIMIT 0 is an empty page" "$(R bitrangeintarray bra 0 -1 limit 0)" ""
eq "BITRANGEINTARRAY LIMIT -1" "$(R bitrangeintarray bra 0 -1 limit -1)" "ERR LIMIT can't be negative"
echo "--- GETRANGE's ends and INCRBYFLOAT's refusals, as Redis 8.12.2 gives them ---"
R set gr Hello >/dev/null; R set grn 1234 >/dev/null
eq "GETRANGE 0 -100 clamps the end to the first byte" "$(R getrange gr 0 -100)" "H"
eq "GETRANGE -1 -100 crosses and is empty" "$(R getrange gr -1 -100)" ""
eq "GETRANGE 0 -6" "$(R getrange gr 0 -6)" "H"
eq "GETRANGE -100 -100" "$(R getrange gr -100 -100)" "H"
eq "GETRANGE 3 1" "$(R getrange gr 3 1)" ""
eq "GETRANGE of an integer 0 -100" "$(R getrange grn 0 -100)" "1"
R rpush ifl a >/dev/null; R set ifs 1 >/dev/null; R set ifa abc >/dev/null
eq "INCRBYFLOAT on a list is WRONGTYPE before its increment is read" "$(R incrbyfloat ifl 1)" "WRONGTYPE Operation against a key holding the wrong kind of value"
eq "INCRBYFLOAT +inf" "$(R incrbyfloat ifs +inf)" "ERR increment would produce NaN or Infinity"
eq "INCRBYFLOAT -Infinity" "$(R incrbyfloat ifs -Infinity)" "ERR increment would produce NaN or Infinity"
eq "INCRBYFLOAT nan" "$(R incrbyfloat ifs nan)" "ERR value is not a valid float"
eq "INCRBYFLOAT on no float" "$(R incrbyfloat ifa 1)" "ERR value is not a valid float"
R set ifw "    11" >/dev/null
eq "INCRBYFLOAT on a value with leading spaces" "$(R incrbyfloat ifw 1)" "ERR value is not a valid float"
expired() { redis-cli -p "$P" info stats | tr -d '\r' | sed -n 's/^expired_keys://p'; }
b=$(expired); R del pastk >/dev/null
eq "SET GET PXAT in the past with no value stores nothing" "$(R set pastk v GET PXAT 1000)|$(R exists pastk)" "|0"
R set pastk v >/dev/null; R set pastk w PXAT 1000 >/dev/null; R increx pastn byint 1 pxat 1000 >/dev/null
eq "and counts an expired key each time, as INCREX does" "$(( $(expired) - b ))|$(R exists pastk pastn)" "3|0"
eq "INCRBYFLOAT after the refusals" "$(R incrbyfloat ifs 1.5)" "2.5"
echo "--- INCRBYFLOAT sums in long double and writes seventeen decimals, as Redis 8.12.2 does ---"
md5() { printf %s "$1" | md5sum | cut -c1-32; }
R set ldp 0.1 >/dev/null; R set ldb 1e308 >/dev/null
eq "0.1 + 0.2 is 0.3, not a double's 0.30000000000000004" "$(R incrbyfloat ldp 0.2)" "0.3"
eq "a sum below seventeen decimals is 0" "$(R incrbyfloat ldn 1.1e-30)" "0"
eq "1e308 + 1e308 is past a double and inside a long double" "$(md5 "$(R incrbyfloat ldb 1e308)")|$(R strlen ldb)" "896da062d987190b30da12e584c4e5a7|309"
eq "and comes back down" "$(R incrbyfloat ldb -1e308 | cut -c1-12)" "999999999999"
eq "an increment of 1e4000 is a long double's number" "$(md5 "$(R incrbyfloat ld4 1e4000)")|$(R strlen ld4)" "e04646b6a2575e5117baad4b1ea190e2|4000"
eq "and its 4000 digits read back as one" "$(R incrbyfloat ld4 -1e4000)" "0"
echo "--- BITPOS judges its unit before its end, as Redis 8.12.2 does ---"
R del bps >/dev/null
eq "a bad unit is a syntax error on a missing key, whatever the end says" \
   "$(R bitpos bps 0 1 hello hello2)|$(R bitpos bps 0 0 1 hello)" "ERR syntax error|ERR syntax error"
R set bps 1 >/dev/null
eq "and on a string" "$(R bitpos bps 0 1 hello hello2)|$(R bitpos bps 0 0 1 hello)" "ERR syntax error|ERR syntax error"
eq "a bad end beside a good unit is still not an integer" "$(R bitpos bps 0 0 x bit)" \
   "ERR value is not an integer or out of range"
eq "the cache is still there" "$(R ping)" "PONG"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
