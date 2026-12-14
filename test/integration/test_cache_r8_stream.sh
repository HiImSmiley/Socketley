#!/usr/bin/env bash
# Integration test: Redis 8 stream commands and options (XDELEX, XACKDEL, the KEEPREF/DELREF/ACKED strategies of XADD and XTRIM, XREAD's MAXCOUNT and MAXSIZE)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   Deletes that look at the consumer groups: ACKED keeps an entry a group has not read or still holds pending, DELREF
#   takes it out of every pending list with it, and a trim under them walks the entries rather than dropping blocks;
#   a follower left holding the same stream and pending lists; the stream surviving a restart with them; and the same
#   on --shards 4.  XREAD's caps over all its streams together.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8stream

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 stream commands and options ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2430))
FP=$((SL_PORT_BASE + 2431))
PS=$((SL_PORT_BASE + 2432))
# One reply as redis-cli prints it, its lines joined by '|' (an error's trailing blank line dropped).
J()  { local o; o=$("$@" 2>&1); printf '%s\n' "$o" | paste -sd'|'; }
R()  { J redis-cli -p "$P" "$@"; }
RS() { J redis-cli -p "$PS" "$@"; }
FR() { J redis-cli -p "$FP" "$@"; }
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

"$BIN" create cache r8stream -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. the reference's answers, line by line ---"
R flushall >/dev/null
eq 'XADD s 1-1 f v' "$(R XADD s 1-1 f v)" 1-1
eq 'XADD s 2-1 f v' "$(R XADD s 2-1 f v)" 2-1
eq 'XADD s 3-1 f v' "$(R XADD s 3-1 f v)" 3-1
eq 'XADD s 4-1 f v' "$(R XADD s 4-1 f v)" 4-1
eq 'XADD s 5-1 f v' "$(R XADD s 5-1 f v)" 5-1
eq 'XGROUP CREATE s g1 0' "$(R XGROUP CREATE s g1 0)" OK
eq 'XREADGROUP GROUP g1 c1 COUNT 2 STREAMS s >' "$(R XREADGROUP GROUP g1 c1 COUNT 2 STREAMS s '>')" 's|1-1|f|v|2-1|f|v'
eq 'XDELEX s IDS 1 1-1' "$(R XDELEX s IDS 1 1-1)" 1
eq 'XDELEX s ACKED IDS 2 2-1 3-1' "$(R XDELEX s ACKED IDS 2 2-1 3-1)" '2|2'
eq 'XDELEX s DELREF IDS 1 2-1' "$(R XDELEX s DELREF IDS 1 2-1)" 1
eq 'XPENDING s g1' "$(R XPENDING s g1)" '1|1-1|1-1|c1|1'
eq 'XDELEX s KEEPREF IDS 3 3-1 9-9 3-1' "$(R XDELEX s KEEPREF IDS 3 3-1 9-9 3-1)" '1|-1|-1'
eq 'XDELEX nokey IDS 2 1-1 2-2' "$(R XDELEX nokey IDS 2 1-1 2-2)" '-1|-1'
eq 'XDELEX s IDS 0 1-1' "$(R XDELEX s IDS 0 1-1)" 'ERR Number of IDs must be a positive integer'
eq 'XDELEX s IDS 3 1-1' "$(R XDELEX s IDS 3 1-1)" 'ERR The `numids` parameter must match the number of arguments'
eq 'XDELEX s ACKED DELREF IDS 1 1-1' "$(R XDELEX s ACKED DELREF IDS 1 1-1)" 'ERR syntax error'
eq 'XDELEX s ACKED' "$(R XDELEX s ACKED)" 'ERR wrong number of arguments for '"'"'xdelex'"'"' command'
R flushall >/dev/null
eq 'XADD s 1-1 a 1' "$(R XADD s 1-1 a 1)" 1-1
eq 'XADD s 2-1 a 2' "$(R XADD s 2-1 a 2)" 2-1
eq 'XADD s 3-1 a 3' "$(R XADD s 3-1 a 3)" 3-1
eq 'XADD s 4-1 a 4' "$(R XADD s 4-1 a 4)" 4-1
eq 'XGROUP CREATE s g 0' "$(R XGROUP CREATE s g 0)" OK
eq 'XGROUP CREATE s h $' "$(R XGROUP CREATE s h '$')" OK
eq 'XREADGROUP GROUP g c COUNT 3 STREAMS s >' "$(R XREADGROUP GROUP g c COUNT 3 STREAMS s '>')" 's|1-1|a|1|2-1|a|2|3-1|a|3'
eq 'XACKDEL s g IDS 2 1-1 9-9' "$(R XACKDEL s g IDS 2 1-1 9-9)" '1|-1'
eq 'XACKDEL s g ACKED IDS 1 2-1' "$(R XACKDEL s g ACKED IDS 1 2-1)" 1
eq 'XACKDEL s g DELREF IDS 1 3-1' "$(R XACKDEL s g DELREF IDS 1 3-1)" 1
eq 'XRANGE s - +' "$(R XRANGE s - +)" '4-1|a|4'
eq 'XPENDING s g' "$(R XPENDING s g)" 0
eq 'XACKDEL s nogroup IDS 1 1-1' "$(R XACKDEL s nogroup IDS 1 1-1)" -1
R flushall >/dev/null
eq 'XADD t 1-1 a 1' "$(R XADD t 1-1 a 1)" 1-1
eq 'XADD t 2-1 a 2' "$(R XADD t 2-1 a 2)" 2-1
eq 'XADD t 3-1 a 3' "$(R XADD t 3-1 a 3)" 3-1
eq 'XADD t 4-1 a 4' "$(R XADD t 4-1 a 4)" 4-1
eq 'XADD t 5-1 a 5' "$(R XADD t 5-1 a 5)" 5-1
eq 'XGROUP CREATE t g 0' "$(R XGROUP CREATE t g 0)" OK
eq 'XREADGROUP GROUP g c COUNT 2 STREAMS t >' "$(R XREADGROUP GROUP g c COUNT 2 STREAMS t '>')" 't|1-1|a|1|2-1|a|2'
eq 'XACK t g 1-1' "$(R XACK t g 1-1)" 1
eq 'XTRIM t MAXLEN 0 ACKED' "$(R XTRIM t MAXLEN 0 ACKED)" 1
eq 'XRANGE t - +' "$(R XRANGE t - +)" '2-1|a|2|3-1|a|3|4-1|a|4|5-1|a|5'
eq 'XTRIM t MAXLEN 1 DELREF' "$(R XTRIM t MAXLEN 1 DELREF)" 3
eq 'XRANGE t - +' "$(R XRANGE t - +)" '5-1|a|5'
eq 'XPENDING t g' "$(R XPENDING t g)" 0
eq 'XADD t ACKED MAXLEN = 1 6-1 a 6' "$(R XADD t ACKED MAXLEN = 1 6-1 a 6)" 6-1
eq 'XTRIM t MAXLEN 0 KEEPREF ACKED' "$(R XTRIM t MAXLEN 0 KEEPREF ACKED)" 'ERR syntax error'
eq 'XADD x1 1-1 f 1' "$(R XADD x1 1-1 f 1)" 1-1
eq 'XADD x1 2-1 f 2' "$(R XADD x1 2-1 f 2)" 2-1
eq 'XADD x1 3-1 f 3' "$(R XADD x1 3-1 f 3)" 3-1
eq 'XADD x2 1-1 f 1' "$(R XADD x2 1-1 f 1)" 1-1
eq 'XREAD MAXCOUNT 2 STREAMS x1 x2 0 0' "$(R XREAD MAXCOUNT 2 STREAMS x1 x2 0 0)" 'x1|1-1|f|1|2-1|f|2'
eq 'XREAD COUNT 1 MAXCOUNT 3 STREAMS x1 x2 0 0' "$(R XREAD COUNT 1 MAXCOUNT 3 STREAMS x1 x2 0 0)" 'x1|1-1|f|1|x2|1-1|f|1'
eq 'XREAD COUNT 2 MAXCOUNT 1 STREAMS x1 0' "$(R XREAD COUNT 2 MAXCOUNT 1 STREAMS x1 0)" 'ERR MAXCOUNT must be greater than or equal to COUNT'
eq 'XREAD MAXCOUNT 0 STREAMS x1 0' "$(R XREAD MAXCOUNT 0 STREAMS x1 0)" 'ERR MAXCOUNT must be a positive integer'
eq 'XREAD MAXSIZE 0 STREAMS x1 0' "$(R XREAD MAXSIZE 0 STREAMS x1 0)" 'ERR MAXSIZE must be a positive integer'
eq 'XREAD MAXSIZE 1 STREAMS x1 x2 0 0' "$(R XREAD MAXSIZE 1 STREAMS x1 x2 0 0)" 'x1|1-1|f|1'
eq 'XREAD CLAIM 10 STREAMS x1 0' "$(R XREAD CLAIM 10 STREAMS x1 0)" 'ERR The CLAIM option is only supported by XREADGROUP. You called XREAD instead.'

echo "--- 2. a follower is left with the same stream ---"
"$BIN" create cache r8streamf -p "$FP" --replicate "127.0.0.1:$P" -s >/dev/null 2>&1 || bad "create a follower" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$FP" || bad "follower" "never answered"
sleep 0.5
R flushall >/dev/null
for i in 1 2 3 4 5 6; do R xadd f "$i-1" a "$i" >/dev/null; done
R xgroup create f g 0 >/dev/null
R xreadgroup group g c count 3 streams f '>' >/dev/null
R xack f g 1-1 >/dev/null
eq "XTRIM ACKED keeps what the group holds" "$(R xtrim f maxlen 0 acked)" "1"
eq "XACKDEL DELREF" "$(R xackdel f g delref ids 1 2-1)" "1"
eq "XDELEX DELREF" "$(R xdelex f delref ids 1 3-1)" "1"
eq "what is left" "$(R xrange f - +)" "4-1|a|4|5-1|a|5|6-1|a|6"
for _ in $(seq 1 50); do [ "$(FR xlen f)" = "3" ] && break; sleep 0.1; done
eq "the follower holds the same entries" "$(FR xrange f - +)" "4-1|a|4|5-1|a|5|6-1|a|6"
eq "and the same pending list" "$(FR xpending f g)" "$(R xpending f g)"

echo "--- 2b. ENTRIESREAD past what the stream took is capped, as Redis 8.2.2 does ---"
R del er er2 >/dev/null
R xadd er 1-1 a 1 >/dev/null; R xadd er 2-1 a 2 >/dev/null; R xadd er 3-1 a 3 >/dev/null
eq 'XGROUP CREATE er g 0 ENTRIESREAD 7' "$(R xgroup create er g 0 entriesread 7)" OK
eq 'its entries-read is the stream'"'"'s three' "$(R xinfo groups er)" "name|g|consumers|0|pending|0|last-delivered-id|0-0|entries-read|3|lag|3"
eq 'XGROUP SETID er g 0 ENTRIESREAD 9' "$(R xgroup setid er g 0 entriesread 9)" OK
eq 'SETID caps it too' "$(R xinfo groups er)" "name|g|consumers|0|pending|0|last-delivered-id|0-0|entries-read|3|lag|3"
R xgroup create er h 0 entriesread 3 >/dev/null; R xdel er 1-1 2-1 >/dev/null
eq 'XSETID lowering ENTRIESADDED' "$(R xsetid er 3-1 entriesadded 1)" OK
eq 'brings every group down with it' "$(R xinfo groups er)" "name|g|consumers|0|pending|0|last-delivered-id|0-0|entries-read|1|lag|1|name|h|consumers|0|pending|0|last-delivered-id|0-0|entries-read|1|lag|1"
R xgroup create er2 g 0 mkstream entriesread 5 >/dev/null
eq 'MKSTREAM caps it at nought' "$(R xinfo groups er2)" "name|g|consumers|0|pending|0|last-delivered-id|0-0|entries-read|0|lag|0"
R del er er2 >/dev/null

echo "--- 2c. XNACK and XREADGROUP CLAIM (Redis 8.8), the answers of redis-server 8.12.2 ---"
R del nk >/dev/null
R xadd nk 1-0 f v1 >/dev/null; R xadd nk 2-0 f v2 >/dev/null; R xadd nk 3-0 f v3 >/dev/null; R xadd nk 4-0 f v4 >/dev/null
R xgroup create nk g 0 >/dev/null
R xreadgroup group g c1 count 3 streams nk '>' >/dev/null
eq 'XNACK nk g FAIL IDS 2 1-0 2-0' "$(R XNACK nk g FAIL IDS 2 1-0 2-0)" '2'
eq 'XNACK nk g SILENT IDS 1 3-0 RETRYCOUNT 7' "$(R XNACK nk g SILENT IDS 1 3-0 RETRYCOUNT 7)" '1'
eq 'XNACK nk g FATAL IDS 1 4-0 FORCE' "$(R XNACK nk g FATAL IDS 1 4-0 FORCE)" '1'
eq 'XNACK nk g FAIL IDS 1 9-0 FORCE' "$(R XNACK nk g FAIL IDS 1 9-0 FORCE)" '0'
eq 'XPENDING nk g' "$(R XPENDING nk g)" '4|1-0|4-0'
eq 'XPENDING nk g - + 10' "$(R XPENDING nk g - + 10)" '1-0||-1|1|2-0||-1|1|3-0||-1|7|4-0||-1|9223372036854775807'
eq 'XPENDING nk g IDLE 100000 - + 10' "$(R XPENDING nk g IDLE 100000 - + 10)" '1-0||-1|1|2-0||-1|1|3-0||-1|7|4-0||-1|9223372036854775807'
eq 'xinfo groups nk' "$(R xinfo groups nk)" 'name|g|consumers|1|pending|4|last-delivered-id|3-0|entries-read|3|lag|1'
eq 'nacked-count' "$(R xinfo stream nk full | tr '\n' ' ' | grep -o 'nacked-count|[0-9]*')" 'nacked-count|4'
eq 'XNACK nk g PANIC IDS 1 1-0' "$(R XNACK nk g PANIC IDS 1 1-0)" 'ERR mode must be SILENT, FAIL, or FATAL'
eq 'XNACK nk g FAIL IDS 0 1-0' "$(R XNACK nk g FAIL IDS 0 1-0)" 'ERR numids must be a positive integer'
eq 'XNACK nk g FAIL IDS 3 1-0' "$(R XNACK nk g FAIL IDS 3 1-0)" 'ERR number of IDs doesn'"'"'t match numids'
eq 'XNACK nk g FAIL IDS 1 1-0 RETRYCOUNT -1' "$(R XNACK nk g FAIL IDS 1 1-0 RETRYCOUNT -1)" 'ERR Invalid RETRYCOUNT value, must be >= 0'
eq 'XNACK nk g FAIL FORCE 1-0 x' "$(R XNACK nk g FAIL FORCE 1-0 x)" 'ERR Unrecognized XNACK option '"'"'1-0'"'"''
eq 'XNACK nk g FAIL FORCE RETRYCOUNT 1' "$(R XNACK nk g FAIL FORCE RETRYCOUNT 1)" 'ERR syntax error, expected IDS keyword'
eq 'XNACK nk nog FAIL IDS 1 1-0' "$(R XNACK nk nog FAIL IDS 1 1-0)" 'NOGROUP No such key '"'"'nk'"'"' or consumer group '"'"'nog'"'"''
# The idle time of a released entry is the whole clock, so it is left out.
eq 'XREADGROUP CLAIM 0 takes the released entries first' \
   "$(R XREADGROUP GROUP g c2 CLAIM 0 COUNT 2 STREAMS nk '>' | awk -F'|' -v OFS='|' '{$5="";$10=""; print}')" 'nk|1-0|f|v1||1|2-0|f|v2||1'
eq 'XREADGROUP CLAIM x' "$(R XREADGROUP GROUP g c2 CLAIM x STREAMS nk '>')" 'ERR min-idle-time is not an integer or out of range'
eq 'XREADGROUP CLAIM -1' "$(R XREADGROUP GROUP g c2 CLAIM -1 STREAMS nk '>')" 'ERR min-idle-time must be a positive integer'
eq 'the claimed are c2'"'"'s, counted once more' "$(R XPENDING nk g - + 10 | awk -F'|' -v OFS='|' '{$3="";$7=""; print}')" '1-0|c2||2|2-0|c2||2|3-0||-1|7|4-0||-1|9223372036854775807'
R xadd nk 5-0 f v5 >/dev/null
R xclaim nk g c3 0 4-0 TIME 1000 JUSTID >/dev/null
eq 'a history read ignores CLAIM' "$(R XREADGROUP GROUP g c3 CLAIM 0 STREAMS nk 0)" 'nk|4-0|f|v4'
eq 'XNACK nk g FAIL IDS 2 2-0 4-0' "$(R XNACK nk g FAIL IDS 2 2-0 4-0)" '2'
eq 'XACK nk g 2-0' "$(R XACK nk g 2-0)" '1'
eq 'XAUTOCLAIM takes released entries' "$(R XAUTOCLAIM nk g c4 0 0-0 COUNT 10 JUSTID)" '0-0|1-0|3-0|4-0'
eq 'XPENDING nk g' "$(R XPENDING nk g)" '3|1-0|4-0|c4|3'
# A blocked CLAIM is served by an XNACK, and by the clock once an entry has lain idle long enough.
R xnack nk g fail ids 1 3-0 >/dev/null
R xreadgroup group g c4 claim 0 streams nk '>' >/dev/null
redis-cli -p "$P" xreadgroup group g c5 block 5000 claim 60000 streams nk '>' > "$WORK/blk1" 2>&1 &
BP=$!
sleep 0.3
R xnack nk g silent ids 1 4-0 >/dev/null
for _ in $(seq 1 40); do kill -0 "$BP" 2>/dev/null || break; sleep 0.1; done
eq 'an XNACK wakes a blocked CLAIM' "$(paste -sd'|' "$WORK/blk1" | awk -F'|' -v OFS='|' '{$5=""; print}')" 'nk|4-0|f|v4||0'
t0=$(date +%s%N)
eq 'the clock wakes it' "$(R xreadgroup group g c6 block 5000 claim 300 streams nk '>' | awk -F'|' -v OFS='|' '{$5="";$10="";$15=""; print}')" 'nk|3-0|f|v3||8|1-0|f|v1||3|5-0|f|v5||1'
t1=$(( ($(date +%s%N) - t0) / 1000000 ))
[ "$t1" -lt 3000 ] && ok wake || bad "woken by the clock" "after ${t1} ms"
R xnack nk g fail ids 1 5-0 force >/dev/null
for _ in $(seq 1 50); do [ "$(FR xpending nk g - + 10 | awk -F'|' '{print $NF}')" = "1" ] && break; sleep 0.1; done
eq "the follower holds the same released entries" "$(FR xpending nk g - + 10 | awk -F'|' -v OFS='|' '{for(i=3;i<=NF;i+=4) if($i!="-1") $i=""; print}')" \
   "$(R xpending nk g - + 10 | awk -F'|' -v OFS='|' '{for(i=3;i<=NF;i+=4) if($i!="-1") $i=""; print}')"

echo "--- 2d. XADD IDMP and IDMPAUTO, XCFGSET (Redis 8.6), the answers of redis-server 8.12.2 ---"
IDF() { R xinfo stream "$1" | grep -o 'idmp-duration.*iids-duplicates|[0-9]*'; }
R del im im2 >/dev/null
A=$(R xadd im idmp p1 i1 '*' f v)
eq 'a second XADD IDMP answers the first entry' "$(R xadd im idmp p1 i1 '*' f other)" "$A"
eq 'and adds nothing' "$(R xlen im)" 1
B=$(R xadd im idmpauto p2 '*' a 1 b 2)
eq 'IDMPAUTO knows the same fields in any order' "$(R xadd im idmpauto p2 '*' b 2 a 1)" "$B"
eq 'IDMP with an id' "$(R xadd im idmp p1 i1 1-1 f v)" 'ERR syntax error, IDMP/IDMPAUTO can be used only with auto-generated IDs'
eq 'IDMP twice' "$(R xadd im idmp p1 i1 idmpauto p1 '*' f v)" 'ERR syntax error, IDMP/IDMPAUTO specified multiple times'
eq 'XINFO STREAM counts producers, ids and duplicates' "$(IDF im)" 'idmp-duration|100|idmp-maxsize|100|pids-tracked|2|iids-tracked|2|iids-added|2|iids-duplicates|2'
eq 'XCFGSET im IDMP-DURATION 1' "$(R xcfgset im idmp-duration 1)" OK
eq 'which forgets the ids' "$(IDF im)" 'idmp-duration|1|idmp-maxsize|100|pids-tracked|0|iids-tracked|0|iids-added|2|iids-duplicates|2'
eq 'XCFGSET im IDMP-DURATION 0' "$(R xcfgset im idmp-duration 0)" 'ERR IDMP-DURATION must be between 1 and 86400 seconds'
C=$(R xadd im idmp p3 i1 '*' f v)
sleep 2.2
D=$(R xadd im idmp p3 i1 '*' f v)
[ "$C" != "$D" ] && ok expiry || bad "an id past the duration is let go" "both $C"
R xcfgset im idmp-duration 100 >/dev/null
E=$(R xadd im idmp p4 i1 '*' f v)
eq 'XIDMPRECORD with another entry' "$(R xidmprecord im p4 i1 "$A")" 'ERR IID already exists for this producer with a different stream ID'
eq 'CONFIG SET stream-idmp-maxsize 10001' "$(R config set stream-idmp-maxsize 10001)" "ERR CONFIG SET failed (possibly related to argument 'stream-idmp-maxsize') - argument must be between 1 and 10000 inclusive"
R config set stream-idmp-maxsize 7 >/dev/null
R xadd im2 1-1 f v >/dev/null
eq 'a new stream takes the server'"'"'s settings' "$(IDF im2)" 'idmp-duration|100|idmp-maxsize|7|pids-tracked|0|iids-tracked|0|iids-added|0|iids-duplicates|0'
R config set stream-idmp-maxsize 100 >/dev/null
for _ in $(seq 1 50); do [ "$(FR xlen im)" = "$(R xlen im)" ] && break; sleep 0.1; done
eq "the follower holds the same producers" "$(FR xinfo stream im | grep -o 'idmp-duration.*iids-tracked|[0-9]*')" "$(R xinfo stream im | grep -o 'idmp-duration.*iids-tracked|[0-9]*')"

echo "--- 3. across a restart ---"
IMI=$(IDF im)
NKP=$(R xpending nk g - + 10 | awk -F'|' -v OFS='|' '{for(i=3;i<=NF;i+=4) if($i!="-1") $i=""; print}')
NKN=$(R xinfo stream nk full | tr '\n' ' ' | grep -o 'nacked-count|[0-9]*')
R xadd k 1-1 a 1 >/dev/null; R xadd k 2-1 a 2 >/dev/null; R xadd k 3-1 a 3 >/dev/null
R xgroup create k g 0 >/dev/null
R xreadgroup group g c count 2 streams k '>' >/dev/null
R xdelex k delref ids 1 1-1 >/dev/null
"$BIN" stop r8stream >/dev/null 2>&1
for _ in $(seq 1 50); do [ -s "$WORK/c.rdb" ] && break; sleep 0.1; done
"$BIN" start r8stream >/dev/null 2>&1
up "$P" || bad "restart" "the cache never came back"
eq "the stream is back" "$(R xrange k - +)" "2-1|a|2|3-1|a|3"
eq "with its pending list" "$(R xpending k g)" "1|2-1|2-1|c|1"
eq "and ACKED still sees it" "$(R xdelex k acked ids 2 2-1 3-1)" "2|2"
eq "the released entries are back, first in line" "$(R xpending nk g - + 10 | awk -F'|' -v OFS='|' '{for(i=3;i<=NF;i+=4) if($i!="-1") $i=""; print}')" "$NKP"
eq "the producers are back" "$(IDF im)" "$IMI"
eq "and still answer a duplicate" "$(R xadd im idmp p4 i1 '*' f again)" "$E"
eq "and still released" "$(R xinfo stream nk full | tr '\n' ' ' | grep -o 'nacked-count|[0-9]*')" "$NKN"

echo "--- 4. --shards 4 ---"
"$BIN" create cache r8streams -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
RS xadd '{t}s' 1-1 a 1 >/dev/null; RS xadd '{t}s' 2-1 a 2 >/dev/null; RS xadd '{t}x' 1-1 a 1 >/dev/null
RS xgroup create '{t}s' g 0 >/dev/null
RS xreadgroup group g c count 1 streams '{t}s' '>' >/dev/null
eq "XDELEX ACKED on a shard" "$(RS xdelex '{t}s' acked ids 2 1-1 2-1)" "2|2"
eq "XACKDEL on a shard" "$(RS xackdel '{t}s' g ids 1 1-1)" "1"
eq "XREAD MAXCOUNT over one tag" "$(RS xread maxcount 2 streams '{t}x' '{t}s' 0 0)" "{t}x|1-1|a|1|{t}s|2-1|a|2"
eq "XREAD over two slots is refused" "$(RS xread streams '{x}a' '{y}b' 0 0 | cut -c1-9)" "CROSSSLOT"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
