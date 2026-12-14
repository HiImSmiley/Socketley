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

echo "--- 3. across a restart ---"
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
