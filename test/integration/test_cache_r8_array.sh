#!/usr/bin/env bash
# Integration test: Redis 8.8's array type (ARSET ... ARINFO) as Redis 8.12 answers it.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE SHAPE ARINFO REPORTS.  An array is kept in slices as Redis keeps it:
#   a sorted slice up to array-sparse-kmax values, a dense window past that,
#   back to sorted at array-sparse-kmin, and the directory split into blocks
#   past 2048 slices.  ARINFO FULL shows every one of those decisions, so its
#   figures below pin them.
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a
#   Redis 8.12.2, command by command: the values' spellings, the error texts
#   word for word, the RESP3 forms (big numbers, doubles, maps).
#
#   WHAT OUTLIVES THE PROCESS.  A value is written to the dump and read back
#   after a restart, rebuilt with the settings of the moment as Redis rebuilds
#   one it loads; moved by DUMP/RESTORE; and replayed by a follower.
#
#   THE SETTINGS.  CONFIG SET refuses what Redis refuses, the arrays made after
#   take the new slice size, and a runtime's settings are its own.
#
#   AND THE SHARDS.  The same answers on a cache of four shards.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: the array type as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+84))
PS=$((SL_PORT_BASE+88))
PL=$((SL_PORT_BASE+94))
PF=$((SL_PORT_BASE+95))
WORK=$(mktemp -d)
daemon_isolate cacher8array
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rar_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rar_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The whole of an array as its commands read it, to compare two copies.
state() { rc ARINFO "$1" FULL; rc ARSCAN "$1" 0 18446744073709551614; rc ARNEXT "$1"; }

# An array whose slices are not what a fresh load makes of it: a dense window from a bulk write, thinned out.
make_keep() {
    rc ARSET keep 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 >/dev/null
    rc ARMSET keep 5000 a 9000 b 8388608 far >/dev/null
    rc ARDELRANGE keep 3 25 >/dev/null
    rc ARSEEK keep 7 >/dev/null
}
KEEP_BUILT='count 10 len 8388609 next-insert-index 7 slices 4 directory-size 4 super-dir-entries 2 slice-size 4096 dense-slices 1 sparse-slices 3 avg-dense-size 32 avg-dense-fill 0.21875 avg-sparse-size 4'
KEEP_LOADED='count 10 len 8388609 next-insert-index 7 slices 4 directory-size 4 super-dir-entries 2 slice-size 4096 dense-slices 0 sparse-slices 4 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
KEEP_LOADED_256='count 10 len 8388609 next-insert-index 7 slices 4 directory-size 4 super-dir-entries 2 slice-size 256 dense-slices 0 sparse-slices 4 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
KEEP_SCAN='0 1 1 2 2 3 26 27 27 28 28 29 29 30 5000 a 9000 b 8388608 far'

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- values and their forms ---"
    eq 'arset a 0 hello' "$(rc arset a 0 hello)" 1
    eq 'arget a 0' "$(rc arget a 0)" hello
    eq 'arget a 1' "$(rc arget a 1)" ''
    eq 'arset a 0 world' "$(rc arset a 0 world)" 0
    eq 'arset a 5 12345 3.14159 abc "" xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' "$(rc arset a 5 12345 3.14159 abc '' xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx)" 5
    eq 'argetrange a 0 10' "$(rc argetrange a 0 10)" 'world     12345 3.14159 abc  xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
    eq 'argetrange a 10 4' "$(rc argetrange a 10 4)" ' xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx  abc 3.14159 12345'
    eq 'arlen a' "$(rc arlen a)" 10
    eq 'arcount a' "$(rc arcount a)" 6
    eq 'type a' "$(rc type a)" array
    eq 'object encoding a' "$(rc object encoding a)" sliced-array
    eq 'armset a 100 1.0 101 -0 102 007 103 9223372036854775808' "$(rc armset a 100 1.0 101 -0 102 007 103 9223372036854775808)" 4
    eq 'armget a 100 101 102 103 104' "$(rc armget a 100 101 102 103 104)" '1.0 -0 007 9223372036854775808'
    eq 'arscan a 0 200 limit 4' "$(rc arscan a 0 200 limit 4)" '0 world 5 12345 6 3.14159 7 abc'
    eq 'arscan a 200 0 limit 3' "$(rc arscan a 200 0 limit 3)" '103 9223372036854775808 102 007 101 -0'
    echo "--- refusals ---"
    eq 'arget a x' "$(rc arget a x)" 'ERR invalid array index'
    eq 'arget a -1' "$(rc arget a -1)" 'ERR invalid array index'
    eq 'arset a 18446744073709551614 a b' "$(rc arset a 18446744073709551614 a b)" 'ERR array index overflow'
    eq 'arset a 18446744073709551615 x' "$(rc arset a 18446744073709551615 x)" 'ERR invalid array index'
    eq 'armset a 1 x 2' "$(rc armset a 1 x 2)" 'ERR wrong number of arguments for '"'"'armset'"'"' command'
    eq 'arscan a 0 1 limit 0' "$(rc arscan a 0 1 limit 0)" 'ERR LIMIT must be positive'
    eq 'arscan a 0 1 foo 1' "$(rc arscan a 0 1 foo 1)" 'ERR syntax error'
    eq 'argetrange a 0 1000000' "$(rc argetrange a 0 1000000)" 'ERR range exceeds maximum of 1000000 items'
    eq 'arop a 0 1 bad' "$(rc arop a 0 1 bad)" 'ERR unknown operation'
    eq 'arop a 0 1 match' "$(rc arop a 0 1 match)" 'ERR MATCH requires a value argument'
    eq 'arring a 0 x' "$(rc arring a 0 x)" 'ERR size must be positive'
    eq 'arring a x y' "$(rc arring a x y)" 'ERR invalid size'
    eq 'arlastitems a x' "$(rc arlastitems a x)" 'ERR invalid COUNT'
    # A client's argument that starts with \x01 is a value, not a shard's marker that lets a short command through.
    eq 'arlastitems \x01x' "$(rc arlastitems $'\x01x')" 'ERR wrong number of arguments for '"'"'arlastitems'"'"' command'
    eq 'arinfo nokey' "$(rc arinfo nokey)" 'ERR no such key'
    eq 'arinfo a fully' "$(rc arinfo a fully)" 'ERR syntax error'
    eq 'set str v' "$(rc set str v)" OK
    eq 'arget str 0' "$(rc arget str 0)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'arset str 0 x' "$(rc arset str 0 x)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    echo "--- deleting ---"
    eq 'ardel a 0 1 999' "$(rc ardel a 0 1 999)" 1
    eq 'ardelrange a 100 101 5 6' "$(rc ardelrange a 100 101 5 6)" 4
    eq 'arcount a' "$(rc arcount a)" 5
    eq 'arlen a' "$(rc arlen a)" 104
    eq 'ardelrange a 0 18446744073709551614' "$(rc ardelrange a 0 18446744073709551614)" 5
    eq 'exists a' "$(rc exists a)" 0
    echo "--- slices ---"
    eq 'armset s 0 a 100 b 200 c 300 d 400 e 500 f 600 g 700 h 800 i 900 j' "$(rc armset s 0 a 100 b 200 c 300 d 400 e 500 f 600 g 700 h 800 i 900 j)" 10
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 10 len 901 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 10'
    eq 'arset s 1000 k' "$(rc arset s 1000 k)" 1
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 11 len 1001 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 1 sparse-slices 0 avg-dense-size 1024 avg-dense-fill 0.0107421875 avg-sparse-size 0'
    eq 'ardel s 0 100 200 300 400 500 600' "$(rc ardel s 0 100 200 300 400 500 600)" 7
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 4 len 1001 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
    eq 'arset s 8388608 far' "$(rc arset s 8388608 far)" 1
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 5 len 8388609 next-insert-index 0 slices 2 directory-size 4 super-dir-entries 2 slice-size 4096 dense-slices 0 sparse-slices 2 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 4.5'
    eq 'arset s 18446744073709551614 end' "$(rc arset s 18446744073709551614 end)" 1
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 6 len 18446744073709551615 next-insert-index 0 slices 3 directory-size 4 super-dir-entries 3 slice-size 4096 dense-slices 0 sparse-slices 3 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 4.333333333333333'
    eq 'arlen s' "$(rc arlen s)" 18446744073709551615
    eq 'arscan s 18446744073709551614 0 limit 3' "$(rc arscan s 18446744073709551614 0 limit 3)" '18446744073709551614 end 8388608 far 1000 k'
    eq 'ardelrange s 1000 18446744073709551614' "$(rc ardelrange s 1000 18446744073709551614)" 3
    eq 'arinfo s full' "$(rc arinfo s full)" 'count 3 len 901 next-insert-index 0 slices 1 directory-size 4 super-dir-entries 1 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
    eq 'arset d 0 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19' "$(rc arset d 0 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19)" 20
    eq 'arinfo d full' "$(rc arinfo d full)" 'count 20 len 20 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 1 sparse-slices 0 avg-dense-size 32 avg-dense-fill 0.625 avg-sparse-size 0'
    eq 'ardelrange d 2 17' "$(rc ardelrange d 2 17)" 16
    eq 'arinfo d full' "$(rc arinfo d full)" 'count 4 len 20 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
    echo "--- grep and aggregates ---"
    eq 'armset g 0 foo-123 1 bar 2 Foo-456 3 baz789 4 RedisArray 5 alpha 6 alps' "$(rc armset g 0 foo-123 1 bar 2 Foo-456 3 baz789 4 RedisArray 5 alpha 6 alps)" 7
    eq 'argrep g - + match foo' "$(rc argrep g - + match foo)" 0
    eq 'argrep g - + match foo nocase withvalues' "$(rc argrep g - + match foo nocase withvalues)" '0 foo-123 2 Foo-456'
    eq 'argrep g - + glob *array* nocase' "$(rc argrep g - + glob '*array*' nocase)" 4
    eq 'argrep g - + re ^.*[0-9]{3}$' "$(rc argrep g - + re '^.*[0-9]{3}$')" '0 2 3'
    eq 'argrep g - + re ^(foo|bar)$ nocase' "$(rc argrep g - + re '^(foo|bar)$' nocase)" 1
    eq 'argrep g + - re alpha|alps limit 1' "$(rc argrep g + - re 'alpha|alps' limit 1)" 6
    eq 'argrep g - + exact bar match baz and' "$(rc argrep g - + exact bar match baz and)" ''
    eq 'argrep g - + re '"'"'(a)\1'"'"'' "$(rc argrep g - + re '(a)\1')" 'ERR regular expression backreferences are not supported'
    eq 'argrep g - + re (' "$(rc argrep g - + re '(')" 'ERR invalid regular expression: Missing '"'"')'"'"''
    eq 'argrep g - + re a**' "$(rc argrep g - + re 'a**')" 'ERR invalid regular expression: Invalid use of repetition operators'
    eq 'armset n 0 1 1 2 2 3.5 3 x 4 -4 5 1.1 6 0.1 7 inf 8 1e3' "$(rc armset n 0 1 1 2 2 3.5 3 x 4 -4 5 1.1 6 0.1 7 inf 8 1e3)" 9
    eq 'arop n 0 20 sum' "$(rc arop n 0 20 sum)" inf
    eq 'arop n 20 0 sum' "$(rc arop n 20 0 sum)" inf
    eq 'arop n 0 20 min' "$(rc arop n 0 20 min)" -4
    eq 'arop n 0 20 max' "$(rc arop n 0 20 max)" inf
    eq 'arop n 0 20 and' "$(rc arop n 0 20 and)" 0
    eq 'arop n 0 20 or' "$(rc arop n 0 20 or)" -1
    eq 'arop n 0 20 xor' "$(rc arop n 0 20 xor)" -1003
    eq 'arop n 0 20 used' "$(rc arop n 0 20 used)" 9
    eq 'arop n 0 20 match 1' "$(rc arop n 0 20 match 1)" 1
    eq 'arop nokey 0 1 sum' "$(rc arop nokey 0 1 sum)" ''
    eq 'arop nokey 0 1 used' "$(rc arop nokey 0 1 used)" 0
    echo "--- the cursor and rings ---"
    eq 'arinsert r a b c' "$(rc arinsert r a b c)" 2
    eq 'arnext r' "$(rc arnext r)" 3
    eq 'arinsert r d' "$(rc arinsert r d)" 3
    eq 'arlastitems r 2' "$(rc arlastitems r 2)" 'c d'
    eq 'arlastitems r 2 rev' "$(rc arlastitems r 2 rev)" 'd c'
    eq 'arseek r 10' "$(rc arseek r 10)" 1
    eq 'arinsert r e' "$(rc arinsert r e)" 10
    eq 'arlastitems r 3' "$(rc arlastitems r 3)" '  e'
    eq 'arseek r 18446744073709551615' "$(rc arseek r 18446744073709551615)" 1
    eq 'arnext r' "$(rc arnext r)" ''
    eq 'arinsert r f' "$(rc arinsert r f)" 'ERR insert index overflow'
    eq 'arinfo r' "$(rc arinfo r)" 'count 5 len 11 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096'
    eq 'arring q 3 a b c d e' "$(rc arring q 3 a b c d e)" 1
    eq 'argetrange q 0 4' "$(rc argetrange q 0 4)" 'd e c'
    eq 'arring q 5 f g' "$(rc arring q 5 f g)" 4
    eq 'argetrange q 0 6' "$(rc argetrange q 0 6)" 'c d e f g'
    eq 'arring q 2 h' "$(rc arring q 2 h)" 0
    eq 'argetrange q 0 5' "$(rc argetrange q 0 5)" 'h g'
    eq 'arlastitems q 2' "$(rc arlastitems q 2)" 'g h'
    eq 'arinfo q full' "$(rc arinfo q full)" 'count 2 len 2 next-insert-index 1 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 4'
    echo "--- RESP3 ---"
    eq 'RESP3 arinfo s full' "$(rc3 arinfo s full)" 'count 3 len 901 next-insert-index 0 slices 1 directory-size 4 super-dir-entries 1 slice-size 4096 dense-slices 0 sparse-slices 1 avg-dense-size 0 avg-dense-fill 0 avg-sparse-size 5'
    eq 'RESP3 argetrange q 0 3' "$(rc3 argetrange q 0 3)" 'h g'
    eq 'RESP3 arscan d 0 3' "$(rc3 arscan d 0 3)" '0 0 1 1'
    eq 'RESP3 arlen s' "$(rc3 arlen s)" 901
    eq 'RESP3 arop n 0 20 sum' "$(rc3 arop n 0 20 sum)" inf
    eq 'RESP3 arnext nokey' "$(rc3 arnext nokey)" 0
    echo "--- the settings ---"
    eq 'config set array-slice-size 5000' "$(rc config set array-slice-size 5000)" "ERR CONFIG SET failed (possibly related to argument 'array-slice-size') - array-slice-size must be a power of two"
    eq 'config set array-slice-size 100' "$(rc config set array-slice-size 100)" "ERR CONFIG SET failed (possibly related to argument 'array-slice-size') - argument must be between 256 and 65536 inclusive"
    eq 'config set array-slice-size 1k' "$(rc config set array-slice-size 1k)" "ERR CONFIG SET failed (possibly related to argument 'array-slice-size') - argument couldn't be parsed into an integer"
    eq 'config set array-sparse-kmax 3' "$(rc config set array-sparse-kmax 3)" "ERR CONFIG SET failed (possibly related to argument 'array-sparse-kmax') - array-sparse-kmax must be greater than array-sparse-kmin when non-zero"
    eq 'config set array-sparse-kmin 10' "$(rc config set array-sparse-kmin 10)" "ERR CONFIG SET failed (possibly related to argument 'array-sparse-kmin') - array-sparse-kmin must be less than array-sparse-kmax"
    eq 'config set array-sparse-kmax 20 array-sparse-kmin 15' "$(rc config set array-sparse-kmax 20 array-sparse-kmin 15)" 'OK'
    eq 'config get array-sparse-k*' "$(rc config get array-sparse-kmax) $(rc config get array-sparse-kmin)" 'array-sparse-kmax 20 array-sparse-kmin 15'
    eq 'config set array-sparse-kmin 5 array-sparse-kmax 10 array-slice-size 256' "$(rc config set array-sparse-kmin 5 array-sparse-kmax 10 array-slice-size 256)" 'OK'
    eq 'arset small 300 a' "$(rc arset small 300 a)" '1'
    eq 'arinfo small' "$(rc arinfo small)" 'count 1 len 301 next-insert-index 0 slices 1 directory-size 2 super-dir-entries 0 slice-size 256'
    eq 'config set array-slice-size 4096' "$(rc config set array-slice-size 4096)" 'OK'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden

echo "=== a runtime's settings are its own ==="
CUR=$P
rc CONFIG SET array-slice-size 512 >/dev/null
CUR=$PS
rc ARSET mine 0 x >/dev/null
eq "the other runtime's new arrays keep its own slice size" "$(rc ARINFO mine)" 'count 1 len 1 next-insert-index 0 slices 1 directory-size 1 super-dir-entries 0 slice-size 4096'
CUR=$P
rc CONFIG SET array-slice-size 4096 >/dev/null

echo "=== keyspace events ==="
CUR=$P
rc CONFIG SET notify-keyspace-events KEA >/dev/null
EV="$WORK/events"
timeout 3 redis-cli -p "$P" PSUBSCRIBE '__keyevent@0__:*' > "$EV" 2>&1 &
SUB=$!
sleep 0.5
rc ARSET ev 0 a >/dev/null; rc ARMSET ev 1 b >/dev/null; rc ARINSERT ev c >/dev/null; rc ARRING ev 5 d >/dev/null
rc ARSEEK ev 1 >/dev/null; rc ARDEL ev 9 >/dev/null; rc ARDEL ev 0 >/dev/null; rc ARDELRANGE ev 0 10 >/dev/null
wait "$SUB"
rc CONFIG SET notify-keyspace-events '' >/dev/null
eq "the events Redis names, and del when the array empties" "$(grep '^__keyevent@0__:[a-z]' "$EV" | sed 's/__keyevent@0__://' | tr '\n' ' ' | sed 's/ *$//')" 'arset armset arinsert arring arseek ardel ardelrange del'

echo "=== DUMP and RESTORE ==="
CUR=$P
make_keep
eq "an array built by writes" "$(rc ARINFO keep FULL)" "$KEEP_BUILT"
python3 - "$P" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10); buf = b""
def cmd(*parts):
    global buf
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    while b"\r\n" not in buf: buf += s.recv(1 << 20)
    line, _, buf = buf.partition(b"\r\n")
    if line[:1] != b"$": return line
    n = int(line[1:])
    if n < 0: return None
    while len(buf) < n + 2: buf += s.recv(1 << 20)
    v, buf = buf[:n], buf[n + 2:]
    return v
dumped = cmd(b"DUMP", b"keep")
if dumped is not None: cmd(b"RESTORE", b"keep2", b"0", dumped)
PY
eq "RESTORE rebuilds it as Redis loads one" "$(rc ARINFO keep2 FULL)" "$KEEP_LOADED"
eq "with every value and the cursor" "$(rc ARSCAN keep2 0 18446744073709551614) $(rc ARNEXT keep2)" "$KEEP_SCAN 7"
eq "as its type" "$(rc TYPE keep2) $(rc OBJECT ENCODING keep2)" "array sliced-array"
rc COPY keep keep3 >/dev/null
eq "COPY keeps the slices as they are" "$(rc ARINFO keep3 FULL)" "$KEEP_BUILT"

echo "=== a follower replays the leader ==="
"$BIN" create cache rar_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rar_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
make_keep
rc ARRING ring 3 a b c d e >/dev/null; rc ARINSERT ins x y >/dev/null; rc ARSET gone 0 z >/dev/null; rc ARDEL gone 0 >/dev/null
WANT="$(state keep) | $(state ring) | $(state ins) | $(rc EXISTS gone)"
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT="$(state keep) | $(state ring) | $(state ins) | $(rc EXISTS gone)"; [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's arrays" "$GOT" "$WANT"
eq "and refuses writes of its own" "$(rc ARSET keep 0 x)" "READONLY You can't write against a read only replica."

echo "=== a restart reads the arrays back ==="
CUR=$P
rc DEL keep keep2 keep3 >/dev/null; make_keep
CUR=$PS
rc DEL keep >/dev/null; make_keep
"$BIN" stop rar_c >/dev/null 2>&1; "$BIN" stop rar_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rar_c >/dev/null 2>&1; "$BIN" start rar_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "an array survives a restart, its values and cursor whole" "$(rc ARSCAN keep 0 18446744073709551614) $(rc ARNEXT keep)" "$KEEP_SCAN 7"
eq "rebuilt as Redis rebuilds a loaded one" "$(rc ARINFO keep FULL)" "$KEEP_LOADED"
CUR=$PS
rc CONFIG SET array-slice-size 256 >/dev/null
eq "and on four shards, with the slice size of the moment" "$(rc ARINFO keep FULL)" "$KEEP_LOADED_256"
eq "its values whole" "$(rc ARSCAN keep 0 18446744073709551614)" "$KEEP_SCAN"
rc CONFIG SET array-slice-size 4096 >/dev/null

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
