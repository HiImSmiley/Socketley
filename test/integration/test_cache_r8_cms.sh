#!/usr/bin/env bash
# Integration test: count-min sketches (CMS.*) as Redis 8.12's bf module answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE COUNTERS.  Each row's counter is placed as the reference places it, so
#   collisions add up the same; a counter's cell size bounds it, and an
#   increment that would cross a bound is refused for that item alone.
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a
#   Redis 8.12.2 with its bf module, command by command: the sizes, the error
#   texts word for word, the RESP3 forms.
#
#   WHAT OUTLIVES THE PROCESS.  A value is written to the dump and read back
#   after a restart, moved by DUMP/RESTORE, and replayed by a follower.
#
#   AND THE SHARDS.  The same answers on a cache of four shards.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: CMS.* as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+50))
PS=$((SL_PORT_BASE+51))
PL=$((SL_PORT_BASE+56))
PF=$((SL_PORT_BASE+57))
WORK=$(mktemp -d)
daemon_isolate cacher8cms
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rcms_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rcms_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The whole of a value as its commands read it, to compare two copies.
state() { rc CMS.INFO "$1"; rc CMS.QUERY "$1" a1 a7 a20 b c zz; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- sketches and their counts ---"
    eq 'cms.initbydim m 10 4' "$(rc cms.initbydim m 10 4)" 'OK'
    eq 'cms.info m' "$(rc cms.info m)" 'width 10 depth 4 count 0 cell_size 4'
    eq 'cms.incrby m a 1 b 5 c 100' "$(rc cms.incrby m a 1 b 5 c 100)" '1 5 100'
    eq 'cms.incrby m a 3' "$(rc cms.incrby m a 3)" '4'
    eq 'cms.query m a b c d' "$(rc cms.query m a b c d)" '4 5 100 0'
    eq 'cms.info m' "$(rc cms.info m)" 'width 10 depth 4 count 109 cell_size 4'
    eq 'type m' "$(rc type m)" 'CMSk-TYPE'
    eq 'object encoding m' "$(rc object encoding m)" 'raw'
    eq 'cms.initbydim m 10 4' "$(rc cms.initbydim m 10 4)" 'CMS: key already exists'
    eq 'cms.initbyprob p 0.01 0.01' "$(rc cms.initbyprob p 0.01 0.01)" 'OK'
    eq 'cms.info p' "$(rc cms.info p)" 'width 200 depth 7 count 0 cell_size 4'
    eq 'cms.initbyprob p2 0.001 0.25' "$(rc cms.initbyprob p2 0.001 0.25)" 'OK'
    eq 'cms.info p2' "$(rc cms.info p2)" 'width 2000 depth 2 count 0 cell_size 4'
    eq 'cms.initbydim n 4 3 cell_size 1' "$(rc cms.initbydim n 4 3 cell_size 1)" 'OK'
    eq 'cms.incrby n x 200' "$(rc cms.incrby n x 200)" '200'
    eq 'cms.incrby n y4 100' "$(rc cms.incrby n y4 100)" 'CMS: INCRBY overflow'
    eq 'cms.query n x y4' "$(rc cms.query n x y4)" '200 0'
    eq 'cms.initbydim m1 4 2 cell_size 1' "$(rc cms.initbydim m1 4 2 cell_size 1)" 'OK'
    eq 'cms.incrby m1 a 200 b 100 a 100 c -5 d 3' "$(rc cms.incrby m1 a 200 b 100 a 100 c -5 d 3)" '200 100 CMS: INCRBY overflow  CMS: INCRBY underflow  3'
    eq 'cms.query m1 a b c d' "$(rc cms.query m1 a b c d)" '200 100 0 3'
    eq 'cms.info m1' "$(rc cms.info m1)" 'width 4 depth 2 count 303 cell_size 1'
    eq 'cms.initbydim m8 4 2 cell_size 8' "$(rc cms.initbydim m8 4 2 cell_size 8)" 'OK'
    eq 'cms.incrby m8 a 9223372036854775807' "$(rc cms.incrby m8 a 9223372036854775807)" '9223372036854775807'
    eq 'cms.incrby m8 a 1' "$(rc cms.incrby m8 a 1)" 'CMS: INCRBY overflow'
    echo "--- merges ---"
    eq 'cms.initbydim {t}a 4 2' "$(rc cms.initbydim {t}a 4 2)" 'OK'
    eq 'cms.initbydim {t}b 4 2' "$(rc cms.initbydim {t}b 4 2)" 'OK'
    eq 'cms.incrby {t}a i 3 j 4' "$(rc cms.incrby {t}a i 3 j 4)" '3 4'
    eq 'cms.incrby {t}b i 10' "$(rc cms.incrby {t}b i 10)" '10'
    eq 'cms.initbydim {t}d 4 2' "$(rc cms.initbydim {t}d 4 2)" 'OK'
    eq 'cms.merge {t}d 2 {t}a {t}b weights 2 3' "$(rc cms.merge {t}d 2 {t}a {t}b weights 2 3)" 'OK'
    eq 'cms.query {t}d i j' "$(rc cms.query {t}d i j)" '36 8'
    eq 'cms.info {t}d' "$(rc cms.info {t}d)" 'width 4 depth 2 count 44 cell_size 4'
    eq 'cms.merge {t}d 2 {t}d {t}a' "$(rc cms.merge {t}d 2 {t}d {t}a)" 'OK'
    eq 'cms.query {t}d i j' "$(rc cms.query {t}d i j)" '39 12'
    eq 'cms.merge {t}d 2 {t}a {t}b weights 2 -1' "$(rc cms.merge {t}d 2 {t}a {t}b weights 2 -1)" 'CMS: MERGE overflow'
    eq 'cms.merge {t}d 1 {t}a weights' "$(rc cms.merge {t}d 1 {t}a weights)" 'CMS: wrong number of keys/weights'
    eq 'cms.merge {t}d 0 {t}a' "$(rc cms.merge {t}d 0 {t}a)" 'CMS: Number of keys must be positive'
    eq 'cms.merge {t}nod 1 {t}a' "$(rc cms.merge {t}nod 1 {t}a)" 'CMS: key does not exist'
    echo "--- refusals ---"
    eq 'cms.initbydim q 0 5' "$(rc cms.initbydim q 0 5)" 'CMS: invalid width'
    eq 'cms.initbydim q 5 x' "$(rc cms.initbydim q 5 x)" 'CMS: invalid depth'
    eq 'cms.initbydim q 5 5 cell_size 3' "$(rc cms.initbydim q 5 5 cell_size 3)" 'CMS: CELL_SIZE must be 1, 2, 4 or 8'
    eq 'cms.initbydim q 5 5 foo 1' "$(rc cms.initbydim q 5 5 foo 1)" 'CMS: unknown argument'
    eq 'cms.initbydim q 5 5 cell_size' "$(rc cms.initbydim q 5 5 cell_size)" 'ERR wrong number of arguments for '"'"'cms.initbydim'"'"' command'
    eq 'cms.initbyprob q 1 0.5' "$(rc cms.initbyprob q 1 0.5)" 'CMS: invalid overestimation value'
    eq 'cms.initbyprob q 0.1 0' "$(rc cms.initbyprob q 0.1 0)" 'CMS: invalid prob value'
    eq 'cms.incrby nokey a 1' "$(rc cms.incrby nokey a 1)" 'CMS: key does not exist'
    eq 'cms.incrby m a 1.5' "$(rc cms.incrby m a 1.5)" 'CMS: Cannot parse number'
    eq 'cms.incrby m a -9223372036854775808' "$(rc cms.incrby m a -9223372036854775808)" 'CMS: invalid increment'
    eq 'set s v' "$(rc set s v)" 'OK'
    eq 'cms.initbydim s 5 5' "$(rc cms.initbydim s 5 5)" 'CMS: key already exists'
    eq 'cms.query s a' "$(rc cms.query s a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    echo "--- RESP3 ---"
    eq 'RESP3 cms.info m' "$(rc3 cms.info m)" 'width 10 depth 4 count 109 cell_size 4'
    eq 'RESP3 cms.query m a b' "$(rc3 cms.query m a b)" '4 5'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden

echo "=== DUMP and RESTORE ==="
CUR=$P
rc CMS.INITBYDIM keep 50 5 >/dev/null; for i in $(seq 1 20); do rc CMS.INCRBY keep "a$i" $i b 3 >/dev/null; done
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
eq "RESTORE brings the value back whole" "$(state keep2)" "$(state keep)"
eq "as its type" "$(rc TYPE keep2)" "CMSk-TYPE"

echo "=== a follower replays the leader ==="
"$BIN" create cache rcms_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rcms_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
rc CMS.INITBYPROB keep 0.01 0.01 CELL_SIZE 2 >/dev/null; rc CMS.INITBYDIM '{k}x' 200 7 CELL_SIZE 2 >/dev/null
for i in $(seq 1 20); do rc CMS.INCRBY keep "a$i" $i b 3 >/dev/null; rc CMS.INCRBY '{k}x' "a$i" 1 >/dev/null; done
rc CMS.INCRBY keep b 65535 c 4 >/dev/null
WANT=$(state keep)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(state keep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's value" "$GOT" "$WANT"


echo "=== a restart reads the values back ==="
CUR=$P
BEFORE=$(state keep)
CUR=$PS
rc CMS.INITBYDIM keep 50 5 >/dev/null; for i in $(seq 1 20); do rc CMS.INCRBY keep "a$i" $i b 3 >/dev/null; done
BEFORE_S=$(state keep)
"$BIN" stop rcms_c >/dev/null 2>&1; "$BIN" stop rcms_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rcms_c >/dev/null 2>&1; "$BIN" start rcms_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a value survives a restart" "$(state keep)" "$BEFORE"
CUR=$PS
eq "and on four shards" "$(state keep)" "$BEFORE_S"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
