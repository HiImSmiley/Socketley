#!/usr/bin/env bash
# Integration test: top-k sketches (TOPK.*) as Redis 8.12's bf module answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE HEAP.  The buckets decay and the heap admits and expels items as the
#   reference's do; with decay 1 (or no contention) the answers are certain,
#   and with chance in play a follower still draws what its leader drew.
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

echo "=== Integration: TOPK.* as Redis 8 answers it ==="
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
daemon_isolate cacher8topk
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rtk_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rtk_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The whole of a value as its commands read it, to compare two copies.
state() { rc TOPK.INFO "$1"; rc TOPK.LIST "$1" WITHCOUNT; rc TOPK.COUNT "$1" x1 x2 x3 x16 y60; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- the heavy hitters ---"
    eq 'topk.reserve t 3 50 5 1' "$(rc topk.reserve t 3 50 5 1)" 'OK'
    eq 'topk.info t' "$(rc topk.info t)" 'k 3 width 50 depth 5 decay 1'
    eq 'type t' "$(rc type t)" 'TopK-TYPE'
    eq 'object encoding t' "$(rc object encoding t)" 'raw'
    eq 'topk.add t a b c a a d' "$(rc topk.add t a b c a a d)" '     c'
    eq 'topk.list t' "$(rc topk.list t)" 'a b d'
    eq 'topk.list t withcount' "$(rc topk.list t withcount)" 'a 3 b 1 d 1'
    eq 'topk.query t a b c d e' "$(rc topk.query t a b c d e)" '1 1 0 1 0'
    eq 'topk.count t a b c d e' "$(rc topk.count t a b c d e)" '3 1 1 1 0'
    eq 'topk.incrby t e 10 a 1' "$(rc topk.incrby t e 10 a 1)" 'b'
    eq 'topk.list t withcount' "$(rc topk.list t withcount)" 'e 10 a 4 d 1'
    eq 'topk.add t b b b b b b b b b b b b' "$(rc topk.add t b b b b b b b b b b b b)" 'd'
    eq 'topk.list t withcount' "$(rc topk.list t withcount)" 'b 13 e 10 a 4'
    eq 'topk.incrby t a 5 b -1 c 2' "$(rc topk.incrby t a 5 b -1 c 2)" ' TopK: increment must be an integer greater or equal to 0                            and smaller or equal to 100,000'
    eq 'topk.reserve n 3 4 3 1' "$(rc topk.reserve n 3 4 3 1)" 'OK'
    eq 'topk.add n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x0 x0 x1 x2 x0 x3 x3 x3 x3 x9 x9 x9 x9 x9 x9' "$(rc topk.add n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x0 x0 x1 x2 x0 x3 x3 x3 x3 x9 x9 x9 x9 x9 x9)" '   x0 x2 x3 x4 x5 x6 x7 x8   x9  x1    x2'
    eq 'topk.list n withcount' "$(rc topk.list n withcount)" 'x9 7 x0 4 x3 4'
    eq 'topk.count n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9' "$(rc topk.count n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9)" '4 1 1 4 0 0 0 0 1 7'
    eq 'topk.query n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9' "$(rc topk.query n x0 x1 x2 x3 x4 x5 x6 x7 x8 x9)" '1 0 0 1 0 0 0 0 0 1'
    eq 'topk.incrby n y1 7 y2 3 x0 2 y3 1' "$(rc topk.incrby n y1 7 y2 3 x0 2 y3 1)" 'x0  x3'
    eq 'topk.list n withcount' "$(rc topk.list n withcount)" 'x9 7 y1 7 x0 6'
    eq 'topk.reserve w 2' "$(rc topk.reserve w 2)" 'OK'
    eq 'topk.info w' "$(rc topk.info w)" 'k 2 width 8 depth 7 decay 0.9'
    echo "--- refusals ---"
    eq 'set s v' "$(rc set s v)" 'OK'
    eq 'topk.reserve s 2' "$(rc topk.reserve s 2)" 'TopK: key already exists'
    eq 'topk.reserve t2 0' "$(rc topk.reserve t2 0)" 'TopK: invalid k'
    eq 'topk.reserve t2 5 0 7 0.9' "$(rc topk.reserve t2 5 0 7 0.9)" 'TopK: invalid width'
    eq 'topk.reserve t2 5 8 x 0.9' "$(rc topk.reserve t2 5 8 x 0.9)" 'TopK: invalid depth'
    eq 'topk.reserve t2 5 8 7 1.1' "$(rc topk.reserve t2 5 8 7 1.1)" 'TopK: invalid decay value. must be '"'"'<= 1'"'"' & '"'"'> 0'"'"''
    eq 'topk.reserve t2 5 8' "$(rc topk.reserve t2 5 8)" 'ERR wrong number of arguments for '"'"'topk.reserve'"'"' command'
    eq 'topk.add nokey a' "$(rc topk.add nokey a)" 'TopK: key does not exist'
    eq 'topk.list s' "$(rc topk.list s)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'topk.list t foo' "$(rc topk.list t foo)" 'WITHCOUNT keyword expected'
    eq 'topk.list t withcount x' "$(rc topk.list t withcount x)" 'ERR wrong number of arguments for '"'"'topk.list'"'"' command'
    eq 'topk.incrby t a x' "$(rc topk.incrby t a x)" 'TopK: increment must be an integer greater or equal to 0                            and smaller or equal to 100,000'
    echo "--- RESP3 ---"
    eq 'RESP3 topk.info w' "$(rc3 topk.info w)" 'k 2 width 8 depth 7 decay 0.9'
    eq 'RESP3 topk.list t withcount' "$(rc3 topk.list t withcount)" 'b 13 e 10 a 9'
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
rc TOPK.RESERVE keep 5 8 4 0.9 >/dev/null; for i in $(seq 1 30); do rc TOPK.ADD keep $(seq -f "x%g" 1 $((i % 12 + 1))) >/dev/null; done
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
eq "as its type" "$(rc TYPE keep2)" "TopK-TYPE"

echo "=== a follower replays the leader ==="
"$BIN" create cache rtk_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rtk_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
# Decay 0.9 in a narrow sketch: collisions decay by chance, and the follower must draw what the leader drew.
rc TOPK.RESERVE keep 5 8 4 0.9 >/dev/null
for i in $(seq 1 60); do rc TOPK.ADD keep $(seq -f "x%g" 1 $((i % 17 + 1))) >/dev/null; rc TOPK.INCRBY keep "y$i" $((i * 3)) >/dev/null; done
WANT=$(state keep)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(state keep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's value" "$GOT" "$WANT"


echo "=== a restart reads the values back ==="
CUR=$P
BEFORE=$(state keep)
CUR=$PS
rc TOPK.RESERVE keep 5 8 4 0.9 >/dev/null; for i in $(seq 1 30); do rc TOPK.ADD keep $(seq -f "x%g" 1 $((i % 12 + 1))) >/dev/null; done
BEFORE_S=$(state keep)
"$BIN" stop rtk_c >/dev/null 2>&1; "$BIN" stop rtk_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rtk_c >/dev/null 2>&1; "$BIN" start rtk_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a value survives a restart" "$(state keep)" "$BEFORE"
CUR=$PS
eq "and on four shards" "$(state keep)" "$BEFORE_S"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
