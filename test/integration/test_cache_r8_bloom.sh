#!/usr/bin/env bash
# Integration test: Bloom filters (BF.*) as Redis 8.12's bf module answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE SIZES AND THE GROWTH.  A filter's layers are sized, probed and added
#   as the reference sizes, probes and adds them, so BF.DEBUG and BF.INFO give
#   the same bytes, bits, hashes and ratios, and SCANDUMP the same bits.
#
#   THE SETTINGS.  bf-error-rate, bf-initial-size and bf-expansion-factor make
#   the filters BF.ADD creates, and a follower is told them rather than
#   trusting its own.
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

echo "=== Integration: BF.* as Redis 8 answers it ==="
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
daemon_isolate cacher8bloom
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rbf_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rbf_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- filters, their sizes and their growth ---"
    eq 'bf.reserve b 0.01 100' "$(rc bf.reserve b 0.01 100)" 'OK'
    eq 'bf.reserve b 0.01 100' "$(rc bf.reserve b 0.01 100)" 'ERR item exists'
    eq 'bf.info b' "$(rc bf.info b)" 'Capacity 100 Size 240 Number of filters 1 Number of items inserted 0 Expansion rate 2'
    eq 'bf.debug b' "$(rc bf.debug b)" 'size:0 bytes:144 bits:1152 hashes:8 hashwidth:64 capacity:100 size:0 ratio:0.005'
    eq 'bf.add b a' "$(rc bf.add b a)" '1'
    eq 'bf.add b a' "$(rc bf.add b a)" '0'
    eq 'bf.madd b a b c' "$(rc bf.madd b a b c)" '0 1 1'
    eq 'bf.mexists b a b c d' "$(rc bf.mexists b a b c d)" '1 1 1 0'
    eq 'bf.exists b z' "$(rc bf.exists b z)" '0'
    eq 'bf.card b' "$(rc bf.card b)" '3'
    eq 'bf.info b items' "$(rc bf.info b items)" '3'
    eq 'bf.info b expansion' "$(rc bf.info b expansion)" '2'
    eq 'bf.info b bogus' "$(rc bf.info b bogus)" 'Invalid information value'
    eq 'type b' "$(rc type b)" 'MBbloom--'
    eq 'object encoding b' "$(rc object encoding b)" 'raw'
    eq 'bf.reserve g 0.1 10 expansion 3' "$(rc bf.reserve g 0.1 10 expansion 3)" 'OK'
    eq 'bf.madd g a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 a20 a21 a22 a23 a24 a25 a26 a27 a28 a29 a30 a31 a32 a33 a34 a35 a36 a37 a38 a39' "$(rc bf.madd g a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 a20 a21 a22 a23 a24 a25 a26 a27 a28 a29 a30 a31 a32 a33 a34 a35 a36 a37 a38 a39)" '1 1 1 1 1 1 1 1 1 1 1 1 1 1 0 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 0 1 1 1 1 1 1 1'
    eq 'bf.info g' "$(rc bf.info g)" 'Capacity 40 Size 200 Number of filters 2 Number of items inserted 38 Expansion rate 3'
    eq 'bf.debug g' "$(rc bf.debug g)" 'size:38 bytes:8 bits:64 hashes:5 hashwidth:64 capacity:10 size:10 ratio:0.05 bytes:32 bits:256 hashes:6 hashwidth:64 capacity:30 size:28 ratio:0.025'
    eq 'bf.reserve n 0.01 3 nonscaling' "$(rc bf.reserve n 0.01 3 nonscaling)" 'OK'
    eq 'bf.madd n x y z w v' "$(rc bf.madd n x y z w v)" '1 1 1 ERR non scaling filter is full'
    eq 'bf.info n' "$(rc bf.info n)" 'Capacity 3 Size 104 Number of filters 1 Number of items inserted 3 Expansion rate'
    eq 'bf.insert j capacity 5 error 0.2 expansion 4 items a b c d e f g' "$(rc bf.insert j capacity 5 error 0.2 expansion 4 items a b c d e f g)" '1 1 1 1 1 1 1'
    eq 'bf.debug j' "$(rc bf.debug j)" 'size:7 bytes:8 bits:64 hashes:4 hashwidth:64 capacity:5 size:5 ratio:0.1 bytes:16 bits:128 hashes:5 hashwidth:64 capacity:20 size:2 ratio:0.05'
    eq 'bf.insert m expansion 0 items a' "$(rc bf.insert m expansion 0 items a)" '1'
    eq 'bf.info m' "$(rc bf.info m)" 'Capacity 100 Size 216 Number of filters 1 Number of items inserted 1 Expansion rate'
    eq 'bf.reserve tiny 0.000000001 1' "$(rc bf.reserve tiny 0.000000001 1)" 'OK'
    eq 'bf.debug tiny' "$(rc bf.debug tiny)" 'size:0 bytes:8 bits:64 hashes:31 hashwidth:64 capacity:1 size:0 ratio:5e-10'
    echo "--- refusals ---"
    eq 'bf.reserve r x 100' "$(rc bf.reserve r x 100)" 'ERR bad error rate'
    eq 'bf.reserve r 0 100' "$(rc bf.reserve r 0 100)" 'ERR error rate must be in the range (0.000000, 1.000000)'
    eq 'bf.reserve r 0.01 0' "$(rc bf.reserve r 0.01 0)" 'ERR capacity must be in the range [1, 1073741824]'
    eq 'bf.reserve r 0.01 100 expansion' "$(rc bf.reserve r 0.01 100 expansion)" 'ERR no expansion'
    eq 'bf.reserve r 0.01 100 expansion 32769' "$(rc bf.reserve r 0.01 100 expansion 32769)" 'ERR expansion must be in the range [0, 32768]'
    eq 'bf.reserve r 0.01 100 expansion 3 nonscaling' "$(rc bf.reserve r 0.01 100 expansion 3 nonscaling)" 'Nonscaling filters cannot expand'
    eq 'bf.reserve r 0.01 100 expansion 2 expansion 3' "$(rc bf.reserve r 0.01 100 expansion 2 expansion 3)" 'ERR wrong number of arguments for '"'"'bf.reserve'"'"' command'
    eq 'bf.insert x capacity 0 items a' "$(rc bf.insert x capacity 0 items a)" 'Bad capacity'
    eq 'bf.insert x error 1 items a' "$(rc bf.insert x error 1 items a)" 'Bad error rate'
    eq 'bf.insert x expansion -1 items a' "$(rc bf.insert x expansion -1 items a)" 'Bad expansion'
    eq 'bf.insert x foo items a' "$(rc bf.insert x foo items a)" 'Unknown argument received'
    eq 'bf.insert x items' "$(rc bf.insert x items)" 'ERR wrong number of arguments for '"'"'bf.insert'"'"' command'
    eq 'bf.insert nokey nocreate items a' "$(rc bf.insert nokey nocreate items a)" 'ERR not found'
    eq 'bf.info nokey' "$(rc bf.info nokey)" 'ERR not found'
    eq 'bf.card nokey' "$(rc bf.card nokey)" '0'
    eq 'set s v' "$(rc set s v)" 'OK'
    eq 'bf.add s a' "$(rc bf.add s a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'bf.exists s a' "$(rc bf.exists s a)" '0'
    eq 'bf.scandump s 0' "$(rc bf.scandump s 0)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'bf.scandump nokey 0' "$(rc bf.scandump nokey 0)" 'ERR not found'
    eq 'bf.loadchunk nob 2 abc' "$(rc bf.loadchunk nob 2 abc)" 'ERR not found'
    eq 'bf.loadchunk nob 1 abc' "$(rc bf.loadchunk nob 1 abc)" 'ERR received bad data'
    echo "--- RESP3 ---"
    eq 'RESP3 bf.info b' "$(rc3 bf.info b)" 'Capacity 100 Size 240 Number of filters 1 Number of items inserted 3 Expansion rate 2'
    eq 'RESP3 bf.info n' "$(rc3 bf.info n)" 'Capacity 3 Size 104 Number of filters 1 Number of items inserted 3 Expansion rate'
    eq 'RESP3 bf.mexists b a z' "$(rc3 bf.mexists b a z)" '(true) (false)'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden

# SCANDUMP's chunks loaded with LOADCHUNK into another key make the same filter, byte for byte.
chunks() {
    python3 - "$1" "$2" "$3" <<'PY'
import socket, sys, hashlib
port, src, dst = int(sys.argv[1]), sys.argv[2].encode(), sys.argv[3].encode()
s = socket.create_connection(("127.0.0.1", port), timeout=10); buf = b""
def cmd(*parts):
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    return reply()
def more():
    d = s.recv(1 << 20)
    if not d: sys.exit("the cache closed the connection")
    return d
def reply():
    global buf
    while b"\r\n" not in buf: buf += more()
    line, _, buf = buf.partition(b"\r\n")
    t = line[:1]
    if t == b"*": return [reply() for _ in range(int(line[1:]))]
    if t == b"$":
        n = int(line[1:])
        if n < 0: return None
        while len(buf) < n + 2: buf += more()
        v, buf = buf[:n], buf[n + 2:]
        return v
    return line
def dump(key):
    out, it = [], 0
    while True:
        it, data = cmd(b"BF.SCANDUMP", key, str(it).encode())
        it = int(it[1:])
        if it == 0: return out
        out.append((it, data))
parts = dump(src)
for it, data in parts: cmd(b"BF.LOADCHUNK", dst, str(it).encode(), data)
again = dump(dst)
print("same" if [d for _, d in parts] == [d for _, d in again] and len(parts) > 1 else "differ %d %d" % (len(parts), len(again)))
PY
}

echo "=== SCANDUMP and LOADCHUNK ==="
CUR=$P
rc BF.RESERVE big 0.001 2000 EXPANSION 2 >/dev/null
for i in $(seq 0 9); do rc BF.MADD big $(seq -f "x$i-%g" 1 700) >/dev/null; done
eq "a filter of several layers is dumped and loaded whole" "$(chunks "$P" big big2)" "same"
eq "the copy answers as the original" "$(rc BF.DEBUG big2)" "$(rc BF.DEBUG big)"
eq "and holds its items" "$(rc BF.MEXISTS big2 x0-1 x5-350 x9-700 nothere)" "$(rc BF.MEXISTS big x0-1 x5-350 x9-700 nothere)"
CUR=$PS
rc BF.RESERVE '{s}big' 0.01 300 >/dev/null
rc BF.MADD '{s}big' $(seq -f "y%g" 1 900) >/dev/null
eq "and on four shards" "$(chunks "$PS" '{s}big' '{s}big2')" "same"

echo "=== DUMP and RESTORE ==="
CUR=$P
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
dumped = cmd(b"DUMP", b"big")
if dumped is not None: cmd(b"RESTORE", b"big3", b"0", dumped)
PY
eq "RESTORE brings the filter back whole" "$(rc BF.DEBUG big3)" "$(rc BF.DEBUG big)"
eq "as a Bloom filter" "$(rc TYPE big3)" "MBbloom--"

echo "=== a follower replays the leader ==="
"$BIN" create cache rbf_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rbf_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
# The leader's own settings make the filters ADD creates; the follower is told them, not left to its own.
rc CONFIG SET bf-error-rate 0.05 bf-initial-size 7 bf-expansion-factor 3 >/dev/null
rc BF.MADD rep $(seq -f "r%g" 1 60) >/dev/null
rc BF.INSERT rep2 NONSCALING CAPACITY 5 ITEMS a b c d e f >/dev/null
rc BF.RESERVE rep3 0.2 10 >/dev/null
rc BF.LOADCHUNK rep3 5 abc >/dev/null
WANT=$(rc BF.DEBUG rep; rc BF.DEBUG rep2; rc BF.SCANDUMP rep3 1 | od -An -tx1 | tr -d ' \n')
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(rc BF.DEBUG rep; rc BF.DEBUG rep2; rc BF.SCANDUMP rep3 1 | od -An -tx1 | tr -d ' \n'); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's filters" "$GOT" "$WANT"
case "$(rc BF.ADD rep zz)" in READONLY*) ok "a follower refuses a BF write" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc BF.ADD rep zz)" ;; esac

echo "=== a restart reads the filters back ==="
CUR=$P
BEFORE=$(rc BF.DEBUG big; rc BF.INFO big)
CUR=$PS
BEFORE_S=$(rc BF.DEBUG '{s}big')
"$BIN" stop rbf_c >/dev/null 2>&1; "$BIN" stop rbf_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rbf_c >/dev/null 2>&1; "$BIN" start rbf_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a filter survives a restart" "$(rc BF.DEBUG big; rc BF.INFO big)" "$BEFORE"
eq "with its items" "$(rc BF.MEXISTS big x0-1 x5-350 x9-700)" "1 1 1"
eq "and its chunks" "$(chunks "$P" big big4)" "same"
CUR=$PS
eq "a sharded cache's filter survives a restart" "$(rc BF.DEBUG '{s}big')" "$BEFORE_S"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
