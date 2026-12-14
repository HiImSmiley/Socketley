#!/usr/bin/env bash
# Integration test: cuckoo filters (CF.*) as Redis 8.12's bf module answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE SLOTS.  An item lands in the bucket and slot it lands in there, kicks
#   the fingerprints it kicks there and grows a new table when it does, so
#   CF.SCANDUMP gives the reference's bytes; deletes compact as they do there.
#
#   THE SETTINGS.  cf-bucket-size, cf-initial-size, cf-expansion-factor,
#   cf-max-expansions and cf-max-iterations make and grow the filters CF.ADD
#   creates, and a follower is told them rather than trusting its own.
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

echo "=== Integration: CF.* as Redis 8 answers it ==="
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
daemon_isolate cacher8cuckoo
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rcf_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rcf_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- filters, kicks and growth ---"
    eq 'cf.reserve c 100' "$(rc cf.reserve c 100)" 'OK'
    eq 'cf.reserve c 100' "$(rc cf.reserve c 100)" 'ERR item exists'
    eq 'cf.info c' "$(rc cf.info c)" 'Size 184 Number of buckets 64 Number of filters 1 Number of items inserted 0 Number of items deleted 0 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'cf.debug c' "$(rc cf.debug c)" 'bktsize:2 buckets:64 items:0 deletes:0 filters:1 max_iterations:20 expansion:1'
    eq 'cf.add c a' "$(rc cf.add c a)" '1'
    eq 'cf.add c a' "$(rc cf.add c a)" '1'
    eq 'cf.addnx c a' "$(rc cf.addnx c a)" '0'
    eq 'cf.addnx c b' "$(rc cf.addnx c b)" '1'
    eq 'cf.mexists c a b z' "$(rc cf.mexists c a b z)" '1 1 0'
    eq 'cf.count c a' "$(rc cf.count c a)" '2'
    eq 'cf.del c a' "$(rc cf.del c a)" '1'
    eq 'cf.count c a' "$(rc cf.count c a)" '1'
    eq 'cf.del c zz' "$(rc cf.del c zz)" '0'
    eq 'type c' "$(rc type c)" 'MBbloomCF'
    eq 'object encoding c' "$(rc object encoding c)" 'raw'
    eq 'cf.reserve q 8 bucketsize 4' "$(rc cf.reserve q 8 bucketsize 4)" 'OK'
    eq 'cf.add q a' "$(rc cf.add q a)" '1'
    eq 'cf.add q a' "$(rc cf.add q a)" '1'
    eq 'cf.count q a' "$(rc cf.count q a)" '4'
    eq 'cf.reserve q4 4 bucketsize 1 expansion 3' "$(rc cf.reserve q4 4 bucketsize 1 expansion 3)" 'OK'
    eq 'cf.info q4' "$(rc cf.info q4)" 'Size 60 Number of buckets 4 Number of filters 1 Number of items inserted 0 Number of items deleted 0 Bucket size 1 Expansion rate 4 Max iterations 20'
    eq 'cf.reserve g 64 bucketsize 2 maxiterations 20 expansion 1' "$(rc cf.reserve g 64 bucketsize 2 maxiterations 20 expansion 1)" 'OK'
    eq 'cf.insert g items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29 k30 k31 k32 k33 k34 k35 k36 k37 k38 k39 k40 k41 k42 k43 k44 k45 k46 k47 k48 k49 k50 k51 k52 k53 k54 k55 k56 k57 k58 k59 k60 k61 k62 k63 k64 k65 k66 k67 k68 k69 k70 k71 k72 k73 k74 k75 k76 k77 k78 k79 k80 k81 k82 k83 k84 k85 k86 k87 k88 k89 k90 k91 k92 k93 k94 k95 k96 k97 k98 k99' "$(rc cf.insert g items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29 k30 k31 k32 k33 k34 k35 k36 k37 k38 k39 k40 k41 k42 k43 k44 k45 k46 k47 k48 k49 k50 k51 k52 k53 k54 k55 k56 k57 k58 k59 k60 k61 k62 k63 k64 k65 k66 k67 k68 k69 k70 k71 k72 k73 k74 k75 k76 k77 k78 k79 k80 k81 k82 k83 k84 k85 k86 k87 k88 k89 k90 k91 k92 k93 k94 k95 k96 k97 k98 k99)" '1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1'
    eq 'cf.info g' "$(rc cf.info g)" 'Size 200 Number of buckets 32 Number of filters 2 Number of items inserted 100 Number of items deleted 0 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'cf.mexists g k0 k50 k99 k100' "$(rc cf.mexists g k0 k50 k99 k100)" '1 1 1 0'
    eq 'cf.reserve f 20 bucketsize 2 maxiterations 3 expansion 0' "$(rc cf.reserve f 20 bucketsize 2 maxiterations 3 expansion 0)" 'OK'
    eq 'cf.insert f items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29' "$(rc cf.insert f items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29)" '1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 -1 1'
    eq 'cf.add f k40' "$(rc cf.add f k40)" 'Filter is full'
    eq 'cf.insertnx f items k0 k30' "$(rc cf.insertnx f items k0 k30)" '0 1'
    echo "--- deletes and compaction ---"
    eq 'cf.reserve d 8 bucketsize 2 expansion 1' "$(rc cf.reserve d 8 bucketsize 2 expansion 1)" 'OK'
    eq 'cf.insert d items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19' "$(rc cf.insert d items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19)" '1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1'
    eq 'cf.info d' "$(rc cf.info d)" 'Size 112 Number of buckets 4 Number of filters 3 Number of items inserted 20 Number of items deleted 0 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'cf.del d k3' "$(rc cf.del d k3)" '1'
    eq 'cf.del d k0' "$(rc cf.del d k0)" '1'
    eq 'cf.del d k5' "$(rc cf.del d k5)" '1'
    eq 'cf.info d' "$(rc cf.info d)" 'Size 112 Number of buckets 4 Number of filters 3 Number of items inserted 17 Number of items deleted 1 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'cf.compact d' "$(rc cf.compact d)" 'OK'
    eq 'cf.info d' "$(rc cf.info d)" 'Size 112 Number of buckets 4 Number of filters 3 Number of items inserted 17 Number of items deleted 0 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'cf.mexists d k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19' "$(rc cf.mexists d k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19)" '0 1 1 0 1 0 1 1 1 1 1 1 1 1 1 1 1 1 1 1'
    echo "--- refusals ---"
    eq 'cf.reserve c1 x' "$(rc cf.reserve c1 x)" 'Bad capacity'
    eq 'cf.reserve c1 3' "$(rc cf.reserve c1 3)" 'Capacity must be in the range [2 * BUCKETSIZE, 1073741824]'
    eq 'cf.reserve c2 10 bucketsize 0' "$(rc cf.reserve c2 10 bucketsize 0)" 'BUCKETSIZE: value must be in the range [1, 255]'
    eq 'cf.reserve c2 10 bucketsize 6' "$(rc cf.reserve c2 10 bucketsize 6)" 'Capacity must be in the range [2 * BUCKETSIZE, 1073741824]'
    eq 'cf.reserve c2 12 maxiterations 65536' "$(rc cf.reserve c2 12 maxiterations 65536)" 'MAXITERATIONS: value must be in the range [1, 65535]'
    eq 'cf.reserve c2 12 expansion x' "$(rc cf.reserve c2 12 expansion x)" 'Couldn'"'"'t parse EXPANSION'
    eq 'cf.reserve c2 12 foo' "$(rc cf.reserve c2 12 foo)" 'ERR wrong number of arguments for '"'"'cf.reserve'"'"' command'
    eq 'cf.insert ci capacity 3 items a' "$(rc cf.insert ci capacity 3 items a)" 'Capacity must be in the range [cf-bucket-size * 2, 1073741824]'
    eq 'cf.insert ci foo items a' "$(rc cf.insert ci foo items a)" 'Unknown argument received'
    eq 'cf.insert ci nocreate items a' "$(rc cf.insert ci nocreate items a)" 'ERR not found'
    eq 'cf.insert ci items' "$(rc cf.insert ci items)" 'ERR wrong number of arguments for '"'"'cf.insert'"'"' command'
    eq 'cf.del nokey a' "$(rc cf.del nokey a)" 'Not found'
    eq 'cf.compact nokey' "$(rc cf.compact nokey)" 'Cuckoo filter was not found'
    eq 'cf.info nokey' "$(rc cf.info nokey)" 'ERR not found'
    eq 'cf.exists nokey a' "$(rc cf.exists nokey a)" '0'
    eq 'set s v' "$(rc set s v)" 'OK'
    eq 'cf.add s a' "$(rc cf.add s a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'cf.count s a' "$(rc cf.count s a)" '0'
    eq 'cf.scandump nokey 0' "$(rc cf.scandump nokey 0)" 'ERR not found'
    eq 'cf.loadchunk nob 1 abc' "$(rc cf.loadchunk nob 1 abc)" 'Invalid header'
    eq 'cf.loadchunk nob 0 abc' "$(rc cf.loadchunk nob 0 abc)" 'Invalid position'
    echo "--- cf-max-expansions, checked once before a command's items ---"
    eq 'config set cf-max-expansions 2' "$(rc config set cf-max-expansions 2)" 'OK'
    eq 'cf.reserve mx 8 bucketsize 1 maxiterations 2 expansion 1' "$(rc cf.reserve mx 8 bucketsize 1 maxiterations 2 expansion 1)" 'OK'
    eq 'cf.insert mx items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29' "$(rc cf.insert mx items k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 k14 k15 k16 k17 k18 k19 k20 k21 k22 k23 k24 k25 k26 k27 k28 k29)" '1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1'
    eq 'cf.info mx' "$(rc cf.info mx)" 'Size 136 Number of buckets 8 Number of filters 4 Number of items inserted 30 Number of items deleted 0 Bucket size 1 Expansion rate 1 Max iterations 2'
    eq 'cf.add mx zz' "$(rc cf.add mx zz)" 'Maximum expansions reached'
    eq 'cf.insertnx mx items q1' "$(rc cf.insertnx mx items q1)" 'Maximum expansions reached'
    eq 'cf.reserve my 8 bucketsize 1 maxiterations 2 expansion 1' "$(rc cf.reserve my 8 bucketsize 1 maxiterations 2 expansion 1)" 'OK'
    eq 'cf.add my k0' "$(rc cf.add my k0)" '1'
    eq 'cf.add my k1' "$(rc cf.add my k1)" '1'
    eq 'cf.add my k2' "$(rc cf.add my k2)" '1'
    eq 'cf.add my k3' "$(rc cf.add my k3)" '1'
    eq 'cf.add my k4' "$(rc cf.add my k4)" '1'
    eq 'cf.add my k5' "$(rc cf.add my k5)" '1'
    eq 'cf.add my k6' "$(rc cf.add my k6)" '1'
    eq 'cf.add my k7' "$(rc cf.add my k7)" 'Maximum expansions reached'
    eq 'cf.add my k8' "$(rc cf.add my k8)" 'Maximum expansions reached'
    eq 'cf.info my' "$(rc cf.info my)" 'Size 88 Number of buckets 8 Number of filters 2 Number of items inserted 7 Number of items deleted 0 Bucket size 1 Expansion rate 1 Max iterations 2'
    eq 'config set cf-max-expansions 1' "$(rc config set cf-max-expansions 1)" 'OK'
    eq 'cf.add fresh a' "$(rc cf.add fresh a)" 'Maximum expansions reached'
    eq 'exists fresh' "$(rc exists fresh)" '1'
    eq 'config set cf-max-expansions 32' "$(rc config set cf-max-expansions 32)" 'OK'
    eq 'cf.loadchunk my -1 abc' "$(rc cf.loadchunk my -1 abc)" 'Couldn'"'"'t load chunk!'
    eq 'cf.loadchunk nob -1 abc' "$(rc cf.loadchunk nob -1 abc)" 'ERR not found'
    echo "--- RESP3 ---"
    eq 'RESP3 cf.info c' "$(rc3 cf.info c)" 'Size 184 Number of buckets 64 Number of filters 1 Number of items inserted 2 Number of items deleted 1 Bucket size 2 Expansion rate 1 Max iterations 20'
    eq 'RESP3 cf.mexists c a b' "$(rc3 cf.mexists c a b)" '(true) (true)'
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
import socket, sys
port, src, dst = int(sys.argv[1]), sys.argv[2].encode(), sys.argv[3].encode()
s = socket.create_connection(("127.0.0.1", port), timeout=10); buf = b""
def cmd(*parts):
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    return reply()
def reply():
    global buf
    while b"\r\n" not in buf: buf += s.recv(1 << 20)
    line, _, buf = buf.partition(b"\r\n")
    t = line[:1]
    if t == b"*": return [reply() for _ in range(int(line[1:]))]
    if t == b"$":
        n = int(line[1:])
        if n < 0: return None
        while len(buf) < n + 2: buf += s.recv(1 << 20)
        v, buf = buf[:n], buf[n + 2:]
        return v
    return line
def dump(key):
    out, it = [], 0
    while True:
        it, data = cmd(b"CF.SCANDUMP", key, str(it).encode())
        it = int(it[1:])
        if it == 0: return out
        out.append((it, data))
parts = dump(src)
for it, data in parts: cmd(b"CF.LOADCHUNK", dst, str(it).encode(), data)
again = dump(dst)
print("same" if [d for _, d in parts] == [d for _, d in again] and len(parts) > 1 else "differ %d %d" % (len(parts), len(again)))
PY
}

echo "=== SCANDUMP and LOADCHUNK ==="
CUR=$P
rc CF.RESERVE big 512 BUCKETSIZE 4 EXPANSION 2 >/dev/null
for i in $(seq 0 5); do rc CF.INSERT big ITEMS $(seq -f "x$i-%g" 1 500) >/dev/null; done
eq "a filter of several tables is dumped and loaded whole" "$(chunks "$P" big big2)" "same"
eq "the copy answers as the original" "$(rc CF.INFO big2)" "$(rc CF.INFO big)"
eq "and holds its items" "$(rc CF.MEXISTS big2 x0-1 x3-250 x5-500 nothere)" "$(rc CF.MEXISTS big x0-1 x3-250 x5-500 nothere)"
CUR=$PS
rc CF.RESERVE '{s}big' 64 >/dev/null
rc CF.INSERT '{s}big' ITEMS $(seq -f "y%g" 1 400) >/dev/null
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
eq "RESTORE brings the filter back whole" "$(rc CF.DEBUG big3)" "$(rc CF.DEBUG big)"
eq "as a cuckoo filter" "$(rc TYPE big3)" "MBbloomCF"

echo "=== a follower replays the leader ==="
"$BIN" create cache rcf_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rcf_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
# The leader's own settings make the filters ADD creates; the follower is told them, not left to its own.
rc CONFIG SET cf-bucket-size 1 cf-initial-size 16 cf-expansion-factor 2 cf-max-iterations 3 >/dev/null
rc CF.INSERT rep ITEMS $(seq -f "r%g" 1 80) >/dev/null
rc CF.ADD rep2 a >/dev/null
for i in $(seq 1 30); do rc CF.DEL rep "r$i" >/dev/null; done
WANT=$(rc CF.DEBUG rep; rc CF.DEBUG rep2; for it in 1 17 49; do rc CF.SCANDUMP rep $it | od -An -tx1 | tr -d ' \n'; done)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(rc CF.DEBUG rep; rc CF.DEBUG rep2; for it in 1 17 49; do rc CF.SCANDUMP rep $it | od -An -tx1 | tr -d ' \n'; done); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's filters" "$GOT" "$WANT"
case "$(rc CF.ADD rep zz)" in READONLY*) ok "a follower refuses a CF write" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc CF.ADD rep zz)" ;; esac

echo "=== a restart reads the filters back ==="
CUR=$P
BEFORE=$(rc CF.DEBUG big; rc CF.INFO big)
CUR=$PS
BEFORE_S=$(rc CF.DEBUG '{s}big')
"$BIN" stop rcf_c >/dev/null 2>&1; "$BIN" stop rcf_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rcf_c >/dev/null 2>&1; "$BIN" start rcf_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a filter survives a restart" "$(rc CF.DEBUG big; rc CF.INFO big)" "$BEFORE"
eq "with its items" "$(rc CF.MEXISTS big x0-1 x3-250 x5-500)" "1 1 1"
eq "and its chunks" "$(chunks "$P" big big4)" "same"
CUR=$PS
eq "a sharded cache's filter survives a restart" "$(rc CF.DEBUG '{s}big')" "$BEFORE_S"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
