#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window
# Integration test: a cache does not start on a journal that is damaged in its middle, and says where.
#
# A journal is read up to the first record that does not read. What follows was taken for the tail a crash tore and
# cut off at the next open -- also when whole records followed it, which a torn tail never has: a byte gone bad in the
# middle of the file took every acknowledged write behind it, silently. Now such a journal is damage: the runtime does
# not start on it, the file is left as it is, and the log names the file, the byte and the command that goes on
# without what follows. A tail with nothing whole after it is cut as before (test_cache_journal.sh).
#
#   refused    with a byte of a record in the middle of the journal changed, the cache does not come back
#   as it was  the journal is not cut, and the log names it and the byte
#   by hand    truncated at that byte as the log says, the cache starts with the writes before it
#   a hole     a whole block of zeros in the middle with whole records behind it, as a power cut leaves that kept a
#              later write and lost an earlier one, is no damage: the cache starts, the journal is cut at the hole,
#              and the log names the file, the byte and the records that went with the cut
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate cachejournaldamage
PORT=$((SL_PORT_BASE+1312))
WORK=$(mktemp -d)
KEYS=40

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
cleanup() { "$BIN" stop jd >/dev/null 2>&1; "$BIN" remove jd >/dev/null 2>&1; rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: a cache journal damaged in its middle ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_start "$BIN"
DUMP="$WORK/j.rdb"
wait_up() { local i; for i in $(seq 1 40); do redis-cli -p "$PORT" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.25; done; return 1; }
count_keys() { local i n=0; for i in $(seq 1 $KEYS); do [ "$(redis-cli -p "$PORT" GET "jk$i" 2>/dev/null)" = "jv$i" ] && n=$((n+1)); done; echo $n; }

"$BIN" create cache jd -p "$PORT" --resp --persistent "$DUMP" --persistent-interval 1s -s >/dev/null 2>&1
wait_up || { bad "setup" "the cache never answered PING"; exit 1; }
for i in $(seq 1 $KEYS); do redis-cli -p "$PORT" SET "jk$i" "jv$i" >/dev/null 2>&1; done
sleep 2   # past the interval, so the writes are in the file
SIZE=$(stat -c %s "$DUMP.journal")

# Every worker stopped, a byte in the middle of the journal changed, then the workers killed: the next start is the
# first to read the damage.
pids=$("$BIN" stats jd 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
for p in $pids; do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -STOP "$p" 2>/dev/null; done
python3 - "$DUMP.journal" <<'PY'
import sys
f = open(sys.argv[1], "r+b"); f.seek(0, 2); at = f.tell() // 2
f.seek(at); b = f.read(1); f.seek(at); f.write(bytes([b[0] ^ 0xff])); f.close()
PY
for p in $pids; do kill -9 "$p" 2>/dev/null; done
sleep 1
"$BIN" start jd >/dev/null 2>&1
if wait_up; then bad "the cache does not start on a damaged journal" "it answers PING, with $(count_keys) of $KEYS keys"; else ok "the cache does not start on a damaged journal"; fi
expect "the journal is left as it is" "$(stat -c %s "$DUMP.journal")" "$SIZE"
LINE=$(grep -o "$DUMP.journal is damaged at byte [0-9]*" "$SOCKETLEY_DLOG" | tail -1)
AT=${LINE##* }
if [ -n "$AT" ] && [ "$AT" -gt 44 ] && [ "$AT" -lt "$SIZE" ]; then ok "the log names the journal and the byte ($AT of $SIZE)"; else bad "the log names the journal and the byte" "'$LINE'"; fi
if grep -q "truncate -s $AT $DUMP.journal" "$SOCKETLEY_DLOG"; then ok "and the command that goes on without what follows"; else bad "and the command that goes on without what follows" "$(grep damaged "$SOCKETLEY_DLOG" | tail -1)"; fi

# By hand, as the log says.
truncate -s "${AT:-$SIZE}" "$DUMP.journal"
"$BIN" start jd >/dev/null 2>&1
if wait_up; then ok "truncated there, the cache starts"; else bad "truncated there, the cache starts" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
GOT=$(count_keys)
if [ "$GOT" -gt 0 ] && [ "$GOT" -lt "$KEYS" ]; then ok "with the writes before the damage ($GOT of $KEYS)"; else bad "with the writes before the damage" "$GOT of $KEYS"; fi

# ── a hole ──────────────────────────────────────────────────────────────────
# Enough writes for a journal of several blocks, then the third block of the file made zeros.
for i in $(seq 1 300); do redis-cli -p "$PORT" SET "hk$i" "$(printf 'v%.0s' $(seq 1 100))-$i" >/dev/null 2>&1; done
sleep 2
SIZE=$(stat -c %s "$DUMP.journal")
if [ "$SIZE" -gt 20000 ]; then ok "a journal of several blocks ($SIZE bytes)"; else bad "a journal of several blocks" "$SIZE bytes"; fi
pids=$("$BIN" stats jd 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
for p in $pids; do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -STOP "$p" 2>/dev/null; done
dd if=/dev/zero of="$DUMP.journal" bs=4096 seek=2 count=1 conv=notrunc 2>/dev/null
for p in $pids; do kill -9 "$p" 2>/dev/null; done
sleep 1
"$BIN" start jd >/dev/null 2>&1
if wait_up; then ok "the cache starts on a journal with a hole of zeros"; else bad "the cache starts on a journal with a hole of zeros" "$(grep -E 'damaged|zeros' "$SOCKETLEY_DLOG" | tail -1)"; fi
LINE=$(grep -o "$DUMP.journal holds a block of zeros with [0-9]* whole record(s) behind it.*cut at byte [0-9]*" "$SOCKETLEY_DLOG" | tail -1)
N=$(echo "$LINE" | sed -n 's/.*zeros with \([0-9]*\) whole.*/\1/p'); CUT=${LINE##* }
if [ -n "$N" ] && [ "$N" -gt 0 ] && [ -n "$CUT" ] && [ "$CUT" -gt 4096 ] && [ "$CUT" -le 8192 ]; then ok "the log names the journal, the byte ($CUT) and the records behind the hole ($N)"; else bad "the log names the journal, the byte and the records behind the hole" "'$LINE'"; fi
HAVE=0; for i in $(seq 1 300); do [ -n "$(redis-cli -p "$PORT" GET "hk$i" 2>/dev/null)" ] && HAVE=$((HAVE+1)); done
if [ "$HAVE" -gt 0 ] && [ "$HAVE" -lt 300 ]; then ok "with the writes before the hole ($HAVE of 300)"; else bad "with the writes before the hole" "$HAVE of 300"; fi
if [ -n "$(redis-cli -p "$PORT" GET hk300 2>/dev/null)" ]; then bad "and none from behind it" "hk300 is there"; else ok "and none from behind it"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
