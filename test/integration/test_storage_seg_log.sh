#!/usr/bin/env bash
# Integration test: small bodies are records of a segment log per bucket.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   buckets        1,000 buckets with one small object each grow the disk by a
#                  few blocks a bucket, not by a segment's size
#   compaction     deletes leave most of a log dead and it is compacted while
#                  readers read the rest, one of them so slowly that its record
#                  is still being sent when the compaction is done; every read
#                  is whole, nothing deleted comes back, also after a restart
#   overwrite      one key written over and over beside keys written once:
#                  every compaction begun frees something, the segments it
#                  empties and the descriptors of the files it replaced go
#   in-place       a record whose tags are written, or that is renamed, is a
#                  file of its own first; a small put over it is a record
#                  again, a large one a file; none of what they ended comes
#                  back after a start that read the files
#   deletes        deleted records stay deleted across clean and unclean starts
#   crash          the worker killed with SIGKILL in a burst of puts: every
#                  answered put reads back whole, every listed key is whole;
#                  then a torn tail of the log: still no key reads half, and
#                  a key whose record it dropped answers 404
#   wins           a file and a live record of one key after a start that read
#                  the files: the record reads and the file is removed; a file
#                  whose record over it a torn tail cut off is what reads
#   encryption     an AES256 body is a record and the log holds no plaintext
#   trash          a bucket emptied and deleted leaves the disk while the
#                  runtime runs, not at its next start
#   shards         keys of four shards read from every shard (the owner says
#                  where its record lies), and again under 2 and 1 shards
#   damage         what a test of object files checks of a changed file, of a
#                  record: a body the disk changed is found by the scrub, a
#                  changed header and a changed sealed body answer no object,
#                  a start without journals reads records whole with their
#                  metadata, and one whose journal names a log that is gone
#                  refuses to start, naming it
#
# SEG_PHASES (default all) runs only the named phases, by the words after "--" below; SEG_BUCKETS sets the 1,000.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
export BIN
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate stgseg

P1=$((SL_PORT_BASE+1654))
P2=$((SL_PORT_BASE+1655))
P3=$((SL_PORT_BASE+1656))
P4=$((SL_PORT_BASE+1658))
T="$SOCKETLEY_TMPD"
D1="$T/one"
D4="$T/four"
D5="$T/damage"
D6="$T/over4"
PASS=0; FAIL=0

cleanup() {
    for r in sg1 sg4 sg5 sgo; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.3
    for r in sg1 sg4 sg5 sgo; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

up() {   # port
    for _ in $(seq 1 150); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/")" = 200 ] && return 0
        sleep 0.1
    done
    return 1
}
pid_of() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^pid://p'; }
# A worker that is not the one named, answering.
fresh() {   # runtime port old-pid
    local p
    for _ in $(seq 1 200); do
        p=$(pid_of "$1")
        [ -n "$p" ] && [ "$p" != "$3" ] && [ -d "/proc/$p" ] && up "$2" && return 0
        sleep 0.1
    done
    return 1
}
run_lib() {   # runtime port args...
    local rt=$1 port=$2; shift 2
    local out rc p f
    out=$(SEG_RT=$rt SEG_PORT=$port python3 "$HERE/lib_storage_seg.py" "$@" 2>&1); rc=$?
    echo "$out" | grep -E '^  (PASS|FAIL)'
    p=$(echo "$out" | grep -c '^  PASS'); f=$(echo "$out" | grep -c '^  FAIL')
    PASS=$((PASS+p)); FAIL=$((FAIL+f))
    if [ "$rc" -ne 0 ]; then bad "$1" "exit $rc: $(echo "$out" | tail -3 | tr '\n' ' ')"; fi
}
restart() {   # runtime port: stopped and started again
    "$BIN" stop "$1" >/dev/null 2>&1 || bad "stop $1" "the stop failed"
    "$BIN" start "$1" >/dev/null 2>&1 || bad "start $1" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
    up "$2" || bad "up $1" "no answer after the start"
}
# The worker killed with SIGKILL and its replacement waited for.
want() { [ -z "${SEG_PHASES:-}" ] || [[ " $SEG_PHASES " == *" $1 "* ]]; }
crash() {   # runtime port
    local old
    old=$(pid_of "$1")
    kill -9 "$old" 2>/dev/null
    fresh "$1" "$2" "$old" || bad "restart $1" "no new worker after SIGKILL of $old"
}

echo "=== Integration: small bodies as records of a segment log ==="
for tool in curl python3 du; do
    command -v "$tool" >/dev/null 2>&1 || { echo "  FAIL: $tool is required"; exit 1; }
done

KEY="$T/master.key"
head -c 32 /dev/urandom > "$KEY"
chmod 600 "$KEY"
daemon_start "$BIN"
if ! "$BIN" create storage sg1 -p "$P1" --dir "$D1" --anonymous --sse-key-file "$KEY" -s >/dev/null 2>&1; then
    echo "  FAIL [create]: the runtime was not created"
    exit 1
fi
up "$P1" || { echo "  FAIL [up]: the runtime never answered"; exit 1; }

if want buckets; then
echo "-- buckets"
run_lib sg1 "$P1" buckets "$D1" "${SEG_BUCKETS:-1000}"
fi

if want compaction; then
echo "-- compaction"
run_lib sg1 "$P1" compact
restart sg1 "$P1"
run_lib sg1 "$P1" compacted
fi

if want overwrite; then
echo "-- overwrite"
run_lib sg1 "$P1" overwrite "$D1"
# Under four shards the key's owner commits what the others land, as many at once as they send.
if ! "$BIN" create storage sgo -p "$P4" --dir "$D6" --anonymous --shards 4 -s >/dev/null 2>&1; then
    bad "create sgo" "the runtime of four shards was not created"
else
    up "$P4" || bad "up sgo" "no answer"
    run_lib sgo "$P4" overwrite "$D6"
    "$BIN" stop sgo >/dev/null 2>&1
fi
fi

if want in-place; then
echo "-- in-place"
run_lib sg1 "$P1" change "$D1"
fi

if want deletes; then
echo "-- deletes"
run_lib sg1 "$P1" deletes put
restart sg1 "$P1"
run_lib sg1 "$P1" deletes "a clean start"
crash sg1 "$P1"
run_lib sg1 "$P1" deletes "a start after SIGKILL"
want in-place && run_lib sg1 "$P1" changed "a start after SIGKILL"
fi

if want crash; then
echo "-- crash"
curl -s -o /dev/null -X PUT "http://127.0.0.1:$P1/crash"
SEG_RT=sg1 SEG_PORT=$P1 python3 "$HERE/lib_storage_seg.py" burst "$T/acked" 4 &
LOAD=$!
for _ in $(seq 1 100); do
    [ "$("$BIN" stats sg1 2>/dev/null | sed -n 's/^seg_puts://p')" -gt 3000 ] 2>/dev/null && break
    sleep 0.05
done
crash sg1 "$P1"
wait "$LOAD"
run_lib sg1 "$P1" whole crash "$T/acked" "after SIGKILL mid-burst" "$T/listed"
# A tail torn by a power cut, which no answered put can be in, makes the start read the files and drop the batch.
"$BIN" stop sg1 >/dev/null 2>&1
LAST=$(ls -1 "$D1"/crash/seg/*/*.log 2>/dev/null | sort | tail -1)
if [ -n "$LAST" ] && [ "$(stat -c %s "$LAST")" -gt 300 ]; then
    truncate -s -150 "$LAST"
    rm -f "$D1"/.clean.*
    "$BIN" start sg1 >/dev/null 2>&1 || bad "start after a torn tail" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
    up "$P1" || bad "up after a torn tail" "no answer"
    run_lib sg1 "$P1" whole crash - "after a torn tail" "" "$T/listed"
else
    bad "torn tail" "no segment of the crash bucket: ${LAST:-none}"
    "$BIN" start sg1 >/dev/null 2>&1; up "$P1"
fi
fi

if want wins; then
echo "-- wins"
run_lib sg1 "$P1" beats "$D1" put
"$BIN" stop sg1 >/dev/null 2>&1
for k in both torn; do
    H=$(printf '%s' "$k" | sha256sum | cut -c1-64)
    mkdir -p "$D1/win/data/${H:0:2}"
    cp "$T/$k.file" "$D1/win/data/${H:0:2}/$H"
done
LAST=$(ls -1 "$D1"/win/seg/*/*.log 2>/dev/null | sort | tail -1)
[ -n "$LAST" ] && truncate -s -150 "$LAST" || bad "wins: torn" "no segment of the win bucket"
rm -f "$D1"/.clean.*
"$BIN" start sg1 >/dev/null 2>&1 || bad "start with both" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
up "$P1" || bad "up with both" "no answer"
run_lib sg1 "$P1" beats "$D1" read
fi

if want encryption; then
echo "-- encryption"
run_lib sg1 "$P1" sse "$D1"
fi

if want trash; then
echo "-- trash"
run_lib sg1 "$P1" trash "$D1"
fi

if want shards; then
echo "-- shards"
if ! "$BIN" create storage sg4 -p "$P2" --dir "$D4" --anonymous --shards 4 -s >/dev/null 2>&1; then
    bad "create sg4" "the runtime of four shards was not created"
else
    up "$P2" || bad "up sg4" "no answer"
    run_lib sg4 "$P2" spread put 2000
    for n in 2 1; do
        "$BIN" stop sg4 >/dev/null 2>&1
        "$BIN" edit sg4 --shards "$n" >/dev/null 2>&1 || bad "edit sg4" "--shards $n refused"
        "$BIN" start sg4 >/dev/null 2>&1 || bad "start sg4 under $n" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
        up "$P2" || bad "up sg4 under $n" "no answer"
        run_lib sg4 "$P2" spread "under $n shards" 2000
    done
fi
fi

if want damage; then
echo "-- damage"
if ! "$BIN" create storage sg5 -p "$P3" --dir "$D5" --anonymous --sse-key-file "$KEY" --scrub 1s -s >/dev/null 2>&1; then
    bad "create sg5" "the runtime with a scrub was not created"
else
    up "$P3" || bad "up sg5" "no answer"
    run_lib sg5 "$P3" damage "$D5" put
    "$BIN" stop sg5 >/dev/null 2>&1
    run_lib sg5 "$P3" damage "$D5" torn-header
    "$BIN" start sg5 >/dev/null 2>&1 || bad "start sg5" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
    up "$P3" || bad "up sg5" "no answer after the start"
    run_lib sg5 "$P3" damage "$D5" read
    "$BIN" stop sg5 >/dev/null 2>&1
    gone=$(find "$D5" \( -name 'index.*' -o -name '.clean.*' \) -print -delete | wc -l)
    [ "$gone" -gt 0 ] && ok "the journals are removed ($gone files)" || bad "journals removed" "none found under $D5"
    "$BIN" start sg5 >/dev/null 2>&1 || bad "start sg5 unjournaled" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
    up "$P3" || bad "up sg5 unjournaled" "no answer after the start"
    run_lib sg5 "$P3" damage "$D5" unjournaled
    # A clean stop writes a journal naming the records; the log it names is then taken away.
    "$BIN" stop sg5 >/dev/null 2>&1
    rm -rf "$D5/dmg/seg"
    "$BIN" start sg5 >/dev/null 2>&1
    told=0
    for _ in $(seq 1 100); do
        grep -q "its journal names records of .*dmg/seg/[^ ]*, which is missing" "$SOCKETLEY_DLOG" && { told=1; break; }
        sleep 0.1
    done
    [ "$told" = 1 ] && ok "a journal naming a log that is gone stops the start, naming the log" \
        || bad "a journal naming a log that is gone stops the start, naming the log" "$(tail -3 "$SOCKETLEY_DLOG" | tr '\n' ' ')"
    [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P3/dmg/meta")" = 200 ] \
        && bad "no record read from a log that is gone" "dmg/meta answered 200" \
        || ok "and no record is read from a log that is gone"
fi
fi

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || { echo "  FAILED"; exit 1; }
echo "  PASSED"
exit 0
