#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A partition moved to a directory on another filesystem is copied there off the loop; while it is, the CLI's produce
# for it is held and answered as moving, nothing written, and sent again until the partition is placed. A FIFO in the
# partition's directory holds the copy for eight seconds, longer than the CLI waits for any one answer.
#
# What each part would catch:
#   * a produce held through the whole move past the CLI's five seconds: the CLI gives up, its lines after are lost
#   * a record of a batch (no --partition) refused while its partition is let go ("not open here")
#   * a batch sent again whole after one of its records was refused, so the others are there twice
#   * the daemon waiting on the held produce, so a command beside it is not answered in five seconds
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a produce while its partition is copied to another filesystem ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-reassign-partitions.sh" ] && command -v java >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME), java and python3 are required"; exit 0; }
daemon_isolate streamdirheld
T=$SOCKETLEY_TMPD
D2=$(mktemp -d /dev/shm/sl-dirheld-XXXXXX 2>/dev/null) || { echo "  SKIP: no /dev/shm"; exit 0; }
[ "$(stat -c %d "$T")" != "$(stat -c %d "$D2")" ] || { rm -rf "$D2"; echo "  SKIP: $T and /dev/shm are one filesystem"; exit 0; }
D1=$T/d1
FIFO=""
# A copy still held on the FIFO is let go first, so the worker stops.
trap '[ -n "$FIFO" ] && [ -p "$FIFO" ] && timeout 2 bash -c "exec 3>\"$FIFO\"" 2>/dev/null; daemon_stop; rm -rf "$D2"' EXIT
P=$((SL_PORT_BASE + 1625))
daemon_start "$BIN"
printf 'ops-pencil-long\n' | "$BIN" stream passwd "$T/users" ops >/dev/null 2>&1
printf 'allow User:ops all topic:*\nallow User:ops all group:*\nallow User:ops all cluster\n' > "$T/acl"
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="ops" password="ops-pencil-long";\n' > "$T/ops.props"
up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
"$BIN" create stream s -p "$P" --shards 1 --users "$T/users" --acl "$T/acl" --dir "$D1,$D2" -s >/dev/null 2>&1 \
    && ok || bad "a stream on a directory and one on /dev/shm is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up
KT() { local tool=$1; shift; timeout 90 "$K/$tool" --bootstrap-server "127.0.0.1:$P" --command-config "$T/ops.props" "$@" 2>&1; }
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1
if [ -d "$D1/t-0" ]; then FROM=$D1 TO=$D2; else FROM=$D2 TO=$D1; fi
[ -d "$FROM/t-0" ] && ok || bad "t-0 lies in one of the directories" "$(ls "$D1" "$D2" | tr '\n' ' ')"
seq -f 'before-%04g' 1 200 | "$BIN" s produce t > /dev/null 2>&1

# The copy opens each file of the partition in turn; the FIFO's open waits for the test to open it for writing.
FIFO=$FROM/t-0/zz-hold
mkfifo "$FIFO"
echo "{\"version\":1,\"partitions\":[{\"topic\":\"t\",\"partition\":0,\"replicas\":[0],\"log_dirs\":[\"$TO\"]}]}" > "$T/mv.json"
out=$(KT kafka-reassign-partitions.sh --execute --reassignment-json-file "$T/mv.json")
grep -qi 'successfully started' <<<"$out" && ok || bad "kafka-reassign-partitions.sh starts the move to the other filesystem" "$(tail -3 <<<"$out")"
for _ in $(seq 1 100); do [ -d "$TO/t-0-moving" ] && break; sleep 0.1; done
[ -d "$TO/t-0-moving" ] && ok || bad "the copy has begun and is held on the FIFO" "$(ls "$TO" | tr '\n' ' ')"

# A line a command (--partition), a batch (no --partition) and one value from the command line, all while it is held.
seq -f 'line-%04g' 1 50 > "$T/lines"
seq -f 'batch-%04g' 1 300 > "$T/batch"
"$BIN" s produce t --partition 0 < "$T/lines" > "$T/lines.out" 2>&1 & pl=$!
"$BIN" s produce t < "$T/batch" > "$T/batch.out" 2>&1 & pb=$!
"$BIN" s produce t --partition 0 single > "$T/single.out" 2>&1 & ps=$!
sleep 1
s0=$(date +%s%N); "$BIN" ls > "$T/ls.out" 2>&1; lsrc=$?; s1=$(date +%s%N)
[ "$lsrc" = 0 ] && [ $(((s1 - s0) / 1000000)) -lt 4000 ] && ok \
    || bad "the daemon answers ls while a produce waits on the move" "rc $lsrc in $(((s1 - s0) / 1000000)) ms: $(head -c 200 "$T/ls.out")"
sleep 7
[ -d "$TO/t-0-moving" ] && ! [ -d "$TO/t-0" ] && ok || bad "the copy is still held after eight seconds" "$(ls "$TO" | tr '\n' ' ')"
exec 3>"$FIFO"; exec 3>&-
wait $pl; rl=$?; wait $pb; rb=$?; wait $ps; rs=$?
FIFO=""
[ "$rl" = 0 ] && ok || bad "a produce of lines to the moving partition is held until it is placed, not given up" "rc $rl: $(head -c 300 "$T/lines.out")"
[ "$rb" = 0 ] && ok || bad "a batch produce to the moving partition is held until it is placed, not refused" "rc $rb: $(head -c 300 "$T/batch.out")"
[ "$rs" = 0 ] && ok || bad "a produce of one value to the moving partition is held until it is placed" "rc $rs: $(head -c 300 "$T/single.out")"
for _ in $(seq 1 100); do [ -d "$TO/t-0" ] && break; sleep 0.1; done
[ -d "$TO/t-0" ] && [ ! -d "$FROM/t-0" ] && ok || bad "t-0 lies in the other directory after the move" "$(ls "$FROM" | tr '\n' ' ') | $(ls "$TO" | tr '\n' ' ')"

"$BIN" s consume t --partition 0 --from earliest --count 100000 > "$T/got" 2>&1
seq -f 'before-%04g' 1 200 > "$T/want"
cmp -s <(head -200 "$T/got") "$T/want" && ok || bad "the records written before the move are there, in order" "$(head -200 "$T/got" | diff - "$T/want" | head -3)"
for f in lines:line batch:batch; do
    w=${f#*:}; f=${f%%:*}
    grep -x "$w-[0-9]*" "$T/got" > "$T/got.$f"
    cmp -s "$T/got.$f" "$T/$f" && ok || bad "every $f record is there once, in order" "$(wc -l < "$T/got.$f") of $(wc -l < "$T/$f"); $(diff "$T/got.$f" "$T/$f" | head -3)"
done
[ "$(grep -cx single "$T/got")" = 1 ] && ok || bad "the one value is there once" "$(grep -cx single "$T/got")"
[ "$(wc -l < "$T/got")" = 551 ] && ok || bad "nothing else and nothing twice: 551 records" "$(wc -l < "$T/got")"
"$BIN" stop s >/dev/null 2>&1

echo ""
echo "=== Results: $PASS/$((PASS + FAIL)) passed ==="
[ "$FAIL" -eq 0 ]
