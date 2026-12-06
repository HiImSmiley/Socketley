#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Moving replicas in a cluster of three nodes with Kafka's own tools and the stream's CLI: a partition's replicas
# raised from one to three and cut to two without its first leader (every acknowledged record readable after, the
# removed replica's directory gone, --verify done); a throttled reassignment listed while it runs and cancelled back
# to the old set; a node stopped hands its leaders over, `partitions --under-replicated` names what it held, and once
# it is back kafka-leader-election.sh (and `elect`) gives its partitions back to it as their preferred leader.
#
# What each part would catch:
#   * a reassignment that leaves the old set, loses records on the new replicas, or keeps a removed replica's files
#   * --verify reporting done before the new replicas are in sync, or never
#   * a cancel that keeps the replicas it was adding, or a running reassignment ListPartitionReassignments misses
#   * leaders left on a node that stops; an under-replicated partition not listed, or one listed once in sync
#   * a preferred election that does not move the leader back, or raises no epoch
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

echo "=== Integration: reassignment and leader election in a cluster of three ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-reassign-partitions.sh" ] && command -v java >/dev/null 2>&1 && command -v kcat >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME), java and kcat are required"; exit 0; }
daemon_isolate streamreassign
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1660))
PA=$B PB=$((B + 10)) PC=$((B + 20))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops-pencil-long\n' | "$BIN" stream passwd "$T/users" ops >/dev/null 2>&1
printf 'allow User:ops all topic:*\nallow User:ops all group:*\nallow User:ops all cluster\n' > "$T/acl"
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="ops" password="ops-pencil-long";\n' > "$T/ops.props"
KC=(-X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 -X sasl.username=ops -X sasl.password=ops-pencil-long)
for n in a b c; do
    cat > "$T/$n.nodes" <<EOF
self $n
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster the-reassign-secret-0123456789
EOF
    port=$PA; [ $n = b ] && port=$PB; [ $n = c ] && port=$PC
    "$BIN" create stream $n -p "$port" --users "$T/users" --acl "$T/acl" --nodes "$T/$n.nodes" --replicas 3 --dir "$T/$n" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
up() { for q in "$@"; do for _ in $(seq 1 150); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
up "$PA" "$PB" "$PC" $((PA + 5)) $((PB + 5)) $((PC + 5))
for _ in $(seq 1 100); do grep -q 'controller term [0-9]*: this node leads it' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
KT() { local tool=$1; shift; timeout 120 "$K/$tool" --bootstrap-server "127.0.0.1:$PA" --command-config "$T/ops.props" "$@" 2>&1; }
node_of() { case $1 in 0) echo a ;; 1000) echo b ;; 2000) echo c ;; esac; }
# "<leader> <replicas> <isr>" of <topic> partition <p>, as kafka-topics.sh describes it
desc() { KT kafka-topics.sh --describe --topic "$1" | awk -v p="$2" '$3 == "Partition:" && $4 == p {
    for (i = 1; i <= NF; i++) { if ($i == "Leader:") l = $(i+1); if ($i == "Replicas:") r = $(i+1); if ($i == "Isr:") s = $(i+1) }
    print l, r, s }'; }
wait_for() {  # <seconds> <command...>: until the command succeeds, or the seconds are past
    local until=$(( SECONDS + $1 )); shift
    while [ "$SECONDS" -lt "$until" ]; do "$@" && return 0; sleep 0.2; done; return 1
}
seq_ok() {  # <topic> <n> <port>: every record 1..n readable from the broker at <port>, once, in order
    timeout 30 kcat -C "${KC[@]}" -b "127.0.0.1:$3" -t "$1" -o beginning -e -q -f '%s\n' 2>/dev/null | cmp -s - <(seq 1 "$2")
}

out=$("$BIN" a nodes 2>&1)
[ "$(grep -cE '^(a|b|c)[[:space:]]' <<<"$out")" = 3 ] && ok || bad "\`nodes\` lists the three nodes" "$out"

# ─── RF 1 → 3 → 2 ──────────────────────────────────────────────────────────
KT kafka-topics.sh --create --topic r --partitions 1 --replication-factor 1 >/dev/null
seq 1 3000 | timeout 30 kcat -P "${KC[@]}" -b "127.0.0.1:$PA" -t r -X acks=all -X message.timeout.ms=10000 2>/dev/null
read -r L0 R0 _ <<<"$(desc r 0)"
[ "$R0" = "$L0" ] && ok || bad "a topic of one replica is made" "$(desc r 0)"
echo '{"version":1,"partitions":[{"topic":"r","partition":0,"replicas":[0,1000,2000]}]}' > "$T/r3.json"
out=$(KT kafka-reassign-partitions.sh --execute --reassignment-json-file "$T/r3.json")
grep -qi 'successfully started' <<<"$out" && ok || bad "a reassignment to three replicas is started" "$out"
done_r() { KT kafka-reassign-partitions.sh --verify --reassignment-json-file "$1" | grep -qiE 'is completed|completed successfully'; }
wait_for 60 done_r "$T/r3.json" && ok || bad "--verify says it is done" "$(KT kafka-reassign-partitions.sh --verify --reassignment-json-file "$T/r3.json")"
# --verify then clears the throttles, replica.alter.log.dirs.io.max.bytes.per.second among them.
out=$(KT kafka-reassign-partitions.sh --verify --reassignment-json-file "$T/r3.json")
grep -qi 'clearing broker-level throttles' <<<"$out" && ! grep -qiE 'error|exception' <<<"$out" && ok || bad "and clears the throttles without an error" "$out"
read -r L1 R1 I1 <<<"$(desc r 0)"
[ "$(tr , '\n' <<<"$R1" | sort -n | tr '\n' ' ')" = "0 1000 2000 " ] && [ "$(tr , '\n' <<<"$I1" | sort -n | tr '\n' ' ')" = "0 1000 2000 " ] && ok \
    || bad "the partition has three replicas, all in sync" "$(desc r 0)"
# Cut to the two that were not its first leader.
REST=$(tr , '\n' <<<"0,1000,2000" | grep -vx "$L0" | paste -sd,)
echo "{\"version\":1,\"partitions\":[{\"topic\":\"r\",\"partition\":0,\"replicas\":[$REST]}]}" > "$T/r2.json"
KT kafka-reassign-partitions.sh --execute --reassignment-json-file "$T/r2.json" >/dev/null
wait_for 60 done_r "$T/r2.json" && ok || bad "a reassignment to two other replicas is done" "$(desc r 0)"
read -r L2 R2 _ <<<"$(desc r 0)"
[ "$R2" = "$REST" ] && [ "$L2" != "$L0" ] && ok || bad "the first leader is no replica now, nor the leader" "before $L0; now $(desc r 0)"
gone=$(node_of "$L0")
wait_for 20 test ! -d "$T/$gone/r-0" && ok || bad "the removed replica's directory is gone from its node" "$(ls "$T/$gone")"
lport=$PA; [ "$(node_of "$L2")" = b ] && lport=$PB; [ "$(node_of "$L2")" = c ] && lport=$PC
seq_ok r 3000 "$lport" && ok || bad "every acknowledged record is read from the new leader" "$(timeout 30 kcat -C "${KC[@]}" -b 127.0.0.1:$lport -t r -o beginning -e -q 2>/dev/null | wc -l) of 3000"

# ─── a throttled reassignment, listed and cancelled ────────────────────────
KT kafka-topics.sh --create --topic slow --partitions 1 --replication-factor 1 >/dev/null
# All 40 MB in before the move, or a produce cut short by a slow disk leaves the throttle nothing to hold.
head -c 30000000 /dev/urandom | base64 -w 1000 | timeout 240 kcat -P "${KC[@]}" -b "127.0.0.1:$PA" -t slow -X acks=all -X message.timeout.ms=180000 2>/dev/null
ends=$(KT kafka-get-offsets.sh --topic slow | awk -F: '$1 == "slow" {print $3}')
[ "${ends:-0}" -ge 40000 ] && ok || bad "the 40 MB are in slow-0 before its move" "end offset ${ends:-none}"
read -r LS RS _ <<<"$(desc slow 0)"
echo '{"version":1,"partitions":[{"topic":"slow","partition":0,"replicas":[0,1000,2000]}]}' > "$T/s3.json"
out=$(KT kafka-reassign-partitions.sh --execute --reassignment-json-file "$T/s3.json" --throttle 200000)
grep -qi 'successfully started' <<<"$out" && ok || bad "a throttled reassignment (200 kB/s, 40 MB) is started" "$out"
sleep 2
out=$(KT kafka-reassign-partitions.sh --list)
grep -q 'slow-0' <<<"$out" && ok || bad "--list names it while it runs" "$out"
KT kafka-reassign-partitions.sh --verify --reassignment-json-file "$T/s3.json" | grep -qi 'still in progress' && ok \
    || bad "--verify says it is still in progress (the throttle holds it)" "$(desc slow 0)"
out=$(KT kafka-reassign-partitions.sh --cancel --reassignment-json-file "$T/s3.json")
grep -qi 'cancel' <<<"$out" && ok || bad "it is cancelled" "$out"
back() { read -r _ r _ <<<"$(desc slow 0)"; [ "$r" = "$RS" ]; }
wait_for 30 back && ok || bad "and the partition goes back to its one replica" "before $RS; now $(desc slow 0)"
[ -z "$(KT kafka-reassign-partitions.sh --list | grep 'slow-0')" ] && ok || bad "and is no longer listed" "$(KT kafka-reassign-partitions.sh --list)"

# ─── a node stops and comes back; the preferred leaders ────────────────────
KT kafka-topics.sh --create --topic e --partitions 6 --replication-factor 3 >/dev/null
seq 1 600 | timeout 30 kcat -P "${KC[@]}" -b "127.0.0.1:$PA" -t e -X acks=all -X message.timeout.ms=10000 2>/dev/null
pref() { KT kafka-topics.sh --describe --topic e | awk '$3 == "Partition:" { for (i = 1; i <= NF; i++) { if ($i == "Leader:") l = $(i+1); if ($i == "Replicas:") { split($(i+1), r, ","); p = r[1] } } print $4, l, p }'; }
on_b() { pref | awk '$3 == 1000' | wc -l; }
[ "$(on_b)" -ge 1 ] && ok || bad "node b is the preferred leader of some partitions of e" "$(pref)"
"$BIN" stop b >/dev/null 2>&1
moved() { [ "$(pref | awk '$3 == 1000 && $2 == 1000' | wc -l)" = 0 ]; }
wait_for 30 moved && ok || bad "b stopped, none of its partitions is led by it" "$(pref)"
# Each node names what it holds: a and c together hold every partition of e.
under6() { ur=$({ "$BIN" a partitions --under-replicated; "$BIN" c partitions --under-replicated; } 2>&1)
           [ "$(awk '$1 == "e" {print $2}' <<<"$ur" | sort -u | wc -l)" = 6 ]; }
wait_for 20 under6 && ok || bad "\`partitions --under-replicated\` at a and c names e's six" "$ur"
"$BIN" start b >/dev/null 2>&1; up "$PB"
insync() { [ "$(KT kafka-topics.sh --describe --topic e --under-replicated-partitions | grep -c 'Partition:')" = 0 ]; }
wait_for 60 insync && ok || bad "b back, every partition of e is in sync again" "$(KT kafka-topics.sh --describe --topic e)"
# __consumer_offsets too, before the election (an idle partition's follower rejoins within a minute).
allsync() { [ "$(KT kafka-topics.sh --describe --under-replicated-partitions | grep -c 'Partition:')" = 0 ]; }
wait_for 120 allsync || bad "every partition is in sync before the election" "$(KT kafka-topics.sh --describe --under-replicated-partitions | head -5)"
[ -z "$("$BIN" a partitions --under-replicated 2>&1 | grep '^e[[:space:]]')" ] && ok || bad "and \`--under-replicated\` names none" "$("$BIN" a partitions --under-replicated)"
out=$(KT kafka-leader-election.sh --election-type PREFERRED --all-topic-partitions)
line=$(grep -a 'Successfully completed leader election (PREFERRED) for partitions' <<<"$out")
names=${line#*for partitions }
[ -n "$line" ] && grep -qE '(^|, )e-[0-5](,|$)' <<<"$names" && ! LC_ALL=C grep -q '[^[:print:]]' <<<"$names" && ok \
    || bad "kafka-leader-election.sh PREFERRED elects, naming the partitions it moved" "$(LC_ALL=C tr -c '[:print:]\n' '?' <<<"$out" | head -c 400)"
pref_led() { [ "$(pref | awk '$2 != $3' | wc -l)" = 0 ]; }
wait_for 20 pref_led && ok || bad "and every partition of e is led by its preferred replica again" "$(pref)"
out=$("$BIN" a elect 2>&1)
grep -qiE 'nothing|no partition|every partition is led by its preferred replica' <<<"$out" && ok || bad "\`elect\` then has nothing to do" "$out"
n=$(timeout 30 kcat -C "${KC[@]}" -b "127.0.0.1:$PA" -t e -o beginning -e -q -f '%s\n' 2>/dev/null | sort -n | uniq | wc -l)
[ "$n" = 600 ] && ok || bad "every record of e is there after the stop, the start and the election" "$n of 600"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
