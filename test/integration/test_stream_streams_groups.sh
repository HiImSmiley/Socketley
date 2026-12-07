#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Kafka Streams on group.protocol=streams (P4, KIP-1071): WordCountDemo runs against a stream, the coordinator takes
# its topology, makes its changelog and repartition topics and assigns its tasks; two instances split the tasks and
# one carries on alone when the other leaves; kafka-streams-groups.sh describes the group.
#
# What each part would catch:
#   * StreamsGroupHeartbeat not served, or streams.version not finalized (the application fails to start)
#   * internal topics not made, or with another number of partitions than the tasks need
#   * a task given to two members at once, or to none once a member left
#   * counts wrong or missing in the output topic
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: Kafka Streams on the streams protocol ==="
[ -x "$KAFKA_HOME/bin/kafka-streams-groups.sh" ] && command -v java >/dev/null 2>&1 \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamsgroups
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1740))
trap 'kill $W1 $W2 2>/dev/null; daemon_stop' EXIT
W1=""; W2=""
daemon_start "$BIN"
"$BIN" create stream ks -p "$P" --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
B=127.0.0.1:$P
"$BIN" ks topic create streams-plaintext-input --partitions 4 >/dev/null 2>&1
"$BIN" ks topic create streams-wordcount-output --partitions 4 >/dev/null 2>&1
props() {
    cat > "$T/$1.properties" <<EOF
bootstrap.servers=$B
application.id=wc
group.protocol=streams
state.dir=$T/state-$1
EOF
}
props one; props two
printf 'all streams lead to kafka\nhello kafka streams\njoin kafka summit\n' | \
    "$KAFKA_HOME/bin/kafka-console-producer.sh" --bootstrap-server "$B" --topic streams-plaintext-input >/dev/null 2>&1
"$KAFKA_HOME/bin/kafka-run-class.sh" org.apache.kafka.streams.examples.wordcount.WordCountDemo "$T/one.properties" \
    > "$T/one.log" 2>&1 &
W1=$!
"$KAFKA_HOME/bin/kafka-run-class.sh" org.apache.kafka.streams.examples.wordcount.WordCountDemo "$T/two.properties" \
    > "$T/two.log" 2>&1 &
W2=$!
members() { "$KAFKA_HOME/bin/kafka-streams-groups.sh" --bootstrap-server "$B" --describe --group wc --members 2>/dev/null; }
for _ in $(seq 1 60); do [ "$(members | grep -c 'ACTIVE\|0-\|1-')" -ge 2 ] && break; sleep 1; done
out=$(members)
n=$(grep -cE '^wc ' <<<"$out")
[ "$n" -ge 2 ] && ok || bad "two members in the group" "$out"
# Made when the coordinator takes the topology, which under load comes after the members are seen.
made() { grep -q 'wc-KSTREAM-AGGREGATE-STATE-STORE-0000000003-changelog' <<<"$topics" &&
         grep -q 'wc-KSTREAM-AGGREGATE-STATE-STORE-0000000003-repartition' <<<"$topics"; }
for _ in $(seq 1 30); do topics=$("$BIN" ks topics 2>&1); made && break; sleep 1; done
made && ok || bad "the changelog and repartition topics are made" "$topics"
# The output topic's records, every partition read to its end over Fetch: a console consumer of its own group, cut off
# at 25 s or after 12 s without a record, gave an incomplete read when its JVM or its join was slow (red with kafka 4
# in the topic).
counts() {
    timeout 25 python3 - "$P" "$HERE" <<'PY'
import struct, sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
for p in range(4):
    off = 0
    while True:
        _, part = k.fetch(c, "streams-wordcount-output", p, off)
        recs = [(o, key, v) for b in k.read_batches(part[4]) for o, key, v, _ in b[2]]
        if not recs:
            break
        for o, key, v in recs:
            if key is not None and v is not None and len(v) == 8:
                print("%s\t%d" % (key.decode(), struct.unpack(">q", v)[0]))
        off = recs[-1][0] + 1
PY
}
# The counts come out at the instances' commits (commit.interval.ms, 30 s by default), so they are read until they hold.
for _ in $(seq 1 30); do out=$(counts); grep -qP '^kafka\t3$' <<<"$out" && break; sleep 2; done
grep -qP '^kafka\t3$' <<<"$out" && ok || bad "kafka counted three times" "$out"
kill $W1 2>/dev/null; wait $W1 2>/dev/null; W1=""
printf 'kafka again\n' | "$KAFKA_HOME/bin/kafka-console-producer.sh" --bootstrap-server "$B" --topic streams-plaintext-input >/dev/null 2>&1
for _ in $(seq 1 60); do counts | grep -qP '^kafka\t4$' && break; sleep 2; done
counts | grep -qP '^kafka\t4$' && ok || bad "the other instance takes every task and counts on" "$(tail -20 "$T/two.log")"
out=$("$KAFKA_HOME/bin/kafka-streams-groups.sh" --bootstrap-server "$B" --list 2>&1)
grep -qw wc <<<"$out" && ok || bad "kafka-streams-groups.sh lists the group" "$out"

# Its repartition topic purged as Kafka Streams purges it (repartition.purge.interval.ms, 30 s), on a stream without
# --acl: a partition's first offset moves past 0, and no purge is refused.
start_of() {
    timeout 20 python3 - "$P" "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
print(max(k.list_offsets(c, "wc-KSTREAM-AGGREGATE-STATE-STORE-0000000003-repartition", p, -2)[1] for p in range(4)))
PY
}
for _ in $(seq 1 50); do [ "$(start_of 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null && break; sleep 1; done
[ "$(start_of 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null && ok || bad "the repartition topic is purged up to the group's commit" "first offsets: $(start_of 2>&1)"
! grep -q 'TOPIC_AUTHORIZATION_FAILED' "$T/two.log" && ok \
    || bad "no purge of the group's repartition topic is refused" "$(grep -m2 TOPIC_AUTHORIZATION_FAILED "$T/two.log" | cut -c1-200)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
