#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Kafka 4.4's WordCountDemo against a stream with processing.guarantee=exactly_once_v2 (§13 P3: "WordCountDemo mit
# exactly_once_v2 grün"): its transactional producer, its state store's changelog, its repartition topic and its
# offsets committed in the transactions. The counts it writes must be the words' counts, each word's last count the
# whole, read by a read_committed consumer.
#
# What it would catch:
#   * a transaction Kafka Streams' EOS producer cannot begin, send in, commit offsets in or end against the stream
#   * a count missing or doubled (an aborted transaction's records shown, a committed one's lost)
#   * the internal topics (changelog, repartition) not made or not usable as Kafka Streams makes them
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

echo "=== Integration: Kafka Streams' WordCountDemo with exactly_once_v2 ==="
{ [ -x "$KAFKA_HOME/bin/kafka-run-class.sh" ] && command -v java >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamswordcount
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1799))
B=127.0.0.1:$P
W=""
trap '[ -n "$W" ] && kill "$W" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
# Kafka without an authorizer lets any client administer; a stream without --acl lets only an admin account (R12-S3),
# so Kafka Streams (which deletes its repartition topics' records) and the tools are given here what Kafka's broker would give them, and the daemon's own CLI its topics.
printf 'allow User:ANONYMOUS all cluster\nallow User:ANONYMOUS all topic:*\nallow User:ANONYMOUS all group:*\nallow User:ANONYMOUS all transactional-id:*\nallow Runtime:admin all topic:*\n' > "$T/acl"
"$BIN" create stream wc -p "$P" --anonymous --acl "$T/acl" --dir "$T/data" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" wc topic create streams-plaintext-input --partitions 2 >/dev/null 2>&1
"$BIN" wc topic create streams-wordcount-output --partitions 2 >/dev/null 2>&1
cat > "$T/wc.properties" <<EOF
bootstrap.servers=$B
application.id=wc-eos
processing.guarantee=exactly_once_v2
commit.interval.ms=500
state.dir=$T/state
EOF
"$KAFKA_HOME/bin/kafka-run-class.sh" org.apache.kafka.streams.examples.wordcount.WordCountDemo "$T/wc.properties" \
    > "$T/wc.log" 2>&1 &
W=$!
sleep 8
printf 'all streams lead to kafka\nhello kafka streams\njoin kafka summit\nkafka streams once\n' | \
    timeout 60 "$KAFKA_HOME/bin/kafka-console-producer.sh" --bootstrap-server "$B" --topic streams-plaintext-input >/dev/null 2>&1 \
    && ok || bad "the input is produced" ""
# The counts as a read_committed consumer sees them: the last count of each word is the whole.
read_counts() {
    timeout 40 "$KAFKA_HOME/bin/kafka-console-consumer.sh" --bootstrap-server "$B" --topic streams-wordcount-output \
        --from-beginning --isolation-level read_committed --timeout-ms 8000 \
        --formatter-property print.key=true --formatter-property key.separator=' ' \
        --formatter-property value.deserializer=org.apache.kafka.common.serialization.LongDeserializer 2>/dev/null
}
want="all 1
hello 1
join 1
kafka 4
lead 1
once 1
streams 3
summit 1
to 1"
got=""
for _ in $(seq 1 12); do
    got=$(read_counts | awk '{last[$1] = $2} END {for (w in last) print w, last[w]}' | sort)
    [ "$got" = "$want" ] && break
    sleep 3
done
[ "$got" = "$want" ] && ok || bad "each word's last committed count is its whole count" "$(tr '\n' ' ' <<<"$got") | $(tail -5 "$T/wc.log")"
grep -qiE 'ProducerFencedException|InvalidProducerEpoch|TransactionAborted|Fatal|AUTHORIZATION_FAILED' "$T/wc.log" \
    && bad "WordCountDemo runs without a fenced or aborted transaction, or a refused act (its repartition purge)" "$(grep -iE 'Fenced|InvalidProducerEpoch|Aborted|Fatal|AUTHORIZATION_FAILED' "$T/wc.log" | head -3)" || ok
# Its internal topics, made by Kafka Streams through the stream.
topics=$("$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --list 2>/dev/null)
grep -q '^wc-eos-.*-changelog$' <<<"$topics" && ok || bad "the count store's changelog is made" "$topics"
grep -q '^wc-eos-.*-repartition$' <<<"$topics" && ok || bad "the repartition topic is made" "$topics"
# Offsets committed in the transactions: the application's group has the input's ends.
out=$("$KAFKA_HOME/bin/kafka-consumer-groups.sh" --bootstrap-server "$B" --describe --group wc-eos 2>/dev/null)
cur=$(awk '$2 == "streams-plaintext-input" {s += $4} END {print s + 0}' <<<"$out")
[ "$cur" = 4 ] && ok || bad "the application's offsets on the input add up to its four lines" "$out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
