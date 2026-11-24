#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Kafka 4.4's own command-line tools against a stream, each the way an operator uses it (§13 P1): kafka-topics
# (create, list, describe, add partitions, delete), kafka-console-producer and -consumer with keys, kafka-consumer-groups
# (describe, reset offsets, delete), kafka-configs (describe, alter a topic), kafka-get-offsets, kafka-delete-records,
# kafka-log-dirs, kafka-broker-api-versions and kafka-features. Each answer is checked for what the tool must say.
#
# What it would catch:
#   * a tool that fails or prints an error against the stream where it works against Kafka (an API it needs refused or
#     answered in a shape it does not read)
#   * a tool's answer that is not what was done (a partition count, an offset, a lag, a config value)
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

echo "=== Integration: Kafka 4.4's command-line tools against a stream ==="
K=$KAFKA_HOME/bin
{ [ -x "$K/kafka-topics.sh" ] && command -v java >/dev/null 2>&1; } || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamkafkatools
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1797))
B="127.0.0.1:$P"
trap 'daemon_stop' EXIT
daemon_start "$BIN"
# Kafka without an authorizer lets any client administer; a stream without --acl lets only an admin account (R12-S3),
# so the anonymous tools are given here what Kafka's broker would give them, and the daemon's own CLI its topics.
printf 'allow User:ANONYMOUS all cluster\nallow User:ANONYMOUS all topic:*\nallow User:ANONYMOUS all group:*\nallow Runtime:admin all topic:*\n' > "$T/acl"
"$BIN" create stream s -p "$P" --anonymous --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
tool() { local t=$1; shift; timeout 90 "$K/$t.sh" --bootstrap-server "$B" "$@" 2>&1; }

# ─── kafka-topics ───
out=$(tool kafka-topics --create --topic tt --partitions 3 --replication-factor 1)
grep -q 'Created topic tt' <<<"$out" && ok || bad "kafka-topics --create" "$out"
out=$(tool kafka-topics --list)
grep -qx 'tt' <<<"$out" && ok || bad "kafka-topics --list names tt" "$out"
out=$(tool kafka-topics --describe --topic tt)
[ "$(grep -c 'Partition: ' <<<"$out")" = 3 ] && grep -q 'PartitionCount: 3' <<<"$out" && ok || bad "kafka-topics --describe: three partitions" "$out"
out=$(tool kafka-topics --alter --topic tt --partitions 4)
out=$(tool kafka-topics --describe --topic tt)
grep -q 'PartitionCount: 4' <<<"$out" && ok || bad "kafka-topics --alter --partitions 4 takes" "$out"

# ─── kafka-console-producer and -consumer, with keys ───
printf 'a:1\nb:2\nc:3\n' | timeout 90 "$K/kafka-console-producer.sh" --bootstrap-server "$B" --topic tt \
    --reader-property parse.key=true --reader-property key.separator=: >"$T/prod.out" 2>&1 && ok || bad "kafka-console-producer with keys" "$(cat "$T/prod.out")"
out=$(timeout 90 "$K/kafka-console-consumer.sh" --bootstrap-server "$B" --topic tt --from-beginning --max-messages 3 \
      --formatter-property print.key=true --formatter-property key.separator=: --group tg 2>/dev/null | sort)
[ "$out" = $'a:1\nb:2\nc:3' ] && ok || bad "kafka-console-consumer reads the three with their keys" "$out"

# ─── kafka-consumer-groups ───
out=$(tool kafka-consumer-groups --describe --group tg)
lag=$(awk '$1 == "tg" && $2 == "tt" {s += $6} END {print s + 0}' <<<"$out")
cur=$(awk '$1 == "tg" && $2 == "tt" {s += $4} END {print s + 0}' <<<"$out")
[ "$cur" = 3 ] && [ "$lag" = 0 ] && ok || bad "kafka-consumer-groups --describe: offsets 3 in all, no lag" "$out"
out=$(tool kafka-consumer-groups --reset-offsets --group tg --topic tt --to-earliest --execute)
grep -q 'tg' <<<"$out" && ! grep -qi 'error' <<<"$out" && ok || bad "kafka-consumer-groups --reset-offsets --to-earliest" "$out"
out=$(tool kafka-consumer-groups --describe --group tg)
lag=$(awk '$1 == "tg" && $2 == "tt" {s += $6} END {print s + 0}' <<<"$out")
[ "$lag" = 3 ] && ok || bad "after the reset the lag is 3" "$out"
out=$(tool kafka-consumer-groups --delete --group tg)
grep -qi 'deletion of requested consumer groups.*successful\|deleted' <<<"$out" && ok || bad "kafka-consumer-groups --delete" "$out"
out=$(tool kafka-consumer-groups --list)
grep -qx 'tg' <<<"$out" && bad "the deleted group is not listed" "$out" || ok

# ─── kafka-configs ───
out=$(tool kafka-configs --alter --entity-type topics --entity-name tt --add-config retention.ms=3600000)
grep -qi 'completed updating config' <<<"$out" && ok || bad "kafka-configs --alter retention.ms" "$out"
out=$(tool kafka-configs --describe --entity-type topics --entity-name tt)
grep -q 'retention.ms=3600000' <<<"$out" && ok || bad "kafka-configs --describe shows it" "$out"

# ─── kafka-get-offsets, kafka-delete-records ───
out=$(timeout 90 "$K/kafka-get-offsets.sh" --bootstrap-server "$B" --topic tt 2>&1)
total=$(awk -F: '$1 == "tt" {s += $3} END {print s + 0}' <<<"$out")
[ "$total" = 3 ] && ok || bad "kafka-get-offsets: the ends add up to 3" "$out"
p_with=$(awk -F: '$1 == "tt" && $3 > 0 {print $2; exit}' <<<"$out")
printf '{"partitions":[{"topic":"tt","partition":%s,"offset":1}],"version":1}\n' "${p_with:-0}" > "$T/del.json"
out=$(timeout 90 "$K/kafka-delete-records.sh" --bootstrap-server "$B" --offset-json-file "$T/del.json" 2>&1)
grep -q 'low_watermark: 1' <<<"$out" && ok || bad "kafka-delete-records moves the low watermark to 1" "$out"
out=$(timeout 90 "$K/kafka-get-offsets.sh" --bootstrap-server "$B" --topic-partitions "tt:${p_with:-0}" --time -2 2>&1)
grep -q "^tt:${p_with:-0}:1$" <<<"$out" && ok || bad "kafka-get-offsets --time -2 gives the new start" "$out"

# ─── kafka-log-dirs, kafka-broker-api-versions, kafka-features ───
out=$(timeout 90 "$K/kafka-log-dirs.sh" --bootstrap-server "$B" --describe --topic-list tt 2>&1)
grep -q '"partition":"tt-0"' <<<"$out" && ok || bad "kafka-log-dirs --describe lists tt's partitions" "$(tail -c 400 <<<"$out")"
out=$(timeout 90 "$K/kafka-broker-api-versions.sh" --bootstrap-server "$B" 2>&1)
grep -q 'Produce(0): ' <<<"$out" && grep -q 'Fetch(1): ' <<<"$out" && ! grep -qi 'exception' <<<"$out" && ok \
    || bad "kafka-broker-api-versions lists Produce and Fetch" "$(head -5 <<<"$out")"
out=$(timeout 90 "$K/kafka-features.sh" --bootstrap-server "$B" describe 2>&1)
grep -q 'metadata.version' <<<"$out" && ! grep -qi 'exception' <<<"$out" && ok || bad "kafka-features describe" "$out"

# ─── kafka-topics --delete ───
out=$(tool kafka-topics --delete --topic tt)
for _ in $(seq 1 20); do tool kafka-topics --list | grep -qx tt || break; sleep 0.5; done
tool kafka-topics --list | grep -qx tt && bad "kafka-topics --delete removes tt" "$(tool kafka-topics --list)" || ok

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
