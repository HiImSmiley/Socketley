#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Kafka Connect (Kafka 4.4's connect-standalone) with its FileStream connectors through a stream (§13 P1): a source
# writes a file's lines into a topic, a sink writes the topic to another file; the two files are the same, in order.
# Then the worker is stopped and started again with more lines: its offsets (standalone's file, the sink's group
# offsets in the stream) mean every line is written once -- the old ones not again, the new ones after them.
#
# What it would catch:
#   * a Connect worker that cannot produce through the stream or consume as a group from it
#   * the sink's committed offsets lost or not taken up at a restart (lines written twice or missing)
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

echo "=== Integration: Kafka Connect's FileStream source and sink through a stream ==="
{ [ -x "$KAFKA_HOME/bin/connect-standalone.sh" ] && command -v java >/dev/null 2>&1 && ls "$KAFKA_HOME"/libs/connect-file-*.jar >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka 4.4's Connect (KAFKA_HOME), its connect-file jar and java are required"; exit 0; }
daemon_isolate streamconnect
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1801))
CP=""
trap '[ -n "$CP" ] && kill "$CP" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream c -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" c topic create lines --partitions 1 >/dev/null 2>&1
mkdir -p "$T/plugins/file" && cp "$KAFKA_HOME"/libs/connect-file-*.jar "$T/plugins/file/"
cat > "$T/worker.properties" <<EOF
bootstrap.servers=127.0.0.1:$P
key.converter=org.apache.kafka.connect.storage.StringConverter
value.converter=org.apache.kafka.connect.storage.StringConverter
offset.storage.file.filename=$T/connect.offsets
offset.flush.interval.ms=500
listeners=http://127.0.0.1:$((SL_PORT_BASE + 1802))
plugin.path=$T/plugins/file
EOF
cat > "$T/source.properties" <<EOF
name=file-in
connector.class=org.apache.kafka.connect.file.FileStreamSourceConnector
tasks.max=1
file=$T/in.txt
topic=lines
EOF
cat > "$T/sink.properties" <<EOF
name=file-out
connector.class=org.apache.kafka.connect.file.FileStreamSinkConnector
tasks.max=1
topics=lines
file=$T/out.txt
EOF
seq 1 200 | sed 's/^/line-/' > "$T/in.txt"
start_connect() {
    KAFKA_LOG4J_OPTS="-Dlog4j2.configurationFile=$KAFKA_HOME/config/connect-log4j2.yaml" LOG_DIR="$T/connect-logs" \
        timeout 180 "$KAFKA_HOME/bin/connect-standalone.sh" "$T/worker.properties" "$T/source.properties" "$T/sink.properties" \
        >> "$T/connect.log" 2>&1 &
    CP=$!
}
wait_lines() { for _ in $(seq 1 240); do [ "$(wc -l < "$T/out.txt" 2>/dev/null || echo 0)" -ge "$1" ] && return 0; sleep 0.5; done; return 1; }
start_connect
wait_lines 200 && ok || bad "the sink writes the source's 200 lines" "$(wc -l < "$T/out.txt" 2>/dev/null) $(grep -E 'ERROR' "$T/connect.log" | head -3)"
cmp -s "$T/in.txt" "$T/out.txt" && ok || bad "the sink's file is the source's, in order" "$(diff "$T/in.txt" "$T/out.txt" | head -5)"
sleep 2; kill "$CP" 2>/dev/null; wait "$CP" 2>/dev/null; CP=""
# A restart: 50 lines more; none of the 200 again.
seq 201 250 | sed 's/^/line-/' >> "$T/in.txt"
start_connect
wait_lines 250 && ok || bad "after a restart the sink writes the 50 new lines" "$(wc -l < "$T/out.txt" 2>/dev/null)"
sleep 3
cmp -s "$T/in.txt" "$T/out.txt" && ok || bad "every line once, in order, across the restart" "$(wc -l < "$T/out.txt") lines; $(sort "$T/out.txt" | uniq -d | head -3)"
kill "$CP" 2>/dev/null; wait "$CP" 2>/dev/null; CP=""
out=$("$BIN" c lag connect-file-out 2>&1)
grep -q 'committed 250 end 250' <<<"$out" && ok || bad "the sink's group has committed all 250 in the stream" "$out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
