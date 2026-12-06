#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# KIP-714 client telemetry: subscriptions set with kafka-client-metrics.sh, Kafka 4.4's Java producer and consumers
# pushing their metrics, and the metrics runtime that --client-metrics names holding them as series with the client's
# labels -- a counter as its total, a subscription matching by client_id only the clients it names.
#
# What each part would catch:
#   * a subscription not kept, or not listed back as set
#   * a client not told to push, or its pushes refused
#   * a counter series holding each push's delta instead of the total (the client asked for delta temporality)
#   * series without the client's id, software or principal, or a principal the client chose
#   * a match by client_id taking a client it does not name, or missing one it does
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

echo "=== Integration: KIP-714 client telemetry into a metrics runtime ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-client-metrics.sh" ] && command -v java >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; } \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME), java and curl are required"; exit 0; }
daemon_isolate streamtelemetry
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1640))
PM=$((SL_PORT_BASE + 1649))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops-pencil-long\n' | "$BIN" stream passwd "$T/users" ops >/dev/null 2>&1
printf 'allow User:ops all topic:*\nallow User:ops all group:*\nallow User:ops all cluster\n' > "$T/acl"
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="ops" password="ops-pencil-long";\n' > "$T/ops.props"
"$BIN" create metrics m -p "$PM" --receive -s >/dev/null 2>&1 && ok || bad "a metrics runtime that receives is made" "$(tail -3 "$SOCKETLEY_DLOG")"
# --fsync never: a Java client pushes only while one of its five request slots is free, and produces waiting on a loaded disk's fsyncs hold all five.
"$BIN" create stream s -p "$P" --users "$T/users" --acl "$T/acl" --client-metrics m --fsync never --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --client-metrics is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$PM"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
KT() { local tool=$1; shift; timeout 90 "$K/$tool" --bootstrap-server "127.0.0.1:$P" "$@" 2>&1; }
Q() { curl -s --get "http://127.0.0.1:$PM/api/v1/query" --data-urlencode "query=$1"; }

# ─── subscriptions ─────────────────────────────────────────────────────────
out=$(KT kafka-client-metrics.sh --command-config "$T/ops.props" --alter --name all --metrics org.apache.kafka.producer. --interval 1000)
grep -q 'Altered client metrics config for all' <<<"$out" && ok || bad "kafka-client-metrics.sh sets a subscription" "$out"
out=$(KT kafka-client-metrics.sh --command-config "$T/ops.props" --alter --name readers --metrics org.apache.kafka.consumer. \
      --interval 1000 --match 'client_id=reader-.*')
grep -q 'Altered' <<<"$out" && ok || bad "and one matching by client_id" "$out"
out=$(KT kafka-client-metrics.sh --command-config "$T/ops.props" --describe)
grep -q 'metrics=org.apache.kafka.producer.' <<<"$out" && grep -q 'interval.ms=1000' <<<"$out" && grep -q 'client_id=reader-' <<<"$out" && ok \
    || bad "--describe gives both back" "$out"

# ─── a producer's metrics ──────────────────────────────────────────────────
"$BIN" s topic create t --partitions 2 >/dev/null 2>&1
# Ten seconds of producing at the subscription's one push a second: the client's first push comes after a jittered
# half to one and a half intervals and its last at close, so four seconds gave two pushes or three as it fell.
KT kafka-producer-perf-test.sh --topic t --num-records 250000 --record-size 100 --throughput 25000 --producer.config "$T/ops.props" \
    --producer-props "bootstrap.servers=127.0.0.1:$P" client.id=perf-1 > "$T/perf.out" 2>&1
st=$("$BIN" stats s)
subs=$(awk -F: '/^api_requests.GetTelemetrySubscriptions:/ {print $2}' <<<"$st"); push=$(awk -F: '/^api_requests.PushTelemetry:/ {print $2}' <<<"$st")
[ "${subs:-0}" -ge 1 ] && [ "${push:-0}" -ge 3 ] && ok || bad "the producer asks for its subscription and pushes" \
    "subscriptions=$subs pushes=$push; $(grep -iE 'telemetry|records sent|error|warn' "$T/perf.out" | tail -8)"
out=$(Q 'org_apache_kafka_producer_record_send_total{client_id="perf-1"}')
python3 - "$out" <<'PY' && ok || bad "record_send_total is the producer's total, with its labels" "$(head -c 600 <<<"$out")"
import json, sys
r = json.loads(sys.argv[1])["data"]["result"]
assert len(r) == 1, r
m, v = r[0]["metric"], float(r[0]["value"][1])
assert m["principal"] == "User:ops" and m["client_software_name"] == "apache-kafka-java" and m["stream"] == "s" and m.get("client_instance_id"), m
assert v >= 80000, v   # 100,000 sent; delta temporality kept the last second's count
PY

# ─── a match by client_id ──────────────────────────────────────────────────
pids=()
for id in reader-1 other-1; do
    KT kafka-console-consumer.sh --consumer.config "$T/ops.props" --topic t --from-beginning --max-messages 20000 \
        --consumer-property client.id=$id --timeout-ms 20000 >/dev/null &
    pids+=($!)
done
wait "${pids[@]}"
for _ in $(seq 1 30); do grep -q 'reader-1' <<<"$(Q 'org_apache_kafka_consumer_fetch_manager_records_consumed_total')" && break; sleep 0.5; done
out=$(Q 'org_apache_kafka_consumer_fetch_manager_records_consumed_total')
grep -q '"client_id":"reader-1"' <<<"$out" && ok || bad "a consumer the match names pushes consumer metrics" "$(head -c 400 <<<"$out")"
grep -q '"client_id":"other-1"' <<<"$out" && bad "one it does not name pushes none" "$(head -c 400 <<<"$out")" || ok

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
