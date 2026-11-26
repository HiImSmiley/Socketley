#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A new topic's settings as `kafka-configs.sh --describe --all` gives them, from a stream and from a real Kafka 4.4
# broker: the same names, and the same defaults -- the stream's are generated from Kafka's LogConfig
# (scripts/kafka_topic_configs.sh). Where the stream is meant to differ it is named below with its reason; anything
# else that differs is a FAIL naming the setting.
#
# What it would catch:
#   * a topic setting Kafka has and the stream does not answer (a tool that reads it gets nothing), or one it invents
#   * a default other than Kafka's (a client that relies on it acts differently)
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
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a new topic's settings against Kafka 4.4's ==="
K=${KAFKA_HOME:-}/bin
{ [ -x "$K/kafka-configs.sh" ] && command -v java >/dev/null 2>&1; } || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamtopicconfigs
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1760))
PK=$((SL_PORT_BASE + 1765))
trap 'kafka_stop; daemon_stop' EXIT
daemon_start "$BIN"
kafka_start "$PK" || { echo "  SKIP: the Kafka broker did not start"; exit 0; }
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
for port in "$P" "$PK"; do
    timeout 60 "$K/kafka-topics.sh" --bootstrap-server "127.0.0.1:$port" --create --topic t --partitions 1 --replication-factor 1 >/dev/null 2>&1
done
describe() { timeout 60 "$K/kafka-configs.sh" --bootstrap-server "127.0.0.1:$1" --describe --all --entity-type topics --entity-name t 2>&1; }
describe "$P" > "$T/stream.txt"; describe "$PK" > "$T/kafka.txt"
tally_to_end < <(python3 -u - "$T/stream.txt" "$T/kafka.txt" 2>&1 <<'PY'
import re, sys
def read(p):
    out = {}
    for line in open(p):
        m = re.match(r"\s+([a-z0-9.]+)=(\S*)\s+sensitive=", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out
s, k = read(sys.argv[1]), read(sys.argv[2])
# Where the stream differs on purpose, and why.
MEANT = {
    # The stream's own durability flag decides when a write is synced (--fsync), not a topic's message count.
    "flush.messages": "the stream's --fsync decides",
    "flush.ms": "the stream's --fsync decides",
}
if not k:
    print("bad Kafka's describe gave no settings -- " + open(sys.argv[2]).read()[:300]); sys.exit(0)
print(("ok " if s else "bad ") + "the stream's describe gives settings" + ("" if s else " -- " + open(sys.argv[1]).read()[:300]))
missing = sorted(set(k) - set(s)); # The stream's own topic settings (socketley's, in stream_topics.cpp): webhook inboxes, sources (CDC, a bucket),
# mirrors, AMQP queues, read replicas, validate=lua, lag alerts, a restored topic's cluster.
OWN = {"amqp", "mirror", "mirror.origin", "remote.readreplica", "remote.storage.cluster", "validate", "lag.alert.ms",
       "source", "source.collection", "source.key", "source.name", "source.schemas"}
extra = sorted(n for n in set(s) - set(k) if n not in OWN and not n.startswith("inbox"))
print(("ok " if not missing else "bad ") + "every setting Kafka has, the stream has" + ("" if not missing else " -- missing: " + ", ".join(missing)))
print(("ok " if not extra else "bad ") + "and none Kafka has not but the stream's own" + ("" if not extra else " -- extra: " + ", ".join(extra)))
differ = sorted(n for n in set(s) & set(k) if s[n] != k[n] and n not in MEANT)
meant = sorted(n for n in MEANT if n in s and n in k and s[n] != k[n])
print(("ok " if not differ else "bad ") + "every default is Kafka's" + (" (but %s, on purpose)" % ", ".join(meant) if meant else "") +
      ("" if not differ else " -- " + "; ".join("%s: stream %s, Kafka %s" % (n, s[n], k[n]) for n in differ)))
print("end")
PY
)
echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
