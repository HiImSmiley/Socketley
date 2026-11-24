#!/usr/bin/env bash
# make_golden.sh <out dir>: the golden files of a real Kafka 4.4.0 broker, as test_kafka_golden reads them -- one
# partition's segments (.log, .index, .timeindex), its producer snapshots, leader-epoch-checkpoint and the log dir's
# checkpoints, after a clean stop. Run once where Kafka 4.4.0 is (KAFKA_HOME), its output checked in; the batches are
# the same each run (fixed timestamps, keys and values), the producer id and the cluster's ids are Kafka's.
#
# The partition: topic "golden", one partition, index.interval.bytes=600 (several index entries a segment),
# segment.ms=3600000 with batch timestamps two hours apart in the middle, so the segment rolls there by time (Kafka's
# segment.bytes may not go below 1 MiB), CreateTime. 30 batches from one idempotent producer: 1 to 4 records each,
# keys and a header, one gzip batch, one batch whose timestamp is below the one before (the time index keeps the max).
set -euo pipefail
OUT=$(readlink -f "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
INTEG=$HERE/../../integration
KAFKA_HOME="${KAFKA_HOME:?KAFKA_HOME: a Kafka 4.4.0 install}"
grep -q '^4\.4\.0$' <<<"$(ls "$KAFKA_HOME"/libs/kafka_*.jar | sed -n 's/.*kafka_[0-9.]*-\([0-9.]*\)\.jar/\1/p' | head -1)" \
    || { echo "make_golden: Kafka 4.4.0 is required"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/kafka-golden.XXXXXX")
trap 'kafka_stop 2>/dev/null; rm -rf "${W:?}"' EXIT
export SOCKETLEY_TMPD=$W KAFKA_HOME
. "$INTEG/lib_kafka.sh"
PORT=${GOLDEN_PORT:-29550}
kafka_start "$PORT" || { echo "make_golden: Kafka did not start"; tail -5 "$W/kafka/server.log"; exit 1; }
"$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$PORT" --create --topic golden --partitions 1 \
    --replication-factor 1 --config index.interval.bytes=600 --config segment.ms=3600000 \
    --config message.timestamp.type=CreateTime >/dev/null
python3 - "$PORT" "$INTEG" <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
import time
c = k.Conn(port)
# Just after its start the broker's transaction coordinator is still loading (14, COORDINATOR_LOAD_IN_PROGRESS; 15).
for _ in range(120):
    e, pid, epoch = k.init_producer_id(c)
    if e not in (14, 15):
        break
    time.sleep(0.5)
assert e == 0, e
T0 = 1700000000000
seq = 0
for b in range(30):
    n = 1 + b % 4
    # Two hours on from batch 15: the segment rolls by time there. Batch 8 is stamped below batch 7.
    ts = T0 + b * 1000 + (7200000 if b >= 15 else 0) - (1500 if b == 8 else 0)
    recs = [(b"key-%d-%d" % (b, i), b"value-%d-%d-" % (b, i) + b"g" * (40 + 13 * i), [(b"h", b"%d" % b)]) for i in range(n)]
    blob = k.batch(recs, base_ts=ts, producer_id=pid, epoch=epoch, base_seq=seq, codec=1 if b == 20 else 0)
    _, err, base = k.produce(c, "golden", 0, blob, v=9)
    assert err == 0, (b, err)
    seq += n
print("produced 30 batches, %d records, producer %d" % (seq, pid))
PY
# A clean stop, so Kafka trims the active segment's indexes and writes its snapshot (kafka_stop's last kill fails
# when the broker is gone already).
kafka_stop || true
D=$W/kafka/data
mkdir -p "$OUT/golden-0"
cp "$D"/golden-0/*.log "$D"/golden-0/*.index "$D"/golden-0/*.timeindex "$D"/golden-0/leader-epoch-checkpoint "$OUT/golden-0/"
cp "$D"/golden-0/*.snapshot "$OUT/golden-0/" 2>/dev/null || true
for f in recovery-point-offset-checkpoint log-start-offset-checkpoint replication-offset-checkpoint; do
    [ -f "$D/$f" ] && cp "$D/$f" "$OUT/$f"
done
ls -la "$OUT" "$OUT/golden-0"
