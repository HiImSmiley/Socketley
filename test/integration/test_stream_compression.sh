#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A topic's compression.type: the stream's own batches (the CLI's produce) built in that codec, a client's batch in
# another codec packed again in the topic's (keeping its producer's sequence), `producer` keeping what was sent, and
# KIP-937's timestamp bounds on produce -- each batch fetched raw and its attributes and records read, and every
# codec read back by librdkafka (kcat) and by Kafka's own Java consumer.
#
# What each part would catch:
#   * a batch written in another codec than the topic names, or one whose records do not come back as written
#   * a frame a Java or librdkafka consumer cannot open (lz4 frame checksum, snappy-java framing, gzip)
#   * a repacked batch that loses its producer id, epoch or base sequence, so a retry is appended twice
#   * a LogAppendTime topic's repacked batch keeping the producer's time
#   * a record two hours ahead, or older than message.timestamp.before.max.ms, taken; a LogAppendTime topic refusing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
skip() { echo "  SKIP: $1 -- $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's compression.type and timestamp bounds ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# The CLI's snappy batch is read and a client's is made with python-snappy, the lz4 ones with lz4.
for m in snappy lz4; do
    python3 -c "import $m" 2>/dev/null || { echo "  SKIP: python module $m is required (python-snappy, lz4)"; exit 0; }
done
export PATH="$COMPAT:$PATH"
daemon_isolate streamcompress
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1880))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

for c in gzip snappy lz4 zstd uncompressed producer; do
    "$BIN" s topic create "c-$c" --config "compression.type=$c" >/dev/null 2>&1 || bad "topic c-$c is made" ""
    "$BIN" s produce "c-$c" --key k "the CLI's record in $c" >/dev/null 2>&1 || bad "the CLI produces into c-$c" ""
done
"$BIN" s topic create lat --config compression.type=gzip --config message.timestamp.type=LogAppendTime >/dev/null 2>&1
"$BIN" s topic create strict --config message.timestamp.before.max.ms=60000 >/dev/null 2>&1

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import struct, sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
c = k.Conn(port)
def batches(topic, at=0):
    """(attributes, base_ts, producer_id, epoch, base_seq, records) of each batch from `at`."""
    e, part = k.fetch(c, topic, 0, at)
    blob, out, p = part[4], [], 0
    while p + 61 <= len(blob):
        base, length = struct.unpack_from(">qi", blob, p)
        b = blob[p:p + 12 + length]
        attrs, _, base_ts, _, pid, ep, seq, _ = struct.unpack_from(">hiqqqhii", b, 21)
        out.append((attrs, base_ts, pid, ep, seq, [(r[1], r[2]) for r in k.read_batches(b)[0][2]]))
        p += 12 + length
    return out
codec = {"gzip": 1, "snappy": 2, "lz4": 3, "zstd": 3, "uncompressed": 0}
for name, want in codec.items():
    b = batches("c-" + name)
    check("the CLI's batch into a %s topic is %s (attributes & 7 = %d)" % (name, "zstd written as lz4" if name == "zstd" else name, want),
          len(b) == 1 and b[0][0] & 7 == want and b[0][5] == [(b"k", ("the CLI's record in " + name).encode())], b)

# A client's snappy batch into topics of each kind.
recs = [(b"key%d" % i, b"value %d " % i * 20, [(b"h", b"%d" % i)]) for i in range(30)]
for name, want in (("gzip", 1), ("lz4", 3), ("uncompressed", 0), ("producer", 2)):
    _, e, base = k.produce(c, "c-" + name, 0, k.batch(recs, codec=2))
    b = batches("c-" + name, base)
    check("a snappy batch into a %s topic is stored %s, its records the same" % (name, "as sent" if name == "producer" else "in " + name),
          e == 0 and b and b[0][0] & 7 == want and b[0][5] == [(r[0], r[1]) for r in recs], (e, [x[:5] for x in b]))

# The repacked batch keeps its producer: a retry of the same sequence is a duplicate, not a second append.
err, pid, epoch = k.init_producer_id(c)
blob = k.batch(recs[:5], producer_id=pid, epoch=epoch, base_seq=0, codec=2)
_, e1, b1 = k.produce(c, "c-gzip", 0, blob)
_, e2, b2 = k.produce(c, "c-gzip", 0, blob)
b = batches("c-gzip", b1)
check("an idempotent producer's repacked batch keeps its id, epoch and sequence", b and b[0][2:5] == (pid, epoch, 0) and b[0][0] & 7 == 1, b[:1])
check("and its retry is answered with the first offset, appended once", e1 == 0 and e2 == 0 and b1 == b2 and len(b) == 1, (e1, e2, b1, b2, len(b)))

# LogAppendTime: the broker's time, set on the rebuilt batch.
old = int(time.time() * 1000) - 3 * 86400 * 1000
_, e, base = k.produce(c, "lat", 0, k.batch(recs[:3], base_ts=old, codec=2))
b = batches("lat", base)
check("a LogAppendTime topic takes a record of three days ago", e == 0, e)
check("and its rebuilt batch carries the append time (attributes bit 3) and gzip",
      b and b[0][0] & 8 and b[0][0] & 7 == 1 and abs(b[0][1] - time.time() * 1000) < 60000, b[:1])

# KIP-937.
ahead = int(time.time() * 1000) + 2 * 3600 * 1000
_, e, _ = k.produce(c, "c-uncompressed", 0, k.batch([(None, b"ahead", [])], base_ts=ahead))
check("a record two hours ahead is INVALID_TIMESTAMP (32)", e == 32, e)
_, e, _ = k.produce(c, "c-uncompressed", 0, k.batch([(None, b"ahead", [])], base_ts=ahead, codec=3))
check("so is one inside an lz4 batch", e == 32, e)
_, e, _ = k.produce(c, "c-uncompressed", 0, k.batch([(None, b"now", [])], base_ts=int(time.time() * 1000) + 30 * 60 * 1000))
check("one half an hour ahead is taken", e == 0, e)
yesterday = int(time.time() * 1000) - 86400 * 1000
_, e, _ = k.produce(c, "strict", 0, k.batch([(None, b"old", [])], base_ts=yesterday))
check("a record of yesterday into a topic of before.max.ms=60000 is 32", e == 32, e)
_, e, _ = k.produce(c, "c-uncompressed", 0, k.batch([(None, b"old", [])], base_ts=yesterday))
check("and is taken by a topic of the default bound", e == 0, e)
_, e, _ = k.produce(c, "lat", 0, k.batch([(None, b"ahead", [])], base_ts=ahead))
check("a LogAppendTime topic takes a record two hours ahead", e == 0, e)
try:
    import kafka, kafka.errors
    p = kafka.KafkaProducer(bootstrap_servers="127.0.0.1:%d" % port, retries=0)
    try:
        p.send("c-uncompressed", b"x", timestamp_ms=ahead).get(timeout=10)
        check("kafka-python is told its record's timestamp is out of bounds", False, "it was taken")
    except kafka.errors.KafkaError as ex:
        check("kafka-python is told its record's timestamp is out of bounds", "InvalidTimestamp" in type(ex).__name__, repr(ex))
    p.close()
except ImportError:
    print("SKIP: kafka-python's InvalidTimestampError -- python module kafka is not installed")
print("end")
PY
)

# Every codec read back by librdkafka and by Kafka's Java consumer.
KCAT=$(command -v kcat || true)
for c in gzip snappy lz4 zstd producer; do
    if [ -n "$KCAT" ]; then
        n=$("$KCAT" -C -b "127.0.0.1:$P" -t "c-$c" -o beginning -e -q 2>/dev/null | grep -c .)
        case $c in gzip) want=36 ;; lz4|producer) want=31 ;; *) want=1 ;; esac
        [ "$n" = "$want" ] && ok || bad "kcat reads every record of c-$c" "$n of $want"
    fi
done
[ -n "$KCAT" ] || skip "kcat reading each codec" "kcat is not installed"
if [ -x "$KAFKA_HOME/bin/kafka-console-consumer.sh" ] && command -v java >/dev/null 2>&1; then
    for c in gzip snappy lz4 zstd; do
        out=$("$KAFKA_HOME/bin/kafka-console-consumer.sh" --bootstrap-server "127.0.0.1:$P" --topic "c-$c" --from-beginning \
              --max-messages 1 --timeout-ms 15000 2>/dev/null)
        [ "$out" = "the CLI's record in $c" ] && ok || bad "Kafka's Java consumer reads the CLI's $c batch" "$out"
    done
else
    skip "Kafka's Java consumer reading each codec" "no Kafka tools at $KAFKA_HOME"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
