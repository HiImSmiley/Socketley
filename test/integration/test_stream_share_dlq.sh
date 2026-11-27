#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A share group's dead-letter queue (KIP-1191, errors.deadletterqueue.topic.name), under --acl: who names the topic
# needs write on it, since the stream itself writes the group's dead letters there; and a dead letter carries the
# record's headers and the __dlq.errors.* of where it came from, none of them forged by a header of the producer's.
# Kafka 4.4's share consumer rejects the record (--reject); the group's settings are set raw (IncrementalAlterConfigs).
#
# What it would catch:
#   * alter-configs on a group as a way to write into any topic (the group's records dead-lettered there)
#   * a header value with a line break written into the dead letter as headers of the producer's choosing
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
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a share group's dead-letter queue, its rights and its headers ==="
[ -x "$KAFKA_HOME/bin/kafka-console-share-consumer.sh" ] && command -v java >/dev/null 2>&1 \
    || { echo "  SKIP: Kafka 4.4's share consumer (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamsharedlq
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 2020))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
printf 'alice-pencil-long\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
# Under --acl the file alone decides, an admin key's requests too.
{ echo 'allow User:ops all topic:*'
  echo 'allow User:ops all group:*'
  echo 'allow User:ops all cluster'
  echo 'allow User:alice read topic:in'
  echo 'allow User:alice describe topic:in'
  echo 'allow User:alice all topic:alicedlq'
  echo 'allow User:alice read group:g'
  echo 'allow User:alice describe group:g'
  echo 'allow User:alice alter-configs group:g'; } > "$T/acl"
"$BIN" create stream s -p "$P" --keys "$T/keys" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
for t in in alicedlq victimdlq; do "$BIN" s topic create "$t" >/dev/null 2>&1; done

alter() {   # <user> <password> <key> <value>: the group g's setting, raw; prints the error code
    timeout 30 python3 - "$P" "$HERE" "$@" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
port, user, password, key, value = int(sys.argv[1]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
c = k.Conn(port)
e = k.sign_in_plain(c, user, password)
assert e[0] == 0, e
w = k.W(False)
w.count(1).i8(32).string("g").count(1).string(key).i8(0).string(value).i8(0)
r = c.call(44, 0, w.b, flexible=False)
r.i32()
print(r.array(lambda: (r.i16(), r.string(), r.i8(), r.string()))[0][0])
PY
}
e=$(alter alice alice-pencil-long errors.deadletterqueue.topic.name victimdlq)
[ "$e" != 0 ] && ok || bad "alter-configs on the group does not name a dead-letter topic its account may not write" "error $e"
e=$(alter alice alice-pencil-long errors.deadletterqueue.topic.name alicedlq)
[ "$e" = 0 ] && ok || bad "it names one it may write" "error $e"
e=$(alter ops opsadminkey0123456789 share.auto.offset.reset earliest)
[ "$e" = 0 ] && ok || bad "the group reads from the earliest" "error $e"

# One record whose header value holds a line break and a forged __dlq.errors.topic after it.
timeout 30 python3 - "$P" "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
assert k.sign_in_plain(c, "ops", "opsadminkey0123456789")[0] == 0
k.produce(c, "in", 0, k.batch([(b"k", b"v", [(b"note", b"x\n__dlq.errors.topic=forged"), (b"plain", b"kept")])]))
PY
cat > "$T/alice.properties" <<EOF
security.protocol=SASL_PLAINTEXT
sasl.mechanism=PLAIN
sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username="alice" password="alice-pencil-long";
EOF
timeout 90 "$KAFKA_HOME/bin/kafka-console-share-consumer.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/alice.properties" \
    --topic in --group g --reject --max-messages 1 --timeout-ms 30000 >"$T/share.out" 2>"$T/share.err"
grep -qx v "$T/share.out" && ok || bad "the share consumer reads the record and rejects it" "$(tail -3 "$T/share.err")"

got=$(timeout 60 python3 - "$P" "$HERE" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
assert k.sign_in_plain(c, "ops", "opsadminkey0123456789")[0] == 0
end = time.time() + 40
while time.time() < end:
    _, part = k.fetch(c, "alicedlq", 0, 0)
    recs = [r for b in k.read_batches(part[4]) for r in b[2]]
    if recs:
        _, key, value, headers = recs[0]
        print(" ".join("%s=%s" % (hk.decode(), hv.decode().replace("\n", "\\n")) for hk, hv in headers))
        sys.exit(0)
    time.sleep(0.5)
print("none")
PY
)
grep -q '__dlq.errors.topic=in' <<<"$got" && ok || bad "the dead letter names the topic it came from" "$got"
[ "$(grep -o '__dlq.errors.topic=' <<<"$got" | wc -l)" = 1 ] && ! grep -q forged <<<"$got" && ok \
    || bad "and no header of the producer's forges where it came from" "$got"
grep -q 'plain=kept' <<<"$got" && ok || bad "a header the lines hold is kept" "$got"
[ "$(timeout 20 python3 -c "
import sys; sys.path.insert(0, '$HERE')
import lib_kafka as k
c = k.Conn($P)
assert k.sign_in_plain(c, 'ops', 'opsadminkey0123456789')[0] == 0
_, part = k.fetch(c, 'victimdlq', 0, 0)
print(len([r for b in k.read_batches(part[4]) for r in b[2]]))")" = 0 ] && ok || bad "nothing reaches the topic it was refused" ""

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
