#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Real Kafka clients against a stream, the same matrix for each: kcat (librdkafka), kafka-python and confluent-kafka;
# franz-go and Sarama (Go, kafka_clients/build.sh builds them), Apache Kafka's Java client and KafkaJS produce, read back
# and commit as a group member.
# A client that is not installed is a SKIP that names it.
#
# What each part would catch:
#   * a produce a client cannot read back, or reads back other than it sent
#   * a second member of a group never given its share, or both given everything, after the rebalance
#   * a commit not kept, so a consumer that comes back starts anywhere but after it
#   * an idempotent producer's retry, after an answer it never heard, written twice (SOCKETLEY_STREAM_LOSE_ANSWERS
#     drops every second answer to a lose- topic; the same without idempotence is written twice, so the hook fired)
#   * SCRAM-SHA-256 or -512 refused to the right password, or taken with a wrong one
#   * TLS a client cannot verify or speak
#   * a batch in gzip, snappy, lz4 or zstd refused, stored as another codec, or read back other than sent, by the
#     client or by the CLI, which opens it itself
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
. "$HERE/lib_stream.sh"

echo "=== Integration: real Kafka clients against a stream ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required to make the certificates"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamclients
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1920))      # anonymous
PS=$((P + 10))                  # SASL_PLAINTEXT with SCRAM
PT=$((P + 20))                  # TLS
trap 'daemon_stop' EXIT
export SOCKETLEY_STREAM_LOSE_ANSWERS=lose-
daemon_start "$BIN"
unset SOCKETLEY_STREAM_LOSE_ANSWERS

(
    cd "$T"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=test ca" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > srv.ext
    openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile srv.ext 2>/dev/null
)
[ -s "$T/srv.pem" ] && ok || bad "the certificates are made" "$(ls "$T")"
printf 'pencil\n' | "$BIN" mqtt-passwd "$T/users" shop >/dev/null 2>&1 && ok || bad "mqtt-passwd writes a line" ""

"$BIN" create stream cl -p "$P" --anonymous --dir "$T/plain" -s >/dev/null 2>&1 \
    && ok || bad "the anonymous stream is made and started" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream cls -p "$PS" --users "$T/users" --dir "$T/sasl" -s >/dev/null 2>&1 \
    && ok || bad "the SCRAM stream is made and started" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream clt -p "$PT" --anonymous --tls --cert "$T/srv.pem" --key "$T/srv.key" --dir "$T/tls" -s \
    >/dev/null 2>&1 && ok || bad "the TLS stream is made and started" "$(tail -3 "$SOCKETLEY_DLOG")"
for port in "$P" "$PS" "$PT"; do
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.1; done
done

# Each client's topics, named after it: <c>-rw for produce and consume, <c>-g with four partitions for the group,
# <c>-c for the commit, lose-<c> and lose-<c>-dup for the producers whose answers are lost.
topics() {
    local c=$1
    for spec in "cl $c-rw 1" "cl $c-g 4" "cl $c-c 1" "cl lose-$c 1" "cl lose-$c-dup 1" "cls $c-s 1" "clt $c-t 1" \
                "cl $c-z-gzip 1" "cl $c-z-snappy 1" "cl $c-z-lz4 1" "cl $c-z-zstd 1"; do
        set -- $spec
        "$BIN" "$1" topic create "$2" --partitions "$3" >/dev/null 2>&1 || bad "topic $2 is made on $1" ""
    done
}

# A wrong password trips the address's bar of ten failures, so each client is refused by a stream of its own.
wrong_stream() {
    local port=$1
    "$BIN" create stream "wp$port" -p "$port" --users "$T/users" --dir "$T/wp$port" -s >/dev/null 2>&1 \
        || bad "the stream for a wrong password is made" "$(tail -3 "$SOCKETLEY_DLOG")"
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.1; done
    "$BIN" "wp$port" topic create w --partitions 1 >/dev/null 2>&1
}

stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/.*$2[^0-9]*\([0-9]*\).*/\1/p" | head -1; }
dups() { stream_settled cl; stat_of cl duplicate_batches; }
# The stream refused the sign-in itself: SCRAM's server proof would make a client give up on a server that took it.
refused_by_stream() { stream_settled "wp$1"; [ "$(stat_of "wp$1" auth_failures)" -ge 1 ] 2>/dev/null; }

# ─── kcat ───────────────────────────────────────────────────────────────────
if command -v kcat >/dev/null 2>&1; then
    echo "  kcat $(kcat -V 2>&1 | sed -n 's/^Version \([^ ]*\) .*librdkafka \([^ ]*\) .*/\1, librdkafka \2/p')"
    topics kc
    B="127.0.0.1:$P"
    seq 1 20 | sed 's/^/r/' | timeout 30 kcat -b "$B" -t kc-rw -p 0 -P 2>"$T/kc.err" \
        && ok || bad "kcat produces" "$(cat "$T/kc.err")"
    got=$(timeout 30 kcat -b "$B" -t kc-rw -C -p 0 -o beginning -e -q 2>"$T/kc.err")
    [ "$got" = "$(seq 1 20 | sed 's/^/r/')" ] && ok || bad "kcat consumes what it produced, in order" "$got $(cat "$T/kc.err")"

    # Two balanced consumers of one group: the first takes all four partitions, then each takes two.
    GX=(-X auto.offset.reset=earliest -X heartbeat.interval.ms=500 -X session.timeout.ms=10000)
    timeout 60 kcat -b "$B" -G kcg "${GX[@]}" kc-g >/dev/null 2>"$T/kcg1.err" &
    G1=$!
    for _ in $(seq 1 200); do grep -q 'assigned:.*\[3\]' "$T/kcg1.err" && break; sleep 0.1; done
    a1=$(grep 'assigned:' "$T/kcg1.err" | tail -1 | grep -o '\[[0-9]\]' | tr -d '[]' | sort | tr '\n' ' ')
    [ "$a1" = "0 1 2 3 " ] && ok || bad "kcat's first member is given all four partitions" "$(cat "$T/kcg1.err")"
    timeout 60 kcat -b "$B" -G kcg "${GX[@]}" kc-g >/dev/null 2>"$T/kcg2.err" &
    G2=$!
    for _ in $(seq 1 300); do
        [ "$(grep -c 'assigned:' "$T/kcg1.err")" -ge 2 ] && grep -q 'assigned:' "$T/kcg2.err" && break
        sleep 0.1
    done
    a1=$(grep 'assigned:' "$T/kcg1.err" | tail -1 | grep -o '\[[0-9]\]' | tr -d '[]' | sort | tr '\n' ' ')
    a2=$(grep 'assigned:' "$T/kcg2.err" | tail -1 | grep -o '\[[0-9]\]' | tr -d '[]' | sort | tr '\n' ' ')
    both=$(printf '%s%s' "$a1" "$a2" | tr ' ' '\n' | grep . | sort | tr '\n' ' ')
    [ "$(wc -w <<<"$a1")" = 2 ] && [ "$(wc -w <<<"$a2")" = 2 ] && [ "$both" = "0 1 2 3 " ] && ok \
        || bad "after the rebalance each kcat member has two partitions, none twice" "[$a1] [$a2] $(cat "$T/kcg1.err" "$T/kcg2.err")"
    kill "$G1" "$G2" 2>/dev/null; wait "$G1" "$G2" 2>/dev/null

    # A commit, and a consumer of the group that comes back after it.
    seq 1 10 | sed 's/^/c/' | timeout 30 kcat -b "$B" -t kc-c -p 0 -P 2>/dev/null
    got=$(timeout 30 kcat -b "$B" -G kcc -X auto.offset.reset=earliest -c 4 -q kc-c 2>"$T/kc.err")
    [ "$got" = $'c1\nc2\nc3\nc4' ] && ok || bad "kcat's group consumer reads the first four" "$got $(cat "$T/kc.err")"
    out=$("$BIN" cl lag kcc 2>&1)
    grep -q '^kcc kc-c/0 committed 4 end 10 lag 6$' <<<"$out" && ok || bad "the stream has the group's commit at 4" "$out"
    got=$(timeout 30 kcat -b "$B" -G kcc -X auto.offset.reset=earliest -c 6 -q kc-c 2>"$T/kc.err")
    [ "$got" = "$(seq 5 10 | sed 's/^/c/')" ] && ok || bad "kcat comes back after the commit" "$got $(cat "$T/kc.err")"

    # An answer lost: the idempotent producer's retry is answered from what was written, not written again.
    d0=$(dups)
    PX=(-X linger.ms=0 -X batch.num.messages=1 -X retry.backoff.ms=20 -X reconnect.backoff.ms=20)
    # -E: kcat otherwise gives up the moment its one broker connection is closed under it.
    seq 1 12 | sed 's/^/i/' | timeout 60 kcat -E -b "$B" -t lose-kc -p 0 -P "${PX[@]}" -X enable.idempotence=true \
        2>"$T/kc.err" && ok || bad "kcat's idempotent producer delivers through lost answers" "$(cat "$T/kc.err")"
    got=$(timeout 30 kcat -b "$B" -t lose-kc -C -p 0 -o beginning -e -q 2>/dev/null)
    [ "$got" = "$(seq 1 12 | sed 's/^/i/')" ] && ok || bad "kcat's retried records are there once each, in order" "$got"
    d1=$(dups)
    [ "${d1:-0}" -gt "${d0:-0}" ] && ok || bad "the stream answered kcat's retries as duplicates" "$d0 -> $d1"
    seq 1 12 | sed 's/^/n/' | timeout 60 kcat -E -b "$B" -t lose-kc-dup -p 0 -P "${PX[@]}" \
        -X enable.idempotence=false -X max.in.flight=1 2>/dev/null
    n=$(timeout 30 kcat -b "$B" -t lose-kc-dup -C -p 0 -o beginning -e -q 2>/dev/null | wc -l)
    [ "$n" -gt 12 ] && ok || bad "without idempotence the lost answers are written twice, so the hook fired" "$n"

    # SCRAM, both hashes, and a wrong password.
    for mech in SCRAM-SHA-256 SCRAM-SHA-512; do
        SX=(-X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=$mech -X sasl.username=shop)
        echo "s-$mech" | timeout 30 kcat -b "127.0.0.1:$PS" "${SX[@]}" -X sasl.password=pencil -t kc-s -p 0 -P \
            2>"$T/kc.err" && ok || bad "kcat produces with $mech" "$(cat "$T/kc.err")"
    done
    got=$(timeout 30 kcat -b "127.0.0.1:$PS" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 \
        -X sasl.username=shop -X sasl.password=pencil -t kc-s -C -p 0 -o beginning -e -q 2>"$T/kc.err")
    [ "$got" = $'s-SCRAM-SHA-256\ns-SCRAM-SHA-512' ] && ok || bad "kcat consumes over SCRAM" "$got $(cat "$T/kc.err")"
    wrong_stream $((P + 30))
    out=$(timeout 20 kcat -b "127.0.0.1:$((P + 30))" -X security.protocol=SASL_PLAINTEXT \
        -X sasl.mechanism=SCRAM-SHA-256 -X sasl.username=shop -X sasl.password=pen -L -m 5 2>&1)
    grep -qi 'authentication' <<<"$out" && ! grep -q 'topic "w"' <<<"$out" && refused_by_stream $((P + 30)) && ok \
        || bad "kcat with a wrong password is refused" "$out"

    # Each codec: batches of the codec on disk, read back by kcat and by the CLI, which opens them itself. Values that
    # compress, since librdkafka sends a batch uncompressed when compressing it would not make it smaller.
    PAD=$(printf '%0200d' 0)
    for z in gzip snappy lz4 zstd; do
        want=$(seq 1 30 | sed "s/^/$z-/; s/\$/ $PAD/")
        printf '%s\n' "$want" | timeout 30 kcat -b "$B" -t "kc-z-$z" -p 0 -P -z "$z" -X linger.ms=20 -d msg 2>"$T/kcz.err" \
            && ok || bad "kcat produces $z" "$(grep -v '^%7' "$T/kcz.err")"
        got=$(timeout 30 kcat -b "$B" -t "kc-z-$z" -C -p 0 -o beginning -e -q 2>"$T/kc.err")
        [ "$got" = "$want" ] && ok || bad "kcat consumes its $z batches" "$(head -c 300 <<<"$got") $(cat "$T/kc.err")"
        # librdkafka 2.3.0 (kcat's here) wants Produce v0 served before it compresses with anything but zstd, which
        # Kafka 4 no longer serves since KIP-896 and a stream never has, so it says so and sends the batch
        # uncompressed; librdkafka 2.16.0 (confluent-kafka's) compresses, and its batches are checked below.
        out=$("$BIN" stream dump "$T/plain/kc-z-$z-0/00000000000000000000.log" 2>&1)
        if grep -q "compresscodec: $z .* isvalid: true" <<<"$out"; then
            ok
        elif [ "$z" != zstd ] && grep -q "Broker does not support compression type $z" "$T/kcz.err" \
             && grep -q 'compresscodec: none .* isvalid: true' <<<"$out"; then
            ok
            echo "  kcat's librdkafka sends $z uncompressed to a broker without Produce v0, as to Kafka 4"
        else
            bad "the $z batches are kept as $z" "$(head -2 <<<"$out")"
        fi
        got=$("$BIN" cl consume "kc-z-$z" --partition 0 --from earliest --count 30 2>&1)
        [ "$got" = "$want" ] && ok || bad "the CLI opens kcat's $z batches" "$(head -c 300 <<<"$got")"
    done

    # TLS, verified against the test's CA.
    TX=(-X security.protocol=SSL -X ssl.ca.location="$T/ca.pem")
    printf 't1\nt2\n' | timeout 30 kcat -b "127.0.0.1:$PT" "${TX[@]}" -t kc-t -p 0 -P 2>"$T/kc.err" \
        && ok || bad "kcat produces over TLS" "$(cat "$T/kc.err")"
    got=$(timeout 30 kcat -b "127.0.0.1:$PT" "${TX[@]}" -t kc-t -C -p 0 -o beginning -e -q 2>"$T/kc.err")
    [ "$got" = $'t1\nt2' ] && ok || bad "kcat consumes over TLS" "$got $(cat "$T/kc.err")"
else
    echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"
fi

# ─── franz-go and Sarama ────────────────────────────────────────────────────
# The Go clients' own producer, partition consumer and group member (kafka_clients/), a SKIP each where not built.
B="127.0.0.1:$P"
for c in franz sarama; do
    if ! command -v "$c" >/dev/null 2>&1; then
        echo "  SKIP: $c is not built (kafka_clients/build.sh <dir> with go, that dir on PATH)"
        continue
    fi
    topics "$c"
    got=$(timeout 60 "$c" rw "$B" "$c-rw" 2>"$T/$c.err")
    [ "$got" = "$(seq 1 20 | sed 's/^/r/')" ] && ok || bad "$c produces twenty and reads them back in order" "$got $(cat "$T/$c.err")"
    timeout 60 "$c" rw "$B" "$c-c" >/dev/null 2>"$T/$c.err" || bad "$c fills its commit topic" "$(cat "$T/$c.err")"
    got=$(timeout 60 "$c" group "$B" "$c-c" "$c-grp" 4 2>"$T/$c.err")
    [ "$got" = $'r1\nr2\nr3\nr4' ] && ok || bad "$c's group member reads the first four from the start" "$got $(cat "$T/$c.err")"
    out=""; for _ in $(seq 1 20); do out=$("$BIN" cl lag "$c-grp" 2>&1); grep -q "committed 4 end 20" <<<"$out" && break; sleep 0.25; done
    grep -q "^$c-grp $c-c/0 committed 4 end 20 lag 16$" <<<"$out" && ok || bad "the stream has $c's group commit at 4" "$out"
done

# ─── Apache Kafka's Java client and KafkaJS ─────────────────────────────────
# The same two rows as the Go clients': Kafka's own kafka-clients (the release the comparison tests use, run from
# source) and KafkaJS (kafka_clients/kafkajs/install.sh <dir>, KAFKAJS_DIR naming it), a SKIP each where missing.
KAFKA_HOME="${KAFKA_HOME:-$COMPAT/../kafka}"
KAFKAJS_DIR="${KAFKAJS_DIR:-$COMPAT/../kafkajs}"
# The client's command as an array: timeout runs a program, not a shell function.
for c in java kafkajs; do
    case $c in
        java)
            { command -v java >/dev/null 2>&1 && ls "$KAFKA_HOME"/libs/kafka-clients-*.jar >/dev/null 2>&1; } \
                || { echo "  SKIP: the Java client needs java and Kafka's libs at $KAFKA_HOME"; continue; }
            run=(java -cp "$KAFKA_HOME/libs/*" "$HERE/kafka_clients/java/Client.java") ;;
        kafkajs)
            { command -v node >/dev/null 2>&1 && [ -d "$KAFKAJS_DIR/node_modules/kafkajs" ]; } \
                || { echo "  SKIP: kafkajs needs node and kafka_clients/kafkajs/install.sh $KAFKAJS_DIR"; continue; }
            run=(env KAFKAJS_DIR="$KAFKAJS_DIR" node "$HERE/kafka_clients/kafkajs/client.js") ;;
    esac
    topics "$c"
    got=$(timeout 90 "${run[@]}" rw "$B" "$c-rw" 2>"$T/$c.err")
    [ "$got" = "$(seq 1 20 | sed 's/^/r/')" ] && ok || bad "$c produces twenty and reads them back in order" "$got $(tail -5 "$T/$c.err")"
    timeout 90 "${run[@]}" rw "$B" "$c-c" >/dev/null 2>"$T/$c.err" || bad "$c fills its commit topic" "$(tail -5 "$T/$c.err")"
    got=$(timeout 90 "${run[@]}" group "$B" "$c-c" "$c-grp" 4 2>"$T/$c.err")
    [ "$got" = $'r1\nr2\nr3\nr4' ] && ok || bad "$c's group member reads the first four from the start" "$got $(tail -5 "$T/$c.err")"
    out=""; for _ in $(seq 1 20); do out=$("$BIN" cl lag "$c-grp" 2>&1); grep -q "committed 4 end 20" <<<"$out" && break; sleep 0.25; done
    grep -q "^$c-grp $c-c/0 committed 4 end 20 lag 16$" <<<"$out" && ok || bad "the stream has $c's group commit at 4" "$out"
done

# ─── kafka-python and confluent-kafka ───────────────────────────────────────
for mod in kafka confluent_kafka; do
    if ! python3 -c "import $mod" 2>/dev/null; then
        echo "  SKIP: python module $mod is not installed ($([ $mod = kafka ] && echo kafka-python || echo confluent-kafka))"
        continue
    fi
    c=$([ $mod = kafka ] && echo kp || echo ck)
    topics "$c"
    WP=$((P + $([ $mod = kafka ] && echo 33 || echo 36)))
    wrong_stream "$WP"
    d0=$(dups)
    tally_to_end < <(timeout 240 python3 -u - "$mod" "$c" "$P" "$PS" "$PT" "$T/ca.pem" "$WP" 2>&1 <<'PY'
import sys, time, threading
mod, c, port, sport, tport, ca = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
wport = int(sys.argv[7])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
B = "127.0.0.1:%d" % port
who = "kafka-python" if mod == "kafka" else "confluent-kafka"

if mod == "kafka":
    import kafka
    from kafka import TopicPartition
    print(who, kafka.__version__)
    def producer(bootstrap=B, **kw):
        kw.setdefault("acks", "all")
        return kafka.KafkaProducer(bootstrap_servers=bootstrap, **kw)
    def produce(p, topic, values, each=False):
        fs = [p.send(topic, value=v.encode(), partition=0) for v in values] if not each else []
        if each:
            for v in values:
                p.send(topic, value=v.encode(), partition=0).get(timeout=30)
        p.flush(30)
        return all(f.succeeded() for f in fs)
    def read(topic, bootstrap=B, **kw):
        cons = kafka.KafkaConsumer(bootstrap_servers=bootstrap, auto_offset_reset="earliest", consumer_timeout_ms=4000, **kw)
        tp = TopicPartition(topic, 0)
        cons.assign([tp])
        cons.seek_to_beginning(tp)
        out = [m.value.decode() for m in cons]
        cons.close()
        return out
    def member(group, topic):
        return kafka.KafkaConsumer(topic, bootstrap_servers=B, group_id=group, auto_offset_reset="earliest",
                                   heartbeat_interval_ms=500, session_timeout_ms=10000, max_poll_interval_ms=20000)
    def assigned(m):
        return sorted(tp.partition for tp in m.assignment())
    def poll(m):
        m.poll(timeout_ms=200)
    def take(group, topic, n):
        m = kafka.KafkaConsumer(topic, bootstrap_servers=B, group_id=group, auto_offset_reset="earliest",
                                enable_auto_commit=False, max_poll_records=1)
        got, deadline = [], time.time() + 30
        while len(got) < n and time.time() < deadline:
            for recs in m.poll(timeout_ms=500, max_records=1).values():
                got += [r.value.decode() for r in recs]
        m.commit()
        m.close()
        return got
    def sasl(mech, password):
        return dict(security_protocol="SASL_PLAINTEXT", sasl_mechanism=mech, sasl_plain_username="shop",
                    sasl_plain_password=password)
    def refused(mech):
        try:
            p = producer("127.0.0.1:%d" % wport, request_timeout_ms=5000, max_block_ms=5000, **sasl(mech, "pen"))
            p.send("w", value=b"no", partition=0).get(timeout=8)
            return False
        except Exception as e:
            return True
    tls = dict(security_protocol="SSL", ssl_cafile=ca, ssl_check_hostname=True)
    def packed(z):
        return dict(compression_type=z)
    def lose(topic, idem):
        p = producer(enable_idempotence=idem, retries=20, retry_backoff_ms=20, reconnect_backoff_ms=20,
                     max_in_flight_requests_per_connection=1 if not idem else 5, linger_ms=0)
        produce(p, topic, ["%s%d" % ("i" if idem else "n", i) for i in range(1, 13)], each=True)
        p.close()
else:
    import confluent_kafka as ck
    ver = ck.version()
    print(who, ver if isinstance(ver, str) else ver[0], "librdkafka", ck.libversion()[0])
    def producer(bootstrap=B, **kw):
        conf = {"bootstrap.servers": bootstrap, "acks": "all", "compression.type": "none"}
        conf.update(kw)
        return ck.Producer(conf)
    def produce(p, topic, values, each=False):
        bad = []
        cb = lambda err, msg: err and bad.append(err)
        for v in values:
            p.produce(topic, value=v, partition=0, on_delivery=cb)
            if each:
                p.flush(30)
        return p.flush(30) == 0 and not bad
    def read(topic, bootstrap=B, **kw):
        conf = {"bootstrap.servers": bootstrap, "group.id": "r-" + topic, "enable.auto.commit": False,
                "enable.partition.eof": True}
        conf.update(kw)
        cons = ck.Consumer(conf)
        cons.assign([ck.TopicPartition(topic, 0, ck.OFFSET_BEGINNING)])
        out, deadline = [], time.time() + 20
        while time.time() < deadline:
            m = cons.poll(0.5)
            if m is None:
                continue
            if m.error():
                if m.error().code() == ck.KafkaError._PARTITION_EOF:
                    break
                continue
            out.append(m.value().decode())
        cons.close()
        return out
    class member:
        def __init__(self, group, topic):
            self.parts = []
            self.m = ck.Consumer({"bootstrap.servers": B, "group.id": group, "auto.offset.reset": "earliest",
                                  "heartbeat.interval.ms": 500, "session.timeout.ms": 10000,
                                  "max.poll.interval.ms": 20000})
            self.m.subscribe([topic], on_assign=lambda _, ps: self.__setattr__("parts", sorted(p.partition for p in ps)),
                             on_revoke=lambda _, ps: self.__setattr__("parts", []))
        def close(self):
            self.m.close()
    def assigned(m):
        return m.parts
    def poll(m):
        m.m.poll(0.2)
    def take(group, topic, n):
        m = ck.Consumer({"bootstrap.servers": B, "group.id": group, "auto.offset.reset": "earliest",
                         "enable.auto.commit": False})
        m.subscribe([topic])
        got, deadline = [], time.time() + 30
        while len(got) < n and time.time() < deadline:
            msg = m.poll(0.5)
            if msg is not None and not msg.error():
                got.append(msg.value().decode())
                m.commit(message=msg, asynchronous=False)
        m.close()
        return got
    def sasl(mech, password):
        return {"security.protocol": "SASL_PLAINTEXT", "sasl.mechanisms": mech, "sasl.username": "shop",
                "sasl.password": password}
    def refused(mech):
        errs = []
        p = producer("127.0.0.1:%d" % wport, error_cb=lambda e: errs.append(e), **sasl(mech, "pen"))
        p.produce("w", value="no", partition=0)
        p.flush(6)
        return any(e.code() == ck.KafkaError._AUTHENTICATION for e in errs)
    tls = {"security.protocol": "SSL", "ssl.ca.location": ca}
    def packed(z):
        return {"compression.type": z}
    def lose(topic, idem):
        conf = {"enable.idempotence": idem, "linger.ms": 0, "batch.num.messages": 1, "retry.backoff.ms": 20,
                "reconnect.backoff.ms": 20}
        if not idem:
            conf["max.in.flight"] = 1
        produce(producer(**conf), topic, ["%s%d" % ("i" if idem else "n", i) for i in range(1, 13)], each=True)

# Produce and consume.
want = ["r%d" % i for i in range(1, 21)]
check(who + " produces", produce(producer(), c + "-rw", want))
got = read(c + "-rw")
check(who + " consumes what it produced, in order", got == want, got)

# Two members of one group, the second joining after the first holds every partition.
m1 = member(c + "g", c + "-g")
deadline = time.time() + 30
while assigned(m1) != [0, 1, 2, 3] and time.time() < deadline:
    poll(m1)
check(who + "'s first member is given all four partitions", assigned(m1) == [0, 1, 2, 3], assigned(m1))
m2 = member(c + "g", c + "-g")
stop = False
def spin(m):
    while not stop:
        poll(m)
t1, t2 = threading.Thread(target=spin, args=(m1,)), threading.Thread(target=spin, args=(m2,))
t1.start(); t2.start()
deadline = time.time() + 40
while time.time() < deadline and not (len(assigned(m1)) == 2 and len(assigned(m2)) == 2):
    time.sleep(0.1)
a1, a2 = assigned(m1), assigned(m2)
stop = True
t1.join(); t2.join()
check(who + ": after the rebalance each member has two partitions, none twice",
      len(a1) == 2 and len(a2) == 2 and sorted(a1 + a2) == [0, 1, 2, 3], (a1, a2))
m1.close(); m2.close()

# A commit, and a consumer of the group that comes back after it.
produce(producer(), c + "-c", ["c%d" % i for i in range(1, 11)])
first = take(c + "c", c + "-c", 4)
check(who + "'s group consumer reads the first four", first == ["c1", "c2", "c3", "c4"], first)
rest = take(c + "c", c + "-c", 6)
check(who + " comes back after the commit", rest == ["c%d" % i for i in range(5, 11)], rest)

# Lost answers: idempotent retries answered from what was written, the same without idempotence written twice.
lose("lose-" + c, True)
got = read("lose-" + c)
check(who + "'s retried idempotent records are there once each, in order", got == ["i%d" % i for i in range(1, 13)], got)
lose("lose-%s-dup" % c, False)
got = read("lose-%s-dup" % c)
check(who + ": without idempotence the lost answers are written twice, so the hook fired", len(got) > 12, got)

# Each codec, produced the way the client compresses it and read back.
for z in ("gzip", "snappy", "lz4", "zstd"):
    want = ["%s-%d %s" % (z, i, "0" * 200) for i in range(1, 31)]
    try:
        sent = produce(producer(**packed(z)), "%s-z-%s" % (c, z), want)
    except Exception as e:
        sent = repr(e)
    check(who + " produces " + z, sent is True, sent)
    got = read("%s-z-%s" % (c, z))
    check(who + " consumes its " + z + " batches", got == want, got[:3])

# SCRAM, both hashes, and a wrong password.
SB = "127.0.0.1:%d" % sport
for mech in ("SCRAM-SHA-256", "SCRAM-SHA-512"):
    check(who + " produces with " + mech, produce(producer(SB, **sasl(mech, "pencil")), c + "-s", ["s-" + mech]))
got = read(c + "-s", SB, **sasl("SCRAM-SHA-512", "pencil"))
check(who + " consumes over SCRAM", got == ["s-SCRAM-SHA-256", "s-SCRAM-SHA-512"], got)
check(who + " with a wrong password is refused", refused("SCRAM-SHA-256"))

# TLS, verified against the test's CA.
TB = "127.0.0.1:%d" % tport
check(who + " produces over TLS", produce(producer(TB, **tls), c + "-t", ["t1", "t2"]))
got = read(c + "-t", TB, **tls)
check(who + " consumes over TLS", got == ["t1", "t2"], got)
print("end")
PY
)
    d1=$(dups)
    [ "${d1:-0}" -gt "${d0:-0}" ] && ok || bad "the stream answered $mod's retries as duplicates" "$d0 -> $d1"
    refused_by_stream "$WP" && ok || bad "the stream itself refused $mod's wrong password" "$(stat_of "wp$WP" auth_failures)"
    PAD=$(printf '%0200d' 0)
    for z in gzip snappy lz4 zstd; do
        out=$("$BIN" stream dump "$T/plain/$c-z-$z-0/00000000000000000000.log" 2>&1)
        grep -q "compresscodec: $z .* isvalid: true" <<<"$out" && ok || bad "$mod's $z batches are kept as $z" "$(head -2 <<<"$out")"
        got=$("$BIN" cl consume "$c-z-$z" --partition 0 --from earliest --count 30 2>&1)
        [ "$got" = "$(seq 1 30 | sed "s/^/$z-/; s/\$/ $PAD/")" ] && ok || bad "the CLI opens $mod's $z batches" "$(head -c 300 <<<"$got")"
    done
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
