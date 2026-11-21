# A real Kafka broker for comparison tests, on a port of the test's own window -- only ever sourced.
#
#   kafka_start <port>    a single-node KRaft broker of KAFKA_HOME (or the compat directory's kafka/), its logs and
#                         state under $SOCKETLEY_TMPD/kafka; returns 1 when no Kafka is installed
#   kafka_stop            stops it, by the pid it was started with
#
# The system's own Kafka, if there is one, is never touched: its port and directories are this test's.
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
KAFKA_PID=""

kafka_version() { ls "$KAFKA_HOME"/libs/kafka_*.jar 2>/dev/null | sed -n 's/.*kafka_[0-9.]*-\([0-9.]*\)\.jar/\1/p' | head -1; }

kafka_start() {
    local port=$1 dir="$SOCKETLEY_TMPD/kafka"
    [ -x "$KAFKA_HOME/bin/kafka-server-start.sh" ] && command -v java >/dev/null 2>&1 || return 1
    mkdir -p "$dir"
    cat > "$dir/server.properties" <<PROPS
process.roles=broker,controller
node.id=1
controller.quorum.voters=1@127.0.0.1:$((port + 1))
listeners=PLAINTEXT://127.0.0.1:$port,CONTROLLER://127.0.0.1:$((port + 1))
advertised.listeners=PLAINTEXT://127.0.0.1:$port
controller.listener.names=CONTROLLER
listener.security.protocol.map=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT
log.dirs=$dir/data
num.partitions=1
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
group.initial.rebalance.delay.ms=0
auto.create.topics.enable=false
PROPS
    "$KAFKA_HOME/bin/kafka-storage.sh" format -t "$("$KAFKA_HOME/bin/kafka-storage.sh" random-uuid)" \
        -c "$dir/server.properties" --standalone >"$dir/format.log" 2>&1 \
        || "$KAFKA_HOME/bin/kafka-storage.sh" format -t "$("$KAFKA_HOME/bin/kafka-storage.sh" random-uuid)" \
               -c "$dir/server.properties" >"$dir/format.log" 2>&1 || return 1
    KAFKA_HEAP_OPTS="-Xmx512m" LOG_DIR="$dir/logs" "$KAFKA_HOME/bin/kafka-server-start.sh" "$dir/server.properties" \
        >"$dir/server.log" 2>&1 &
    KAFKA_PID=$!
    # Up when it takes a connection: Java on an IPv6 stack listens as [::ffff:127.0.0.1], which no grep of ss's
    # 127.0.0.1:<port> finds.
    for _ in $(seq 1 300); do
        (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0
        kill -0 "$KAFKA_PID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

kafka_stop() {
    [ -n "$KAFKA_PID" ] || return 0
    kill "$KAFKA_PID" 2>/dev/null
    for _ in $(seq 1 100); do kill -0 "$KAFKA_PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$KAFKA_PID" 2>/dev/null
    KAFKA_PID=""
}
