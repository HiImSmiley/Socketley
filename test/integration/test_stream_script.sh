#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Scripts and a stream: another runtime's socketley.stream.create_topic, produce_batch, topic and delete_topic on a
# stream of three shards (calls landing on any shard), judged as Runtime:<caller> under --acl; and the stream's own
# script: on_auth refusing a principal, on_topic and on_group told, transform{} filtering and routing records, a failing
# transform's record to <from>.dlq, and validate=lua's on_produce refusing a batch with its message, seen by a client.
#
# What each part would catch:
#   * a call from a script on a shard other than 0 refused or lost instead of relayed
#   * produce_batch's answers out of order, or a record of it missing
#   * another runtime administering topics without an --acl that allows it, or refused with one that does
#   * on_auth's false not refusing, a hook not called, or called twice
#   * a transform that loses, repeats or misroutes a record, or a failure that drops it instead of the dlq
#   * on_produce's refusal taken anyway, or its message not reaching the client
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

echo "=== Integration: scripts and a stream ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamscript
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1860))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
logged() { grep -cE "\[lua[^]]*\] $1" "$SOCKETLEY_DLOG" 2>/dev/null || true; }
wait_logged() { for _ in $(seq 1 $((${3:-15} * 10))); do [ "$(logged "$1")" -ge "$2" ] && return 0; sleep 0.1; done; return 1; }

# ─── another runtime's calls ───────────────────────────────────────────────
printf 'allow Runtime:admin create topic:*\nallow Runtime:admin delete topic:*\nallow Runtime:admin write topic:*\nallow Runtime:admin describe topic:*\nallow User:ANONYMOUS all topic:*\nallow User:ANONYMOUS all group:*\n' > "$T/acl"
"$BIN" create stream s -p "$P" --shards 3 --anonymous --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream of three shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" $((P + 1)) $((P + 2)) $((P + 3))
# At a script's top level a call cannot wait, so each answers the function passed last.
cat > "$T/admin.lua" <<'LUA'
socketley.stream.create_topic("s", "events", {partitions = 3, config = {["retention.ms"] = "86400000"}}, function(ok, err)
    socketley.log("create " .. tostring(ok) .. " " .. tostring(err))
    socketley.stream.topic("s", "events", function(t)
        socketley.log("topic " .. tostring(t and t.partitions))
        local recs = {}
        for i = 1, 20 do recs[i] = {value = "b" .. i, key = "k" .. (i % 4)} end
        socketley.stream.produce_batch("s", "events", recs, function(res)
            local n, ordered = 0, true
            for _, r in ipairs(res or {}) do
                if r.offset == nil or r.partition == nil then ordered = false end
                n = n + 1
            end
            socketley.log("batch " .. n .. " " .. tostring(ordered))
            socketley.stream.delete_topic("s", "events", function(gone)
                socketley.log("delete " .. tostring(gone))
            end)
        end)
    end)
end)
LUA
cat > "$T/other.lua" <<'LUA'
socketley.stream.create_topic("s", "sneaky", {partitions = 1}, function(ok, err)
    socketley.log("other create " .. tostring(ok) .. " " .. tostring(err))
end)
LUA
"$BIN" create server admin -p $((P + 20)) --lua "$T/admin.lua" -s >/dev/null 2>&1
"$BIN" create server other -p $((P + 21)) --lua "$T/other.lua" -s >/dev/null 2>&1
wait_logged 'delete ' 1 && wait_logged 'other create ' 1
[ "$(logged 'create true nil')" = 1 ] && ok || bad "a script with the ACL's leave makes a topic" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -5)"
[ "$(logged 'topic 3')" = 1 ] && ok || bad "topic() gives its three partitions" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -5)"
[ "$(logged 'batch 20 true')" = 1 ] && ok || bad "produce_batch answers each of twenty with partition and offset" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -5)"
[ "$(logged 'delete true')" = 1 ] && ok || bad "delete_topic answers true" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -5)"
grep -E '\[lua[^]]*\] other create nil' "$SOCKETLEY_DLOG" | grep -q 'Runtime:other may not create topic sneaky under --acl' && ok \
    || bad "a script the ACL does not let is refused as Runtime:other" "$(grep 'other create' "$SOCKETLEY_DLOG")"
"$BIN" s topics 2>/dev/null | grep -q '^sneaky ' && bad "and sneaky is not made" "it is" || ok

# ─── the stream's own script ───────────────────────────────────────────────
printf 'mallory-pencil-xx\n' | "$BIN" stream passwd "$T/users" mallory >/dev/null 2>&1
printf 'alice-pencil-xxxx\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
cat > "$T/own.lua" <<'LUA'
function on_auth(principal, mechanism, peer)
    socketley.log("auth " .. principal .. " " .. mechanism)
    return principal ~= "User:mallory"
end
function on_topic(event, topic) socketley.log("topic " .. event .. " " .. topic) end
function on_group(event, group) socketley.log("group " .. event .. " " .. group) end
function on_produce(topic, records)
    for i, r in ipairs(records) do
        if r.key == nil then return {i}, "a key is required" end
    end
    return true
end
socketley.stream.transform{from = "orders", to = "orders.eu", group = "eu", fn = function(r)
    if r.value == "boom" then error("cannot read boom") end
    if r.headers.region == "eu" then return r end
    if r.headers.region == "us" then return {topic = "orders.us", value = r.value, key = r.key} end
    return nil
end}
LUA
PO=$((P + 30))
"$BIN" create stream o -p "$PO" --users "$T/users" --lua "$T/own.lua" --dir "$T/o" -s >/dev/null 2>&1 && ok || bad "a stream with its own script is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PO"
for t in orders orders.eu orders.us orders.dlq; do "$BIN" o topic create "$t" >/dev/null 2>&1; done
"$BIN" o topic create payments --config validate=lua >/dev/null 2>&1 && ok || bad "a topic with validate=lua is made" ""
wait_logged 'topic created orders' 1 && ok || bad "on_topic is told of a topic made" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -3)"
for r in eu us none eu; do "$BIN" o produce orders --header "region=$r" "rec-$r" >/dev/null 2>&1; done
"$BIN" o produce orders boom >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$("$BIN" o consume orders.dlq --from earliest --count 5 2>/dev/null | grep -c boom)" = 1 ] && break; sleep 0.1; done
[ "$("$BIN" o consume orders.eu --from earliest --count 10 2>/dev/null | tr '\n' ' ')" = "rec-eu rec-eu " ] && ok \
    || bad "transform passes the eu records to orders.eu, once each" "$("$BIN" o consume orders.eu --from earliest --count 10)"
[ "$("$BIN" o consume orders.us --from earliest --count 10 2>/dev/null)" = rec-us ] && ok || bad "and routes the us one to orders.us by its topic=" ""
[ "$("$BIN" o consume orders.dlq --from earliest --count 10 --format json --print headers 2>/dev/null | grep -c 'cannot read boom')" = 1 ] && ok \
    || bad "a record the function fails on goes to orders.dlq with the reason" "$("$BIN" o consume orders.dlq --from earliest --format json --print headers)"

tally_to_end < <(timeout 60 python3 -u - "$PO" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
m = k.Conn(port)
e = k.sign_in_scram(m, "mallory", "mallory-pencil-xx", "SCRAM-SHA-256")
check("on_auth's false refuses mallory with her right password", e[0] != 0 and "script" in str(e[1]), e)
a = k.Conn(port)
e = k.sign_in_scram(a, "alice", "alice-pencil-xxxx", "SCRAM-SHA-256")
check("and lets alice in", e[0] == 0, e)
_, err, _ = k.produce(a, "payments", 0, k.batch([(b"k1", b"ok", []), (None, b"no key", [])]))
check("on_produce refuses a batch with a keyless record (INVALID_RECORD, 87)", err == 87, err)
_, err, base = k.produce(a, "payments", 0, k.batch([(b"k1", b"ok", []), (b"k2", b"ok2", [])]))
check("and takes one where each has a key", err == 0 and base == 0, (err, base))
print("end")
PY
)
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    out=$(timeout 60 python3 - "$PO" 2>&1 <<'PY'
import sys, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
                 "sasl.username": "alice", "sasl.password": "alice-pencil-xxxx", "retries": 0})
errs = []
p.produce("payments", b"no key", on_delivery=lambda e, m: errs.append(e))
p.flush(20)
print(errs[0].code() if errs and errs[0] else "taken")
PY
)
    # librdkafka gives a delivery the error's code alone, never the broker's message (its 2.16 included).
    [ "$out" = 87 ] && ok || bad "a librdkafka producer is refused with INVALID_RECORD" "$out"
fi
# Kafka's Java producer reports the refused record's own message (BatchIndexErrorMessage).
if [ -x "${KAFKA_HOME:-}/bin/kafka-console-producer.sh" ] && command -v java >/dev/null 2>&1; then
    printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-256\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="alice" password="alice-pencil-xxxx";\nretries=0\ndelivery.timeout.ms=10000\nrequest.timeout.ms=5000\n' > "$T/alice.props"
    out=$(echo "no key" | timeout 60 "$KAFKA_HOME/bin/kafka-console-producer.sh" --bootstrap-server "127.0.0.1:$PO" --topic payments \
          --producer.config "$T/alice.props" 2>&1)
    grep -q 'InvalidRecordException: a key is required' <<<"$out" && ok || bad "a Java producer is told the script's message" "$(grep -i exception <<<"$out" | head -2)"
fi
# A group joining and leaving: on_group told.
if command -v kcat >/dev/null 2>&1; then
    timeout 12 kcat -b "127.0.0.1:$PO" -X session.timeout.ms=6000 -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-256 -X sasl.username=alice \
        -X sasl.password=alice-pencil-xxxx -G watchers orders -q >/dev/null 2>&1
    wait_logged 'group rebalance watchers' 1 && ok || bad "on_group is told of the rebalance" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -3)"
    wait_logged 'group empty watchers' 1 30 && ok || bad "and of the group emptied" "$(grep '\[lua' "$SOCKETLEY_DLOG" | tail -3)"
fi
[ "$(logged 'auth User:mallory SCRAM-SHA-256')" -ge 1 ] && ok || bad "on_auth is called with the principal and mechanism" ""

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
