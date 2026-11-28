#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --web REST Proxy v2 against Karapace's REST proxy (6.2, Confluent's v2 as Aiven implements it) in front of
# a real Kafka 4.4: the same requests to both, and the answers compared -- status codes, the keys of each JSON answer,
# and the values a client reads (offsets, partitions, records). Karapace is in a venv of its own (KARAPACE_VENV).
#
# What it would catch:
#   * a v2 answer in another shape than the REST Proxy's, so a client written against it cannot read the stream's
#   * a status code of its own where Confluent's API has one (404 of a topic, 409 of an instance, 204 of a delete)
#   * records, keys and offsets read back otherwise than through Karapace in front of Kafka
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
KARAPACE_VENV="${KARAPACE_VENV:-$HOME/socketley-perf/stream/compet/karapace-venv}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: --web's REST Proxy v2 against Karapace in front of Kafka 4.4 ==="
[ -x "$KAFKA_HOME/bin/kafka-server-start.sh" ] && command -v java >/dev/null 2>&1 && [ -x "$KARAPACE_VENV/bin/karapace_rest_proxy" ] \
    && python3 -c "import requests" 2>/dev/null \
    || { echo "  SKIP: Kafka 4.4 (KAFKA_HOME), java, Karapace (KARAPACE_VENV) and python requests are required"; exit 0; }
daemon_isolate streamrestkarapace
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 2030)) W=$((SL_PORT_BASE + 2034))
KP=$((SL_PORT_BASE + 2036)) KC=$((SL_PORT_BASE + 2037)) KR=$((SL_PORT_BASE + 2038))
KPID="" RPID=""
# Kafka and Karapace asked to go, and made to after ten seconds: a broker's shutdown that hangs holds no run.
stop_others() {
    local p
    for p in $RPID $KPID; do kill "$p" 2>/dev/null; done
    for _ in $(seq 1 20); do
        kill -0 $RPID $KPID 2>/dev/null || break
        sleep 0.5
    done
    for p in $RPID $KPID; do kill -9 "$p" 2>/dev/null; done
}
trap 'stop_others; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --web "$W" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --web is made" "$(tail -3 "$SOCKETLEY_DLOG")"

# Kafka 4.4, one KRaft node.
cat > "$T/kafka.properties" <<EOF
process.roles=broker,controller
node.id=1
controller.quorum.bootstrap.servers=127.0.0.1:$KC
listeners=PLAINTEXT://127.0.0.1:$KP,CONTROLLER://127.0.0.1:$KC
advertised.listeners=PLAINTEXT://127.0.0.1:$KP
controller.listener.names=CONTROLLER
listener.security.protocol.map=PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT
log.dirs=$T/kafka-data
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
group.initial.rebalance.delay.ms=0
EOF
"$KAFKA_HOME/bin/kafka-storage.sh" format --standalone -t "$("$KAFKA_HOME/bin/kafka-storage.sh" random-uuid)" \
    -c "$T/kafka.properties" >/dev/null 2>&1
LOG_DIR="$T/kafka-logs" "$KAFKA_HOME/bin/kafka-server-start.sh" "$T/kafka.properties" >"$T/kafka.out" 2>&1 &
KPID=$!
for _ in $(seq 1 120); do ss -ltn 2>/dev/null | grep -q ":$KP " && break; sleep 0.5; done
KARAPACE_BOOTSTRAP_URI=127.0.0.1:$KP KARAPACE_HOST=127.0.0.1 KARAPACE_PORT=$KR KARAPACE_LOG_LEVEL=WARNING \
    "$KARAPACE_VENV/bin/karapace_rest_proxy" >"$T/karapace.out" 2>&1 &
RPID=$!
for q in "$P" "$W" "$KR"; do for _ in $(seq 1 120); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.5; done; done
for t in orders raw; do
    "$BIN" s topic create "$t" --partitions 3 >/dev/null 2>&1
    "$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "127.0.0.1:$KP" --create --topic "$t" --partitions 3 >/dev/null 2>&1
done

tally_to_end < <(timeout 240 python3 -u - "$W" "$KR" 2>&1 <<'PY'
import base64, json, sys, time, requests
S, K = "http://127.0.0.1:%s" % sys.argv[1], "http://127.0.0.1:%s" % sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:500]))
V2 = {"Content-Type": "application/vnd.kafka.v2+json"}
JSON = {"Content-Type": "application/vnd.kafka.json.v2+json"}
BIN = {"Content-Type": "application/vnd.kafka.binary.v2+json"}
def both(method, path, **kw):
    return [requests.request(method, base + path, timeout=30, **kw) for base in (S, K)]
def shape(v):
    """The keys of a JSON answer, nested, with the kind of each value: two answers alike in shape compare equal."""
    if isinstance(v, dict):
        return {k: shape(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    return type(v).__name__ if v is not None else "null"
def body(r):
    try:
        return r.json()
    except ValueError:
        return None
# Where Karapace is not Confluent's REST Proxy, Confluent's API is the one the stream follows, and the difference is
# named here, each with what Confluent does:
#   * a topic's configs: Kafka's settings are all there, the stream's own beside them (amqp, inbox, source, ...)
#   * an unknown topic: 40401 "Topic not found" (Karapace answers 40403)
#   * a produce's offsets: each with error_code and error, null when it went in (Karapace leaves them out)
#   * a commit's answer: 200 with {"offsets":[]}, after the commit is in (kafka-rest c975951357b3,
#     v2/ConsumersResource.commitOffsets and v2/KafkaConsumerState.commitOffsets; Karapace answers 204)
def without(v, keys):
    if isinstance(v, dict):
        return {k: without(x, keys) for k, x in v.items() if k not in keys}
    if isinstance(v, list):
        return [without(x, keys) for x in v]
    return v
def alike(what, rs, values=None, extra=()):
    print("note: " + what)
    s, k = rs
    check(what + ": the same status (%d)" % k.status_code, s.status_code == k.status_code, (s.status_code, s.text[:200], k.text[:200]))
    bs, bk = body(s), body(k)
    check(what + ": an answer of the same shape", shape(without(bs, extra)) == shape(without(bk, extra)),
          (shape(without(bs, extra)), shape(without(bk, extra))))
    if values:
        vs, vk = values(bs), values(bk)
        check(what + ": the values a client reads", vs == vk, (vs, vk))
    return bs, bk

# Wait until Karapace answers (it connects to Kafka after it listens).
for _ in range(60):
    try:
        if requests.get(K + "/topics", timeout=5).status_code == 200:
            break
    except requests.RequestException:
        pass
    time.sleep(1)
alike("GET /topics", both("GET", "/topics"), lambda b: "orders" in (b or []))
bs, bk = alike("GET /topics/orders", both("GET", "/topics/orders"),
               lambda b: (b or {}).get("name") and len((b or {}).get("partitions", [])), extra=("configs",))
missing = sorted(set((bk or {}).get("configs", {})) - set((bs or {}).get("configs", {})))
check("GET /topics/orders: every setting Kafka lists is among the stream's", not missing, missing)
alike("GET /topics/orders/partitions/1", both("GET", "/topics/orders/partitions/1"), lambda b: (b or {}).get("partition") if isinstance(b, dict) else b)
alike("GET /topics/orders/partitions", both("GET", "/topics/orders/partitions"), lambda b: sorted(p["partition"] for p in b) if isinstance(b, list) else b)
rs = both("GET", "/topics/nosuch")
alike("GET /topics/nosuch", rs)
check("GET /topics/nosuch: Confluent's 40401", (body(rs[0]) or {}).get("error_code") == 40401, rs[0].text)
recs = {"records": [{"key": "k%d" % i, "value": {"n": i}, "partition": i % 3} for i in range(6)]}
alike("POST /topics/orders, JSON records", both("POST", "/topics/orders", headers=JSON, data=json.dumps(recs)), extra=("error", "error_code"), values=
      lambda b: sorted((o.get("partition"), o.get("offset")) for o in b.get("offsets", [])) if isinstance(b, dict) else b)
brecs = {"records": [{"key": base64.b64encode(b"bk").decode(), "value": base64.b64encode(b"\x00\x01raw").decode(), "partition": 0}]}
# Binary records go to a topic of their own: read in JSON format, a key that is no JSON is an error (Confluent's 422).
alike("POST /topics/raw, binary records", both("POST", "/topics/raw", headers=BIN, data=json.dumps(brecs)), extra=("error", "error_code"), values=
      lambda b: [(o.get("partition"), o.get("offset")) for o in b.get("offsets", [])] if isinstance(b, dict) else b)
alike("POST /topics/nosuch", both("POST", "/topics/nosuch", headers=JSON, data=json.dumps(recs)), lambda b: (b or {}).get("error_code"))
alike("GET /topics/orders/partitions/0/offsets", both("GET", "/topics/orders/partitions/0/offsets"),
      lambda b: ((b or {}).get("beginning_offset"), (b or {}).get("end_offset")))

# A consumer instance: made, subscribed, read from the earliest, committed, deleted.
inst = {"name": "c1", "format": "json", "auto.offset.reset": "earliest", "auto.commit.enable": "false"}
bs, bk = alike("POST /consumers/billing", both("POST", "/consumers/billing", headers=V2, data=json.dumps(inst)),
               lambda b: (b or {}).get("instance_id"))
alike("POST /consumers/billing again", both("POST", "/consumers/billing", headers=V2, data=json.dumps(inst)),
      lambda b: (b or {}).get("error_code"))
base = "/consumers/billing/instances/c1"
alike("POST subscription", both("POST", base + "/subscription", headers=V2, data=json.dumps({"topics": ["orders"]})))
alike("GET subscription", both("GET", base + "/subscription"), lambda b: (b or {}).get("topics"))
got = {}
for side, url in (("stream", S), ("kafka", K)):
    seen, end = [], time.time() + 60
    while time.time() < end and len([x for x in seen if isinstance(x.get("value"), dict)]) < 6:
        try:
            r = requests.get(url + base + "/records?timeout=2000", headers={"Accept": "application/vnd.kafka.json.v2+json"},
                             timeout=10)
            if r.status_code == 200:
                seen += r.json()
            else:
                print("note: %s records answered %d %s" % (side, r.status_code, r.text[:120]))
        except requests.RequestException as ex:
            print("note: %s records: %s" % (side, ex))
        time.sleep(0.3)
    print("note: %s gave %d records" % (side, len(seen)))
    got[side] = seen
check("GET records: the same six JSON records, keys and values", sorted((x["key"], json.dumps(x["value"], sort_keys=True))
      for x in got["stream"] if isinstance(x.get("value"), dict)) == sorted((x["key"], json.dumps(x["value"], sort_keys=True))
      for x in got["kafka"] if isinstance(x.get("value"), dict)), (got["stream"][:3], got["kafka"][:3]))
check("GET records: records of the same shape", shape(got["stream"][:1]) == shape(got["kafka"][:1]),
      (shape(got["stream"][:1]), shape(got["kafka"][:1])))
# A commit naming the offsets, which both take; one without a body commits what was read (Confluent's REST Proxy; Karapace
# asks for a body), checked of the stream alone, on a second instance.
last = {}
for x in got["stream"]:
    last[x["partition"]] = max(last.get(x["partition"], -1), x["offset"])
commit = {"offsets": [{"topic": "orders", "partition": p, "offset": o} for p, o in sorted(last.items())]}
rs = both("POST", base + "/offsets", headers=V2, data=json.dumps(commit))
check("POST offsets naming them: Confluent's 200 with {\"offsets\":[]}", rs[0].status_code == 200 and body(rs[0]) == {"offsets": []},
      (rs[0].status_code, rs[0].text[:100]))
check("and Karapace takes it", 200 <= rs[1].status_code < 300, (rs[1].status_code, rs[1].text[:100]))
alike("GET committed offsets", both("GET", base + "/offsets", headers=V2,
      data=json.dumps({"partitions": [{"topic": "orders", "partition": p} for p in range(3)]})),
      lambda b: sorted((o["partition"], o["offset"]) for o in b.get("offsets", [])) if isinstance(b, dict) else b)
alike("DELETE the instance", both("DELETE", base, headers=V2))
inst2 = dict(inst, name="c2")
requests.post(S + "/consumers/second", headers=V2, data=json.dumps(inst2), timeout=30)
b2 = "/consumers/second/instances/c2"
requests.post(S + b2 + "/subscription", headers=V2, data=json.dumps({"topics": ["orders"]}), timeout=30)
read2, end = [], time.time() + 30
while time.time() < end and len(read2) < 6:
    r = requests.get(S + b2 + "/records?timeout=2000", headers={"Accept": "application/vnd.kafka.json.v2+json"}, timeout=10)
    if r.status_code == 200:
        read2 += r.json()
r = requests.post(S + b2 + "/offsets", headers=V2, timeout=30)
check("the stream: a commit without a body commits what the instance read", r.status_code in (200, 204), (r.status_code, r.text))
r = requests.get(S + b2 + "/offsets", headers=V2, timeout=30,
                 data=json.dumps({"partitions": [{"topic": "orders", "partition": p} for p in range(3)]}))
want = {}
for x in read2:
    want[x["partition"]] = max(want.get(x["partition"], -1), x["offset"] + 1)
have = {o["partition"]: o["offset"] for o in (body(r) or {}).get("offsets", [])}
check("and its committed offsets are the next to read", all(have.get(p) == o for p, o in want.items()) and want, (want, have))
requests.delete(S + b2, headers=V2, timeout=30)
alike("GET records of a deleted instance", both("GET", base + "/records", headers={"Accept": "application/vnd.kafka.json.v2+json"}),
      lambda b: (b or {}).get("error_code"))
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
