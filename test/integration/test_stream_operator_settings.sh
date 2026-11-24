#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The topic settings that name an address, a file or a secret (source, source.collection, source.key, inbox and
# inbox.*) are the operator's: a Kafka client's CreateTopics or AlterConfigs naming one is refused, an AlterConfigs
# that replaces a topic's settings keeps them, an http(s) source is dialled only where it is public, and a webhook
# delivered again is not written twice.
#
# What each part would catch (R12-S1, R12-S16):
#   * a client making a topic whose source is its own host and whose source.key is another runtime's key file, so
#     shard 0 sends that key to it (exfiltration) or dials an address inside (blind SSRF)
#   * a client rotating inbox.secret (the real sender refused) or setting inbox.tolerance past what time can add
#   * a client's whole-set AlterConfigs dropping the operator's settings
#   * the operator's own source dialled at a private address, which is what a client's would have been
#   * a captured webhook sent again within its tolerance written as a second record
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's source and inbox settings are the operator's ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamopset
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1850))
W=$((SL_PORT_BASE + 1858))
SINK=$((SL_PORT_BASE + 1859))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'TOPSECRETDBKEY\n' > "$T/other-runtime.keys"
chmod 600 "$T/other-runtime.keys"
# AlterConfigs is an admin account's since 7eedcb406, and the operator's keys are refused to it all the same.
printf 'eraser\n' | "$BIN" mqtt-passwd "$T/users" bob --admin >/dev/null 2>&1 || bad "bob's line is written" ""
"$BIN" create stream ev -p "$P" --users "$T/users" --web "$W" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$W"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done

# A listener in the attacker's place: whatever reaches it is what a client made shard 0 send.
python3 - "$SINK" > "$T/sink.out" 2>&1 <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(4); s.settimeout(25)
try:
    while True:
        c, _ = s.accept(); c.settimeout(3)
        try: print(c.recv(4096).decode(errors="replace"), flush=True)
        except Exception: pass
except Exception:
    pass
PY
SINKPID=$!

# The operator's inbox topic, which the clients below try to change.
WH_SECRET="whsec_$(printf 'standard-secret-0123456789' | base64)"
"$BIN" ev topic create hooks --partitions 1 --config inbox=standard --config "inbox.secret=$WH_SECRET" >/dev/null 2>&1 \
    || bad "the operator makes topic hooks with an inbox" ""
tally_to_end < <(timeout 120 python3 -u - "$P" "$SINK" "$T/other-runtime.keys" "$HERE" 2>&1 <<'PY'
import sys, time
P, SINK, KEYFILE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]; sys.path.insert(0, sys.argv[4])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
B = "127.0.0.1:%d" % P
src = {"source": "http://127.0.0.1:%d" % SINK, "source.collection": "x", "source.key": KEYFILE}
try:
    from kafka.admin import KafkaAdminClient, NewTopic, ConfigResource, ConfigResourceType
    from kafka.errors import PolicyViolationError
    a = KafkaAdminClient(bootstrap_servers=B, security_protocol="SASL_PLAINTEXT", sasl_mechanism="SCRAM-SHA-256",
                         sasl_plain_username="bob", sasl_plain_password="eraser")
    try:
        r = a.create_topics([NewTopic("exfil", 1, 1, topic_configs=src)])
        errs = [e[1] for e in r.topic_errors] if hasattr(r, "topic_errors") else [r]
        check("kafka-python: CreateTopics naming source and source.key is refused", all(e == 44 for e in errs), r)
    except PolicyViolationError:
        check("kafka-python: CreateTopics naming source and source.key is refused", True)
    try:
        a.create_topics([NewTopic("rotated", 1, 1, topic_configs={"inbox": "standard", "inbox.secret": "whsec_x"})])
        check("kafka-python: CreateTopics naming inbox.secret is refused", False, "taken")
    except PolicyViolationError:
        check("kafka-python: CreateTopics naming inbox.secret is refused", True)
    check("no topic exfil was made", "exfil" not in a.list_topics(), a.list_topics())
    # The operator's topic with an inbox; the client's whole-set AlterConfigs and its attempt on the secret.
    # The resources' error codes from what each kafka-python answers: a response object, a dict of resources, or
    # 3.x's {"topic": {name: "OK" or "[Error n] ..."}}.
    def codes(r):
        import re
        if hasattr(r, "resources"):
            return [x[0] for x in r.resources]
        if "resources" in r:
            return [x["error_code"] if isinstance(x, dict) else x[0] for x in r["resources"]]
        return [0 if v == "OK" else int(re.match(r"\[Error (\d+)\]", str(v)).group(1)) for v in r.get("topic", {}).values()]
    res = ConfigResource(ConfigResourceType.TOPIC, "hooks", configs={"retention.ms": "3600000"})
    r = a.alter_configs([res])
    check("kafka-python: a whole-set AlterConfigs of other settings is taken", codes(r) == [0], r)
    res = ConfigResource(ConfigResourceType.TOPIC, "hooks", configs={"retention.ms": "3600000", "inbox.secret": "whsec_mine"})
    r = a.alter_configs([res])
    check("kafka-python: an AlterConfigs naming inbox.secret is refused", codes(r) == [44], r)
    a.close()
except ImportError:
    print("  SKIP: python module kafka is not installed; the kafka-python arm did not run")
try:
    import confluent_kafka.admin as ca
    from confluent_kafka import KafkaException
    a = ca.AdminClient({"bootstrap.servers": B, "security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
                        "sasl.username": "bob", "sasl.password": "eraser"})
    f = a.create_topics([ca.NewTopic("exfil2", 1, 1, config=src)])["exfil2"]
    try:
        f.result(10); check("confluent-kafka: CreateTopics naming source is refused", False, "taken")
    except KafkaException as e:
        check("confluent-kafka: CreateTopics naming source is refused", e.args[0].code() == 44, e)
    for op, name in ((ca.AlterConfigOpType.SET, "set"), (ca.AlterConfigOpType.DELETE, "delete")):
        res = ca.ConfigResource(ca.ResourceType.TOPIC, "hooks",
                                incremental_configs=[ca.ConfigEntry("inbox.tolerance", "1000000000000000000", incremental_operation=op)])
        try:
            a.incremental_alter_configs([res])[res].result(10)
            check("confluent-kafka: IncrementalAlterConfigs %s of inbox.tolerance is refused" % name, False, "taken")
        except KafkaException as e:
            check("confluent-kafka: IncrementalAlterConfigs %s of inbox.tolerance is refused" % name, e.args[0].code() == 44, e)
except ImportError:
    print("  SKIP: python module confluent_kafka is not installed; the confluent-kafka arm did not run")
print("end")
PY
)

show=$("$BIN" ev topic show hooks 2>&1)
# The whole-set AlterConfigs (retention.ms) is the kafka-python arm's: where it did not run, the inbox settings alone.
want_ret=yes; python3 -c "import kafka" 2>/dev/null || want_ret=""
grep -q 'inbox=standard' <<<"$show" && grep -q 'inbox.secret=(set)' <<<"$show" \
    && { [ -z "$want_ret" ] || grep -q 'retention.ms=3600000' <<<"$show"; } && ok \
    || bad "the client's whole-set AlterConfigs kept the operator's inbox settings" "$show"
out=$("$BIN" ev topic create bad.tol --config inbox=standard --config inbox.tolerance=1000000000000000000 2>&1)
grep -q 'between 1 and 86400' <<<"$out" && ok || bad "an inbox.tolerance past a day is refused to the operator too" "$out"

# The operator's own source at a private address: not dialled.
"$BIN" ev topic create inside.cdc --config "source=http://127.0.0.1:$SINK" --config source.collection=x \
    --config "source.key=$T/other-runtime.keys" >/dev/null 2>&1 || bad "the operator makes a topic with an http source" ""
st=""; for _ in $(seq 1 50); do st=$("$BIN" ev topic show inside.cdc 2>&1); grep -q 'public' <<<"$st" && break; sleep 0.2; done
grep -qi 'source state: .*public' <<<"$st" && ok || bad "a source at a private address is not dialled, and topic show says why" "$st"
kill "$SINKPID" 2>/dev/null; wait "$SINKPID" 2>/dev/null
[ ! -s "$T/sink.out" ] && ok || bad "nothing reached the address a source named" "$(head -c 300 "$T/sink.out")"

# A Standard Webhooks delivery sent twice is written once.
tally_to_end < <(timeout 60 python3 -u - "$W" "$WH_SECRET" 2>&1 <<'PY'
import base64, hashlib, hmac, json, sys, time, urllib.request
W, WH = int(sys.argv[1]), sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
body = json.dumps({"type": "order.paid", "id": 4711}).encode()
ts = str(int(time.time()))
key = base64.b64decode(WH[len("whsec_"):])
sig = "v1," + base64.b64encode(hmac.new(key, b"msg_1." + ts.encode() + b"." + body, hashlib.sha256).digest()).decode()
def post():
    rq = urllib.request.Request("http://127.0.0.1:%d/~in/hooks" % W, body, method="POST",
                                headers={"webhook-id": "msg_1", "webhook-timestamp": ts, "webhook-signature": sig})
    with urllib.request.urlopen(rq) as r:
        return json.loads(r.read())
first, second = post(), post()
check("a delivery is written", first.get("offset") == 0, first)
check("the same delivery again is answered and not written", second == {"duplicate": True}, second)
print("end")
PY
)
n=$("$BIN" ev consume hooks --from earliest --count 5 2>/dev/null | grep -c .)
[ "$n" = 1 ] && ok || bad "the inbox topic holds the delivery once" "$n records"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
