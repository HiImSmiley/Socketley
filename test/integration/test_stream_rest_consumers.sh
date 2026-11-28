#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Confluent REST Proxy v2 consumer instances on a stream's --web (two shards): an instance made in a group, subscribed,
# its records read in the json and binary embedded formats, committed (and seen by kafka-consumer-groups), sought to
# the beginning and read again, deleted and then 404; an instance is its principal's alone.
#
# What each part would catch:
#   * an answer in another shape than Confluent's (instance_id, base_uri, records' fields), so a REST client breaks
#   * records of the other shard's partitions missing, or given twice across reads
#   * a commit that the group does not hold, or a seek that does not move
#   * an instance another principal can read or delete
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

echo "=== Integration: REST Proxy v2 consumer instances ==="
python3 -c 'import requests' 2>/dev/null || { echo "  SKIP: python module requests is required"; exit 0; }
daemon_isolate streamrestcons
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1780))
W=$((SL_PORT_BASE + 1789))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'shop-pencil-long\n' | "$BIN" stream passwd "$T/users" shop >/dev/null 2>&1
printf 'eve-pencil-longer\n' | "$BIN" stream passwd "$T/users" eve >/dev/null 2>&1
printf 'allow User:shop all topic:*\nallow User:shop all group:*\nallow User:eve all topic:*\nallow User:eve all group:*\n' > "$T/acl"
"$BIN" create stream s -p "$P" --shards 2 --users "$T/users" --acl "$T/acl" --web "$W" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards with --web is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$W"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$q " && break; sleep 0.1; done; done
"$BIN" s topic create t --partitions 4 >/dev/null 2>&1
for p in 0 1 2 3; do for i in 1 2 3; do "$BIN" s produce t --partition $p --key "k$p" "{\"p\":$p,\"i\":$i}" >/dev/null 2>&1; done; done

tally_to_end < <(timeout 120 python3 -u - "$W" "$P" "$HERE" 2>&1 <<'PY'
import base64, json, sys, time, requests
W, P = int(sys.argv[1]), int(sys.argv[2])
sys.path.insert(0, sys.argv[3])
import lib_kafka as k
B = "http://127.0.0.1:%d" % W
V2 = {"Content-Type": "application/vnd.kafka.v2+json"}
SHOP, EVE = ("shop", "shop-pencil-long"), ("eve", "eve-pencil-longer")
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
r = requests.post(B + "/consumers/billing", auth=SHOP, headers=V2,
                  data=json.dumps({"name": "c1", "format": "json", "auto.offset.reset": "earliest", "auto.commit.enable": "false"}))
inst = r.json() if r.ok else {}
check("POST /consumers/<group> makes an instance: instance_id and base_uri", r.status_code == 200 and inst.get("instance_id") == "c1"
      and inst.get("base_uri", "").endswith("/consumers/billing/instances/c1"), (r.status_code, r.text))
base = B + "/consumers/billing/instances/c1"
r = requests.post(base + "/subscription", auth=SHOP, headers=V2, data=json.dumps({"topics": ["t"]}))
check("subscription is taken (204)", r.status_code == 204, (r.status_code, r.text))
r = requests.get(base + "/subscription", auth=SHOP, headers=V2)
check("and read back", r.ok and r.json() == {"topics": ["t"]}, r.text)
got = []
for _ in range(20):
    r = requests.get(base + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
    if r.ok:
        got += r.json()
    if len(got) >= 12:
        break
    time.sleep(0.2)
keys = sorted((g["partition"], g["value"]["i"]) for g in got)
check("records of all four partitions, both shards', each once, the value as JSON", keys == sorted((p, i) for p in range(4) for i in (1, 2, 3)), keys)
check("each with topic, key, partition and offset", all(g["topic"] == "t" and g["key"] == "k%d" % g["partition"] and isinstance(g["offset"], int) for g in got), got[:2])
r = requests.get(base + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
check("nothing more once read", r.ok and r.json() == [], r.text[:200])
r = requests.post(base + "/offsets", auth=SHOP, headers=V2, data=json.dumps({}))
check("POST offsets commits what was read (200)", r.status_code in (200, 204), (r.status_code, r.text))
r = requests.post(base + "/positions/beginning", auth=SHOP, headers=V2, data=json.dumps({"partitions": [{"topic": "t", "partition": 2}]}))
check("seek to the beginning of partition 2 (204)", r.status_code == 204, (r.status_code, r.text))
again = []
for _ in range(10):
    r = requests.get(base + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
    again += r.json() if r.ok else []
    if len(again) >= 3:
        break
    time.sleep(0.2)
check("and partition 2's three come again", sorted(g["value"]["i"] for g in again if g["partition"] == 2) == [1, 2, 3] and all(g["partition"] == 2 for g in again), again)
r = requests.get(base + "/records", auth=EVE, headers={"Accept": "application/vnd.kafka.json.v2+json"})
check("another principal may not read the instance", r.status_code in (403, 404), r.status_code)
r = requests.delete(base, auth=EVE, headers=V2)
check("nor delete it", r.status_code in (403, 404), r.status_code)
# binary format
r = requests.post(B + "/consumers/bin", auth=SHOP, headers=V2, data=json.dumps({"name": "b1", "format": "binary", "auto.offset.reset": "earliest"}))
bb = B + "/consumers/bin/instances/b1"
requests.post(bb + "/subscription", auth=SHOP, headers=V2, data=json.dumps({"topics": ["t"]}))
bins = []
for _ in range(20):
    r = requests.get(bb + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.binary.v2+json"})
    bins += r.json() if r.ok else []
    if len(bins) >= 12:
        break
    time.sleep(0.2)
check("the binary format gives base64 keys and values", len(bins) == 12 and all(json.loads(base64.b64decode(g["value"]))["p"] == g["partition"] for g in bins), bins[:2])
r = requests.delete(base, auth=SHOP, headers=V2)
check("DELETE the instance (204)", r.status_code == 204, (r.status_code, r.text))
r = requests.get(base + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
check("and it is gone (404, 40403)", r.status_code == 404 and r.json().get("error_code") == 40403, (r.status_code, r.text))
# A commit is answered once the group's shard has it, with Confluent's body (200, {"offsets":[]}: kafka-rest's
# commitOffsets commits synchronously): read back at once, the offset is there; and one the shard refuses (a Kafka
# client's group) is an error, not a 200 for what was never committed.
def as_json(r):
    try:
        return r.json()
    except ValueError:
        return None
def instance(group, name):
    requests.post(B + "/consumers/" + group, auth=SHOP, headers=V2, data=json.dumps(
        {"name": name, "format": "json", "auto.offset.reset": "earliest", "auto.commit.enable": "false"}))
    base = B + "/consumers/%s/instances/%s" % (group, name)
    requests.post(base + "/subscription", auth=SHOP, headers=V2, data=json.dumps({"topics": ["t"]}))
    return base
rb = instance("readback", "r1")
recs, end = [], time.time() + 20
while time.time() < end and not recs:
    r = requests.get(rb + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
    recs = (as_json(r) or []) if r.status_code == 200 else []
check("the readback instance reads a record", recs, r.text[:200])
part, off = (recs[0]["partition"], recs[0]["offset"]) if recs else (0, 0)
r = requests.post(rb + "/offsets", auth=SHOP, headers=V2,
                  data=json.dumps({"offsets": [{"topic": "t", "partition": part, "offset": off}]}))
check("a commit is answered 200 with {\"offsets\":[]}, as Confluent's REST Proxy answers it",
      r.status_code == 200 and as_json(r) == {"offsets": []}, (r.status_code, r.text))
r = requests.get(rb + "/offsets", auth=SHOP, headers=V2, data=json.dumps({"partitions": [{"topic": "t", "partition": part}]}))
got = [o.get("offset") for o in ((as_json(r) or {}) if r.status_code == 200 else {}).get("offsets", [])]
check("read back at once, the committed offset is the next after the one consumed", got == [off + 1], (r.status_code, r.text))
# The Kafka client joins at the group's coordinator, which is the shard that leads its __consumer_offsets partition
# (decided at run time); asked of another shard it is NOT_COORDINATOR, the group then the instance's alone, and its
# commit rightly taken (the row was red so, 1 run in 4).
fc = k.Conn(P)
assert k.sign_in_plain(fc, "eve", "eve-pencil-longer")[0] == 0
_, _, _, cport = k.find_coordinator(fc, "busy")
kc = k.Conn(cport)
assert k.sign_in_plain(kc, "eve", "eve-pencil-longer")[0] == 0
e, gen, _, _, mid, _ = k.join_group(kc, "busy", "")
if e == 79:
    e, gen, _, _, mid, _ = k.join_group(kc, "busy", mid)
check("the Kafka client holds the group busy (joined at its coordinator)", e == 0 and gen >= 1, (e, gen))
bb = instance("busy", "b1")
for _ in range(10):
    r = requests.get(bb + "/records", auth=SHOP, headers={"Accept": "application/vnd.kafka.json.v2+json"})
    if r.status_code == 200 and as_json(r):
        break
r = requests.post(bb + "/offsets", auth=SHOP, headers=V2, data=json.dumps({"offsets": [{"topic": "t", "partition": 0, "offset": 0}]}))
check("a commit the group's shard refuses (a Kafka client's group) is answered an error, not 200", r.status_code >= 400,
      (r.status_code, r.text))
print("end")
PY
)
if [ -x "$KAFKA_HOME/bin/kafka-consumer-groups.sh" ] && command -v java >/dev/null 2>&1; then
    printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="shop" password="shop-pencil-long";\n' > "$T/shop.props"
    out=$("$KAFKA_HOME/bin/kafka-consumer-groups.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/shop.props" --describe --group billing 2>&1)
    n=$(awk '$2=="t" && $4=="3"' <<<"$out" | wc -l)
    [ "$n" = 4 ] && ok || bad "kafka-consumer-groups sees the REST commit: offset 3 on each of the four" "$out"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
