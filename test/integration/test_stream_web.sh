#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --web: Confluent's REST Proxy v3 and v2 (topics, partitions, produce in its JSON, binary and streaming
# forms), server-sent events of a topic with resumption, and the webhook inbox signed as Standard Webhooks, GitHub,
# Stripe and Shopify sign -- on a stream of two shards, each partition written and read at the shard that leads it.
#
# What each part would catch:
#   * a REST answer in another shape than Confluent's, so a client of the REST Proxy cannot read it
#   * a record produced over HTTP not on the partition its key or number names, or not readable by a Kafka client
#   * a stream that misses records of the other shard's partition, repeats some on resumption, or ignores its key
#   * a webhook let in with a wrong, missing or stale signature, or turned away with the right one
#   * the inbox's secret shown by DescribeConfigs
#   * --web without signing in, a wrong password taken, a write the ACL refuses taken, a page of another origin let in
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

echo "=== Integration: a stream's --web (REST Proxy, server-sent events, webhooks) ==="
command -v python3 >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 || { echo "  SKIP: python3 and curl are required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamweb
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1790))
W=$((SL_PORT_BASE + 1795))
PS=$((SL_PORT_BASE + 1796))
WS=$((SL_PORT_BASE + 1799))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream wb -p "$P" --shards 2 --anonymous --web "$W" --origins https://shop.test --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards with --web is made" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'pencil\n' | "$BIN" mqtt-passwd "$T/users" shop >/dev/null 2>&1
printf 'pencil\n' | "$BIN" mqtt-passwd "$T/users" reader >/dev/null 2>&1
printf 'allow User:shop all topic:*\nallow User:shop all cluster\nallow User:reader read topic:*\nallow User:reader describe topic:*\n' > "$T/acl"
"$BIN" create stream sec -p "$PS" --users "$T/users" --acl "$T/acl" --web "$WS" --dir "$T/s" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --users, --acl and --web is made" "$(tail -3 "$SOCKETLEY_DLOG")"
out=$("$BIN" create stream clash -p $((P + 20)) --anonymous --web $((P + 20)) --dir "$T/c" 2>&1)
grep -q 'is a Kafka port of this stream' <<<"$out" && ok || bad "--web on the Kafka port is refused" "$out"
for q in "$W" "$WS" "$P"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$q " && break; sleep 0.1; done; done
ss -ltn 2>/dev/null | grep -q "127.0.0.1:$W " && ok || bad "--web listens on 127.0.0.1" "$(ss -ltn | grep ":$W ")"
show=$("$BIN" show wb 2>&1)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d.get("web")=='"$W"' and d.get("origins")=="https://shop.test"' "$show" \
    2>/dev/null && ok || bad "show keeps web and origins" "$show"

tally_to_end < <(timeout 240 python3 -u - "$W" "$P" "$WS" "$HERE" 2>&1 <<'PY'
import base64, hashlib, hmac, json, sys, threading, time
import requests
W, P, WS = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]); sys.path.insert(0, sys.argv[4])
import lib_kafka as k
B = "http://127.0.0.1:%d" % W
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))

# ─── v3 ─────────────────────────────────────────────────────────────────────
r = requests.get(B + "/v3/clusters")
cl = r.json()["data"][0] if r.ok else {}
cid = cl.get("cluster_id")
check("GET /v3/clusters names the cluster as a KafkaCluster", r.status_code == 200 and cl.get("kind") == "KafkaCluster" and cid, r.text)
V3 = B + "/v3/clusters/%s" % cid
r = requests.post(V3 + "/topics", json={"topic_name": "orders", "partitions_count": 4, "configs": [{"name": "retention.ms", "value": "86400000"}]})
check("POST /v3/.../topics makes a topic of four partitions: 201 KafkaTopic", r.status_code == 201 and r.json().get("partitions_count") == 4, r.text)
r = requests.post(V3 + "/topics", json={"topic_name": "orders", "partitions_count": 4})
check("and again is 409", r.status_code == 409, (r.status_code, r.text))
time.sleep(0.5)
r = requests.get(V3 + "/topics")
# The stream's own socketley.* topics (the audit of that create) are listed beside it, as Kafka lists its internal ones.
own = lambda names: [n for n in names if not n.startswith("socketley.")]
check("GET .../topics lists it", r.ok and own(t["topic_name"] for t in r.json()["data"]) == ["orders"], r.text)
r = requests.get(V3 + "/topics/orders/partitions")
leaders = [p["leader"]["related"].rsplit("/", 1)[1] for p in r.json().get("data", [])] if r.ok else []
check("GET .../partitions names four, led by both shards' brokers", len(leaders) == 4 and set(leaders) == {"0", "1"}, r.text)
r = requests.get(V3 + "/topics/nosuch")
check("an unknown topic is 404 with Confluent's 40403", r.status_code == 404 and r.json().get("error_code") == 40403, r.text)
r = requests.get(B + "/v3/clusters/wrong")
check("an unknown cluster is 404", r.status_code == 404, r.text)

def v3_produce(body, **kw):
    return requests.post(V3 + "/topics/orders/records", data=body if isinstance(body, (str, bytes)) else json.dumps(body),
                         headers={"Content-Type": "application/json"}, **kw)
r = v3_produce({"partition_id": 1, "key": {"type": "STRING", "data": "k1"}, "value": {"type": "JSON", "data": {"order": 1}}})
j = r.json() if r.ok else {}
check("a v3 record to partition 1 is answered 200 with its partition and offset",
      j.get("error_code") == 200 and j.get("partition_id") == 1 and j.get("offset") == 0 and j.get("topic_name") == "orders", r.text)
r = v3_produce({"partition_id": 2, "value": {"type": "BINARY", "data": base64.b64encode(b"\x00\x01bin").decode()},
                "headers": [{"name": "h1", "value": base64.b64encode(b"hv").decode()}]})
check("a BINARY value with a header", r.ok and r.json().get("partition_id") == 2, r.text)
stream_body = "".join(json.dumps({"partition_id": p, "value": {"type": "STRING", "data": "s%d" % p}}) for p in (0, 1, 3))
r = v3_produce(stream_body)
lines = [json.loads(l) for l in r.text.splitlines() if l.strip()] if r.ok else []
check("three records in one body (the streaming mode) are answered a line each, in order",
      [(l.get("error_code"), l.get("partition_id")) for l in lines] == [(200, 0), (200, 1), (200, 3)], r.text)
r = v3_produce({"value": {"type": "AVRO", "data": {}}})
check("a schema type is refused, naming the registry", r.status_code == 400 and "registry" in r.text, r.text)
# A Kafka client reads them where they landed.
c = k.Conn(P)
_, topics = k.metadata(c, ["orders"], 1)
brokers, _ = k.metadata(c, None, 1)
port_of = {b[0]: b[2] for b in brokers}
lead = {p: l for p, _, l in topics["orders"][1]}
def read(p):
    cc = k.Conn(port_of[lead[p]])
    _, part = k.fetch(cc, "orders", p, 0)
    return [(x[1], x[2]) for b in k.read_batches(part[4]) for x in b[2]]
got = {p: read(p) for p in range(4)}
check("a Kafka client reads each record at its partition, the JSON value as JSON",
      got[1][0] == (b"k1", b'{"order":1}') and got[2] == [(None, b"\x00\x01bin")] and got[0] == [(None, b"s0")]
      and got[3] == [(None, b"s3")], got)

# ─── v2 ─────────────────────────────────────────────────────────────────────
r = requests.get(B + "/topics")
check("v2 GET /topics", r.ok and own(r.json()) == ["orders"], r.text)
r = requests.get(B + "/topics/orders")
check("v2 GET /topics/orders names four partitions with leaders", r.ok and len(r.json()["partitions"]) == 4, r.text)
r = requests.post(B + "/topics/orders", headers={"Content-Type": "application/vnd.kafka.json.v2+json"},
                  data=json.dumps({"records": [{"key": "same", "value": {"n": i}} for i in range(5)]}))
offs = r.json().get("offsets", []) if r.ok else []
check("v2 json records with one key land on one partition, offsets in order",
      len(offs) == 5 and len({o["partition"] for o in offs}) == 1 and [o["offset"] for o in offs] == sorted(o["offset"] for o in offs)
      and r.json().get("value_schema_id") is None, r.text)
r = requests.post(B + "/topics/orders/partitions/3", headers={"Content-Type": "application/vnd.kafka.binary.v2+json"},
                  data=json.dumps({"records": [{"value": base64.b64encode(b"raw").decode()}]}))
check("v2 binary to partition 3", r.ok and r.json()["offsets"][0]["partition"] == 3, r.text)
r = requests.post(B + "/topics/orders", headers={"Content-Type": "application/vnd.kafka.avro.v2+json"}, data="{}")
check("v2 avro is 415", r.status_code == 415, r.text)
r = requests.get(B + "/brokers")
check("v2 GET /brokers names both shards", r.ok and r.json() == {"brokers": [0, 1]}, r.text)

# ─── server-sent events ─────────────────────────────────────────────────────
try:
    import sseclient
except ImportError:
    sseclient = None
SSE_SKIP = "python module sseclient (sseclient-py) is not installed; the stream is read with it"
if sseclient is None:
    for name in ("an SSE stream from earliest gives every record of all four partitions, both shards'",
                 "a JSON value comes as JSON, a key as a string, other bytes as base64",
                 "each event's id names every partition's next position",
                 "resumed with Last-Event-ID it gives only what came after, from both shards, as it comes",
                 "key= keeps to the records of that key"):
        print("SKIP: %s -- %s" % (name, SSE_SKIP))
else:
    def events(url, n, timeout=15, headers=None):
        out = []
        resp = requests.get(url, stream=True, headers=headers or {}, timeout=(5, timeout))
        if resp.status_code != 200:
            return resp.status_code, out
        # A byte at a time: a stream's body runs to the close, so a larger read waits for bytes that may not come.
        client = sseclient.SSEClient(resp.iter_content(chunk_size=1))
        deadline = time.time() + timeout
        try:
            for e in client.events():
                if e.event == "record":
                    out.append((e.id, json.loads(e.data)))
                if len(out) >= n or time.time() > deadline:
                    break
        except requests.exceptions.RequestException:
            pass
        resp.close()
        return 200, out
    st, evs = events(B + "/~sse/orders?from=earliest", 11)
    parts = sorted({e[1]["partition"] for e in evs})
    check("an SSE stream from earliest gives every record of all four partitions, both shards'", st == 200 and len(evs) == 11 and parts == [0, 1, 2, 3],
          (st, len(evs), parts))
    check("a JSON value comes as JSON, a key as a string, other bytes as base64",
          any(e[1]["value"] == {"order": 1} and e[1]["key"] == "k1" for e in evs) and
          any(e[1]["value"] == {"base64": base64.b64encode(b"\x00\x01bin").decode()} for e in evs), [e[1] for e in evs][:3])
    last_id = evs[-1][0] if evs else ""
    check("each event's id names every partition's next position", last_id.count("-") == 4, last_id)
    def later():
        time.sleep(1.0)
        requests.post(V3 + "/topics/orders/records", data=json.dumps({"partition_id": 0, "value": {"type": "STRING", "data": "after"}}),
                      headers={"Content-Type": "application/json"})
        requests.post(V3 + "/topics/orders/records", data=json.dumps({"partition_id": 1, "value": {"type": "STRING", "data": "after1"}}),
                      headers={"Content-Type": "application/json"})
    threading.Thread(target=later).start()
    st, evs2 = events(B + "/~sse/orders", 2, headers={"Last-Event-ID": last_id})
    check("resumed with Last-Event-ID it gives only what came after, from both shards, as it comes",
          sorted(e[1]["value"] for e in evs2) == ["after", "after1"], [e[1] for e in evs2])
    # key= is the key's bytes, which for a v2 JSON key are its JSON, the quotes with it.
    st, evs3 = events(B + "/~sse/orders?from=earliest&key=%22same%22", 5)
    check("key= keeps to the records of that key", len(evs3) == 5 and all(e[1]["key"] == "same" for e in evs3), [e[1]["key"] for e in evs3])
r = requests.get(B + "/~sse/nosuch")
check("a stream of an unknown topic is 404", r.status_code == 404)
r = requests.get(B + "/v3/clusters", headers={"Origin": "https://evil.test"})
check("a page of an origin --origins does not name is refused", r.status_code == 403, r.status_code)
r = requests.options(B + "/v3/clusters", headers={"Origin": "https://shop.test", "Access-Control-Request-Method": "POST"})
check("a preflight from --origins is answered for it", r.status_code == 204 and r.headers.get("Access-Control-Allow-Origin") == "https://shop.test", r.headers)

# ─── the signed-in stream ───────────────────────────────────────────────────
S = "http://127.0.0.1:%d" % WS
r = requests.get(S + "/topics")
check("--web of a stream with --users asks to sign in (401, Basic)", r.status_code == 401 and "Basic" in r.headers.get("WWW-Authenticate", ""), r.headers)
r = requests.get(S + "/topics", auth=("shop", "wrong"))
check("a wrong password is 401", r.status_code == 401)
r = requests.get(S + "/v3/clusters", auth=("shop", "pencil"))
scid = r.json()["data"][0]["cluster_id"] if r.ok else ""
r = requests.post(S + "/v3/clusters/%s/topics" % scid, auth=("shop", "pencil"), json={"topic_name": "t", "partitions_count": 1})
check("shop, whom the ACL lets, makes a topic", r.status_code == 201, r.text)
time.sleep(0.5)
r = requests.post(S + "/topics/t", auth=("reader", "pencil"), headers={"Content-Type": "application/vnd.kafka.json.v2+json"},
                  data=json.dumps({"records": [{"value": 1}]}))
check("reader, whom it lets read only, is refused the write per record", r.ok and r.json()["offsets"][0]["error_code"] == 403, r.text)
r = requests.post(S + "/topics/t", auth=("shop", "pencil"), headers={"Content-Type": "application/vnd.kafka.json.v2+json"},
                  data=json.dumps({"records": [{"value": 1}]}))
check("and shop's is taken", r.ok and r.json()["offsets"][0]["error_code"] is None, r.text)
if sseclient is None:
    print("SKIP: reader follows it by SSE -- " + SSE_SKIP)
else:
    st, evs4 = events(S + "/~sse/t?from=earliest", 1, headers={"Authorization": "Basic " + base64.b64encode(b"reader:pencil").decode()})
    check("reader follows it by SSE", st == 200 and [e[1]["value"] for e in evs4] == [1], (st, evs4))
print("end")
PY
)

# ─── the webhook inbox ──────────────────────────────────────────────────────
WH_SECRET="whsec_$(printf 'standard-secret-0123456789' | base64)"
"$BIN" wb topic create std --partitions 1 --config inbox=standard --config "inbox.secret=$WH_SECRET" >/dev/null 2>&1 || bad "topic std is made" ""
"$BIN" wb topic create gh --partitions 1 --config inbox=hmac --config inbox.header=X-Hub-Signature-256 --config inbox.prefix=sha256= \
    --config inbox.secret=github-secret --config inbox.key-header=X-GitHub-Delivery >/dev/null 2>&1 || bad "topic gh is made" ""
"$BIN" wb topic create stripe --partitions 1 --config inbox=hmac --config inbox.header=Stripe-Signature --config inbox.fields=t,v1 \
    --config inbox.secret=whsec_stripesecret >/dev/null 2>&1 || bad "topic stripe is made" ""
"$BIN" wb topic create shopify --partitions 1 --config inbox=hmac --config inbox.header=X-Shopify-Hmac-Sha256 --config inbox.encoding=base64 \
    --config inbox.secret=shopify-secret >/dev/null 2>&1 || bad "topic shopify is made" ""
"$BIN" wb topic create plain --partitions 1 >/dev/null 2>&1
tally_to_end < <(timeout 120 python3 -u - "$W" "$P" "$HERE" "$WH_SECRET" 2>&1 <<'PY'
import base64, hashlib, hmac, json, sys, time
import requests
W, P, WH = int(sys.argv[1]), int(sys.argv[2]), sys.argv[4]; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
B = "http://127.0.0.1:%d" % W
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
body = json.dumps({"type": "order.paid", "id": 4711})
try:
    from standardwebhooks.webhooks import Webhook
    from datetime import datetime, timezone
    wh = Webhook(WH)
    now = datetime.now(tz=timezone.utc)
    sig = wh.sign("msg_1", now, body)
    hdr = {"webhook-id": "msg_1", "webhook-timestamp": str(int(now.timestamp())), "webhook-signature": sig}
    r = requests.post(B + "/~in/std?key=order-4711", data=body, headers=hdr)
    check("Standard Webhooks (its own library's signature) is taken into the topic", r.status_code == 200 and r.json().get("offset") == 0, r.text)
    bad = dict(hdr, **{"webhook-signature": "v1," + base64.b64encode(b"x" * 32).decode()})
    check("a wrong signature is 401", requests.post(B + "/~in/std", data=body, headers=bad).status_code == 401)
    old = datetime.fromtimestamp(now.timestamp() - 3600, tz=timezone.utc)
    stale = {"webhook-id": "msg_2", "webhook-timestamp": str(int(old.timestamp())), "webhook-signature": wh.sign("msg_2", old, body)}
    check("a signature an hour old is 401", requests.post(B + "/~in/std", data=body, headers=stale).status_code == 401)
    check("a changed body is 401", requests.post(B + "/~in/std", data=body + " ", headers=hdr).status_code == 401)
except ImportError:
    print("  SKIP: python module standardwebhooks is not installed; the Standard Webhooks arm did not run")
# GitHub signs with X-Hub-Signature-256: sha256=<hex> over the body (no library of GitHub's in Python; its documented
# computation).
gh = "sha256=" + hmac.new(b"github-secret", body.encode(), hashlib.sha256).hexdigest()
r = requests.post(B + "/~in/gh", data=body, headers={"X-Hub-Signature-256": gh, "X-GitHub-Event": "push", "X-GitHub-Delivery": "d-1"})
check("GitHub's X-Hub-Signature-256 is taken, keyed by its delivery id", r.status_code == 200, r.text)
check("without the sha256= prefix it is 401",
      requests.post(B + "/~in/gh", data=body, headers={"X-Hub-Signature-256": gh[7:]}).status_code == 401)
try:
    import stripe
    t = int(time.time())
    sig = stripe.WebhookSignature._compute_signature("%d.%s" % (t, body), "whsec_stripesecret")
    header = "t=%d,v1=%s" % (t, sig)
    r = requests.post(B + "/~in/stripe", data=body, headers={"Stripe-Signature": header})
    check("Stripe's Stripe-Signature (its library's computation) is taken", r.status_code == 200, r.text)
    check("with another t= it is 401",
          requests.post(B + "/~in/stripe", data=body, headers={"Stripe-Signature": "t=%d,v1=%s" % (t - 1, sig)}).status_code == 401)
except ImportError:
    print("  SKIP: python module stripe is not installed; the Stripe arm did not run")
sh = base64.b64encode(hmac.new(b"shopify-secret", body.encode(), hashlib.sha256).digest()).decode()
r = requests.post(B + "/~in/shopify", data=body, headers={"X-Shopify-Hmac-Sha256": sh, "X-Shopify-Topic": "orders/paid"})
check("Shopify's X-Shopify-Hmac-Sha256 (base64) is taken", r.status_code == 200, r.text)
check("a topic without an inbox takes no webhook (404)", requests.post(B + "/~in/plain", data=body).status_code == 404)
# What came in, as a Kafka client reads it: the body as the value, the key and the sender's headers.
c = k.Conn(P)
brokers, topics = k.metadata(c, ["std", "gh"], 1)
port_of = {b[0]: b[2] for b in brokers}
def first(t):
    lead = {p: l for p, _, l in topics[t][1]}[0]
    _, part = k.fetch(k.Conn(port_of[lead]), t, 0, 0)
    recs = [x for b in k.read_batches(part[4]) for x in b[2]]
    return recs[0] if recs else None
rec = first("gh")
check("the webhook is a record: its body the value, the delivery id the key, the event a header",
      rec and rec[2] == body.encode() and rec[1] == b"d-1" and (b"x-github-event", b"push") in rec[3], rec)
# DescribeConfigs never shows the secret.
w = k.W(True)
w.count(1).i8(2).string("gh").count(1).string("inbox.secret").tags().i8(0).i8(0).tags()
r = c.call(32, 4, w.b, flexible=True)
r.i32()
def cfg():
    name = r.string(); val = r.string(); r.i8(); r.i8(); sens = r.i8()
    r.array(lambda: (r.string(), r.string(), r.i8(), r.tags())); r.i8(); r.string(); r.tags()
    return name, val, sens
res = r.array(lambda: (r.i16(), r.string(), r.i8(), r.string(), r.array(cfg), r.tags())[4])
check("DescribeConfigs names inbox.secret sensitive, without its value", res and res[0] == [("inbox.secret", None, 1)], res)
print("end")
PY
)
"$BIN" wb topic show gh 2>&1 | grep -q 'inbox.secret=(set)' && ok || bad "topic show says the secret is set, not what it is" "$("$BIN" wb topic show gh 2>&1)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
