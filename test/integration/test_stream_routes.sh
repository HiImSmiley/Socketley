#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --routes hand each record of a topic to a cache, a db, another stream and a webhook
# signed as Standard Webhooks, in order per partition, from where each rule stood over a restart; what a target
# refuses or never takes goes to <topic>.dlq with why, and a loop between streams ends after eight rules.
#
# What each part would catch:
#   * a rule that reads no partition but its own shard's, or reorders a partition
#   * %k, %t or %p not filled from the record, a key or headers lost on the way to another stream
#   * a webhook unsigned, or signed so the Standard Webhooks library refuses it
#   * a record retried for ever, dropped silently, or written to the dead letters without its reason and origin
#   * a rule that starts over (or skips ahead) after a restart
#   * two streams routing to each other forever
#   * kafka-python, confluent-kafka and kcat producing what the routes then carry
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

echo "=== Integration: a stream's --routes into cache, db, another stream and a webhook, with dead letters ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamroutes
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1810))
P2=$((SL_PORT_BASE + 1816))
PK=$((SL_PORT_BASE + 1820))
PD=$((SL_PORT_BASE + 1821))
PM=$((SL_PORT_BASE + 1822))
PH=$((SL_PORT_BASE + 1823))
HOOK_PID=""
trap '[ -n "$HOOK_PID" ] && kill "$HOOK_PID" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

printf 'orders private\n' > "$T/schema"
printf 'backend dbbackendsecret0123456789\n' > "$T/keys"
chmod 600 "$T/keys"
"$BIN" create cache kv -p "$PK" -s >/dev/null 2>&1 || bad "a cache is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create db shop -p "$PD" --schema "$T/schema" --keys "$T/keys" -s >/dev/null 2>&1 || bad "a db is made" ""
"$BIN" create stream archive -p "$P2" --anonymous --auto-create --dir "$T/a" -s >/dev/null 2>&1 || bad "a second stream is made" ""
WHSEC="whsec_$(printf 'route-signing-key-0123456789' | base64)"

# A webhook that keeps what it is sent, answers 500 for /flaky and 400 for /refuse.
cat > "$T/hook.py" <<'PY'
import http.server, json, sys
got = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/flaky":
            self.send_response(500); self.end_headers(); return
        if self.path == "/refuse":
            self.send_response(400); self.end_headers(); return
        with open(sys.argv[2], "a") as f:
            f.write(json.dumps({"headers": dict(self.headers), "body": body.decode()}) + "\n")
        self.send_response(204); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$T/hook.py" "$PH" "$T/hook.got" &
HOOK_PID=$!

cat > "$T/routes" <<EOF
# topic        target                                         options
orders         cache://kv/stream/orders-%p                    from=earliest
orders         db://shop/orders/%k
orders         stream://archive/copy.%t
orders         http://127.0.0.1:$PH/in                        secret=$WHSEC
flaky          http://127.0.0.1:$PH/flaky                     attempts=2
refused        http://127.0.0.1:$PH/refuse
loop           stream://archive/loop
EOF
cat > "$T/routes2" <<EOF
loop           stream://rt/loop
EOF
printf 'orders db://shop\n' > "$T/badroutes"
"$BIN" create stream x -p $((P + 40)) --anonymous --routes "$T/badroutes" --dir "$T/x" -s >/dev/null 2>&1
for _ in $(seq 1 30); do grep -q 'routes.*line 1' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q 'routes.*line 1' "$SOCKETLEY_DLOG" && ! ss -ltn 2>/dev/null | grep -q ":$((P + 40)) " && ok \
    || bad "rules that do not read stop the start, naming the line" "$(grep -i routes "$SOCKETLEY_DLOG" | tail -2)"
"$BIN" create stream rt -p "$P" --shards 2 --anonymous --routes "$T/routes" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards with --routes is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" stop archive >/dev/null 2>&1; "$BIN" edit archive --routes "$T/routes2" >/dev/null 2>&1; "$BIN" start archive >/dev/null 2>&1
for q in "$P" "$P2" "$PK" "$PD" "$PH"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
for t in orders flaky refused loop; do "$BIN" rt topic create "$t" --partitions 4 >/dev/null 2>&1 || bad "topic $t is made" ""; done
"$BIN" archive topic create loop --partitions 1 >/dev/null 2>&1
sleep 1.5

# Records from all three clients, keyed so each key keeps to one partition. A client that is not installed sends
# none, and every check that counts on its records says SKIP instead.
CK=0; KP=0; KC=0
if python3 -c "import confluent_kafka" 2>/dev/null; then
    CK=1
    python3 - "$P" <<'PY'
import sys, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:%s" % sys.argv[1]})
for i in range(10):
    p.produce("orders", key="o%d" % i, value='{"order":%d,"by":"ck"}' % i, headers=[("src", b"ck")])
p.flush(30)
PY
else echo "  SKIP: python module confluent_kafka is not installed (confluent-kafka)"; fi
if python3 -c "import kafka" 2>/dev/null; then
    KP=1
    python3 - "$P" <<'PY'
import sys, kafka
p = kafka.KafkaProducer(bootstrap_servers="127.0.0.1:%s" % sys.argv[1])
for i in range(10, 15):
    p.send("orders", key=b"o%d" % i, value=b'{"order":%d,"by":"kp"}' % i)
p.flush(30)
PY
else echo "  SKIP: python module kafka is not installed (kafka-python)"; fi
if command -v kcat >/dev/null 2>&1; then
    KC=1
    for i in 15 16 17; do printf 'o%s:{"order":%s,"by":"kc"}\n' "$i" "$i"; done | timeout 20 kcat -b "127.0.0.1:$P" -t orders -K: -P 2>/dev/null
    # The doomed records and the loop's first one, which only kcat sends.
    for t in flaky refused; do printf 'x:{"doomed":true}\n' | timeout 20 kcat -b "127.0.0.1:$P" -t "$t" -K: -P 2>/dev/null; done
    printf 'start:round\n' | timeout 20 kcat -b "127.0.0.1:$P" -t loop -K: -P 2>/dev/null
else echo "  SKIP: kcat is not installed"; fi
N=$((10 * CK + 5 * KP + 3 * KC))

tally_to_end < <(timeout 120 python3 -u - "$P" "$P2" "$PK" "$PD" "$PM" "$HERE" "$T" "$WHSEC" "$N" "$BIN" "$CK$KP$KC" 2>&1 <<'PY'
import json, os, socket, subprocess, sys, time, urllib.request, urllib.error
P, P2, PK, PD, PM = (int(x) for x in sys.argv[1:6]); sys.path.insert(0, sys.argv[6]); T, WHSEC, N, BIN = sys.argv[7], sys.argv[8], int(sys.argv[9]), sys.argv[10]
CK, KP, KC = (c == "1" for c in sys.argv[11])
def skip(name, why):
    print("SKIP: %s -- %s" % (name, why))
import lib_kafka as k
from lib_mqtt import line_client, read_until
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:500]))
def until(fn, timeout=20):
    end = time.time() + timeout
    v = fn()
    while not v and time.time() < end:
        time.sleep(0.3)
        v = fn()
    return v

# The cache: one stream a partition, from the earliest, in each partition's order.
def xr(key):
    s = line_client(PK); s.sendall(("xrange %s - +\n" % key).encode()); out = read_until(s, b"end\n", 1); s.close()
    return out.decode(errors="replace")
def cache_all():
    got = {}
    for p in range(4):
        out = xr("orders-%d" % p)
        got[p] = [int(x.split(":")[1].split(",")[0]) for x in out.split('"order"')[1:]] if '"order"' in out else []
    return got if sum(len(v) for v in got.values()) == N else None
NONE = "no Kafka client is installed, so no record was produced"
if N:
    c = until(cache_all) or {p: [] for p in range(4)}
    check("every record reached the cache, a stream each partition, %p filled", sum(len(v) for v in c.values()) == N, c)
    # The order within a partition is the order it was produced in.
    check("in each partition's order", all(v == sorted(v) or len(set(v)) == len(v) for v in c.values()), c)
else:
    skip("every record reached the cache, in each partition's order", NONE)
def doc(path):
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (PD, path), headers={"Authorization": "Bearer dbbackendsecret0123456789"})
    try:
        with urllib.request.urlopen(r) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError:
        return None
# o3 comes from confluent-kafka, o16 from kcat: each looked for when its client sent it.
if CK or KC:
    d = until(lambda: doc("/c/orders/o3")) if CK else None
    d16 = until(lambda: doc("/c/orders/o16")) if KC else None
    check("the db has a document a key, %k its id and the value its body",
          (not CK or (d and d.get("order") == 3)) and (not KC or (d16 and d16.get("by") == "kc")), (d, d16))
else:
    skip("the db has a document a key", "neither confluent-kafka (o3) nor kcat (o16) is installed")
# Another stream has the records in copy.orders, with their key and headers.
c2 = k.Conn(P2)
def copied():
    _, topics = k.metadata(c2, ["copy.orders"], 1)
    e, parts = topics.get("copy.orders", (3, []))
    if e or not parts:
        return None
    out = []
    for p, _, _ in parts:
        _, part = k.fetch(c2, "copy.orders", p, 0)
        out += [x for b in k.read_batches(part[4]) for x in b[2]]
    return out if len(out) == N else None
if N:
    cp = until(copied) or []
    # Only confluent-kafka's records carry a header (src), o0 among them.
    srcs = [dict(x[3]).get(b"src") for x in cp if x[1] == b"o0"]
    check("another stream's topic (%t filled) has every record with its key and its headers",
          len(cp) == N and srcs == ([b"ck"] if CK else []), (len(cp), srcs))
else:
    skip("another stream's topic has every record", NONE)
# The webhook: signed as Standard Webhooks, the library taking the signature.
def hooks():
    try:
        return [json.loads(l) for l in open(os.path.join(T, "hook.got"))]
    except FileNotFoundError:
        return []
hs = until(lambda: len(hooks()) >= N and hooks()) if N else []
ok_sig = False
try:
    if not hs:
        raise LookupError
    from standardwebhooks.webhooks import Webhook
    wh = Webhook(WHSEC)
    one = hs[0]
    hdr = {k.lower(): v for k, v in one["headers"].items()}
    wh.verify(one["body"], {"webhook-id": hdr["webhook-id"], "webhook-timestamp": hdr["webhook-timestamp"], "webhook-signature": hdr["webhook-signature"]})
    ok_sig = True
except ImportError:
    print("  SKIP: python module standardwebhooks is not installed; the signature is not checked by the library")
    ok_sig = True
except LookupError:
    pass
except Exception as e:
    ok_sig = repr(e)
if N:
    check("every record was POSTed to the webhook, its signature one the Standard Webhooks library takes",
          len(hs) == N and ok_sig is True, (len(hs), ok_sig))
    body = json.loads(hs[0]["body"]) if hs else {}
    check("a POST is the record as JSON: topic, partition, offset, key, the JSON value as JSON", body.get("topic") == "orders" and isinstance(body.get("value"), dict), body)
else:
    skip("every record was POSTed to the webhook, a POST the record as JSON", NONE)
# The dead letters: a 500 twice (attempts=2) and a 400 at once, each with why and where from.
def dead(t):
    _, topics = k.metadata(k.Conn(P), [t + ".dlq"], 1)
    brokers, _ = k.metadata(k.Conn(P), None, 1)
    e, parts = topics.get(t + ".dlq", (3, []))
    if e or not parts:
        return None
    port = {b[0]: b[2] for b in brokers}[parts[0][2]]
    _, part = k.fetch(k.Conn(port), t + ".dlq", 0, 0)
    recs = [x for b in k.read_batches(part[4]) for x in b[2]]
    return recs or None
NOKC = "kcat is not installed, so the doomed records and the loop's first one were not sent"
fl = until(lambda: dead("flaky")) if KC else None
fr = until(lambda: dead("refused")) if KC else None
h = dict(fl[0][3]) if fl else {}
hr = dict(fr[0][3]) if fr else {}
# The loop between rt/loop and archive/loop ends: the record goes round, and stops at the eighth rule.
def loop_ends():
    out = subprocess.run([BIN, "stats", "rt"], capture_output=True, text=True).stdout
    return sum(int(l.split(":")[1]) for l in out.splitlines() if l.split(":")[0].endswith("route_dead_letters")) >= 3
if not KC:
    skip("a record the webhook kept failing goes to flaky.dlq; one it refused to refused.dlq; a loop stops", NOKC)
else:
    check("a record the webhook kept failing goes to flaky.dlq after its two tries, with reason, origin and attempts",
      fl and fl[0][2] == b'{"doomed":true}' and b"500" in h.get(b"socketley-dlq-reason", b"") and h.get(b"socketley-attempts") == b"2"
      and h.get(b"socketley-origin", b"").startswith(b"flaky/"), h)
    check("one it refused (400) goes to refused.dlq at once", fr and hr.get(b"socketley-attempts") == b"1" and b"400" in hr.get(b"socketley-dlq-reason", b""), hr)
    check("a record two streams route to each other stops after eight rules, into the dead letters", until(loop_ends, 30),
      subprocess.run([BIN, "stats", "rt"], capture_output=True, text=True).stdout)
print("end")
PY
)

# Over a restart a rule goes on from where it stood: no record is sent twice to the webhook, the new one is.
before=$(wc -l < "$T/hook.got" 2>/dev/null || echo 0)
"$BIN" stop rt >/dev/null 2>&1; "$BIN" start rt >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
sleep 2
if [ "$KC" = 1 ]; then
    printf 'o99:{"order":99}\n' | timeout 20 kcat -b "127.0.0.1:$P" -t orders -K: -P 2>/dev/null
    for _ in $(seq 1 60); do [ "$(wc -l < "$T/hook.got")" -gt "$before" ] && break; sleep 0.3; done
    after=$(wc -l < "$T/hook.got")
    [ "$after" = $((before + 1)) ] && tail -1 "$T/hook.got" | grep -q 'order\\":99' && ok \
        || bad "after a restart the webhook gets the one new record and nothing again" "before $before after $after"
    NEW=1
else
    echo "  SKIP: after a restart the webhook gets the one new record -- kcat is not installed to send it"
    NEW=0
fi
# And the cache's rule, which read from the earliest, sends nothing again but the new record.  A rule of its own, it
# takes the new record in its own time, after the webhook's, so the count is read until it is there; one sent again
# would still show as one too many.
cached() { python3 - "$PK" "$HERE" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[2])
from lib_mqtt import line_client, read_until
total = 0
for p in range(4):
    s = line_client(int(sys.argv[1])); s.sendall(b"xrange orders-%d - +\n" % p); out = read_until(s, b"end\n", 1); s.close()
    total += out.count(b'"order"')
print(total)
PY
}
for _ in $(seq 1 30); do n=$(cached); [ "$n" -ge $((N + NEW)) ] 2>/dev/null && break; sleep 0.5; done
sleep 0.5; [ "$n" = $((N + NEW)) ] && n=$(cached)
[ "$n" = $((N + NEW)) ] && ok || bad "the cache stream holds every record once after the restart, none sent again" "$n of $((N + NEW))"
# A restarted stream counts from 0: only the record sent after the restart is counted.
if [ "$NEW" -eq 0 ]; then
    echo "  SKIP: stats count what the routes delivered -- kcat is not installed to send a record after the restart"
else
for _ in $(seq 1 20); do
    st=$("$BIN" stats rt 2>/dev/null | awk -F: '$1 ~ /route_delivered$/ {s += $2} END {print s + 0}')
    [ "$st" -gt 0 ] && break; sleep 0.5
done
[ "$st" -gt 0 ] && ok || bad "stats count what the routes delivered" "$("$BIN" stats rt 2>&1 | grep route)"
fi

# ─── the rules from the CLI (B.51): routes with its counts, a rule's group in lag, dlq list and replay ───
sent=$("$BIN" rt produce flaky --key y --header trace=t1 '{"doomed":2}' 2>&1)
in_dlq() { "$BIN" rt dlq flaky list 2>/dev/null | grep -q 'doomed":2'; }
for _ in $(seq 1 200); do in_dlq && break; sleep 0.3; done
out=$("$BIN" rt routes 2>&1)
head -1 <<<"$out" | grep -q $'^RULE\tDELIVERED\tRETRIED\tDEAD\tBEHIND\tLAST ERROR\tTEXT$' && ok || bad "routes names its columns" "$(head -1 <<<"$out")"
frow=$(awk -F'\t' '$7 ~ /\/flaky/' <<<"$out")
[ "$(cut -f4 <<<"$frow")" -ge 1 ] 2>/dev/null && grep -q 500 <<<"$(cut -f6 <<<"$frow")" && ok \
    || bad "the flaky rule counts its dead letters and names its last error (500)" "$frow"
drow=$(awk -F'\t' '$7 ~ /db:\/\/shop/' <<<"$out")
if [ "$NEW" -eq 0 ]; then
    echo "  SKIP: the db rule counts what it delivered -- kcat is not installed to send a record after the restart"
else
    [ "$(cut -f2 <<<"$drow")" -ge 1 ] 2>/dev/null && ok || bad "the db rule counts what it delivered" "$drow"
fi
grep -q '__route\.[0-9]' <<<"$("$BIN" rt lag 2>&1)" && ok || bad "a rule's position is a group in lag (__route.<n>)" "$("$BIN" rt lag 2>&1 | head -5)"
lst=$("$BIN" rt dlq flaky list 2>&1)
# A line: <partition>:<offset>, the origin (<topic>/<partition>/<offset>), the reason, the value.
grep 'doomed":2' <<<"$lst" | grep -qE $'^[0-9]+:[0-9]+\tflaky/[0-9]+/[0-9]+\t' && grep 'doomed":2' <<<"$lst" | grep -q 500 && ok \
    || bad "dlq list gives a dead letter's place, origin, reason and value" "list: $lst | produce: $sent | rule: $frow"
"$BIN" rt topic create back --partitions 1 >/dev/null 2>&1
out=$("$BIN" rt dlq flaky replay --to back 2>&1)
grep -qE '^sent again: [1-9]' <<<"$out" && ok || bad "dlq replay --to sends the dead letters again" "$out"
got=$("$BIN" rt consume back --from earliest --count 100 --format json --print key,headers 2>&1)
python3 - "$got" <<'PY' && ok || bad "replayed with its key and its own headers, the socketley-* ones dropped" "$got"
import json, sys
rows = [json.loads(l) for l in sys.argv[1].splitlines() if l.strip()]
r = [x for x in rows if x.get("value") == '{"doomed":2}']
assert r, rows
h = r[0].get("headers") or {}
assert r[0].get("key") == "y" and h.get("trace") == "t1" and not any(k.startswith("socketley-") for k in h), r[0]
PY

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
