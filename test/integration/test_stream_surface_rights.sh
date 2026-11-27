#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# What a signed-in client of a stream's --web and --nats may not do, each driven as that client would: curl, nats-py, a
# WebSocket by hand and Kafka's protocol by hand.
#
# What each part would catch:
#   * a REST v3 CreateTopics setting whose value holds a line end becoming a second setting, the operator's `source`
#   * NATS over --web's /~nats opened before the client's address is known: wrong passwords never counted
#   * a JetStream stream taking subjects its maker may not read, a name no topic may have, a body that is no JSON
#   * a wildcard subscription reaching a subject a deny names
#   * a push consumer delivering to a subject its maker may not write
#   * a NATS connection outliving its --users line, or never saying CONNECT
#   * pulls waiting without a bound
#   * a REST consumer committing or seeking a topic it did not subscribe
#   * the broker's settings described, and every stream listed, to one the ACL lets see neither
#   * a delegation token renewed for a period that runs over
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: what a stream's web and NATS clients may not do ==="
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }
python3 -c 'import nats' 2>/dev/null || { echo "  SKIP: python module nats (nats-py) is required"; exit 0; }
daemon_isolate streamsurface
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1923))
W=$((SL_PORT_BASE + 1924))
N=$((SL_PORT_BASE + 1904))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

for u in shop:shop-pencil-long a:a-pencil-longer b:b-pencil-longer bob:bob-pencil-long rest:rest-pencil-long tmp:tmp-pencil-longer; do
    printf '%s\n' "${u#*:}" | "$BIN" stream passwd "$T/users" "${u%%:*}" >/dev/null 2>&1 || bad "an account is written" "$u"
done
cat > "$T/acl" <<'EOF'
allow User:shop all topic:*
allow User:shop all group:*
allow User:shop all cluster
allow User:a all topic:nats.a*
allow User:a all topic:a.*
allow User:a all topic:$JS.*
allow User:a all topic:_INBOX.*
allow User:b all topic:b.*
allow User:b all topic:_INBOX.*
allow User:b write topic:$JS.API.STREAM.NAMES
allow User:bob read topic:*
deny User:bob read topic:geheim
allow User:rest read topic:t
allow User:rest read group:g
allow User:tmp read topic:feed.*
EOF
"$BIN" create stream sr -p "$P" --web "$W" --nats "$N" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --web, --nats, --users and --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$W" "$N"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" sr topic create t --partitions 1 >/dev/null 2>&1
"$BIN" sr topic create geheim --partitions 1 >/dev/null 2>&1

# ─── REST v3: a setting is one line ─────────────────────────────────────────
ID=$(curl -s -u shop:shop-pencil-long "http://127.0.0.1:$W/v3/clusters" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0]["cluster_id"])' 2>/dev/null)
printf 'secretline\n' > "$T/other-key"
body=$(python3 -c 'import json,sys; print(json.dumps({"topic_name":"inj","partitions_count":1,"configs":[{"name":"retention.ms","value":"60000\nsource=https://db.example.test\nsource.collection=c\nsource.key="+sys.argv[1]}]}))' "$T/other-key")
code=$(curl -s -o "$T/inj.out" -w '%{http_code}' -u shop:shop-pencil-long -H 'Content-Type: application/json' -d "$body" \
    "http://127.0.0.1:$W/v3/clusters/$ID/topics")
[ "$code" = 400 ] && ok || bad "a setting whose value holds a line end is refused (400)" "$code $(head -c 200 "$T/inj.out")"
"$BIN" sr topic show inj 2>&1 | grep -q 'source' && bad "and no topic follows a source a web client named" "$("$BIN" sr topic show inj 2>&1 | head -8)" || ok
body=$(python3 -c 'import json; print(json.dumps({"topic_name":"inj2","configs":[{"name":"x\nsource","value":"https://db.example.test"}]}))')
code=$(curl -s -o /dev/null -w '%{http_code}' -u shop:shop-pencil-long -H 'Content-Type: application/json' -d "$body" \
    "http://127.0.0.1:$W/v3/clusters/$ID/topics")
[ "$code" = 400 ] && ok || bad "a setting whose name holds a line end is refused too" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -u shop:shop-pencil-long -H 'Content-Type: application/json' \
    -d '{"topic_name":"fine","partitions_count":1,"configs":[{"name":"retention.ms","value":"60000"}]}' \
    "http://127.0.0.1:$W/v3/clusters/$ID/topics")
[ "$code" = 201 ] && "$BIN" sr topic show fine 2>&1 | grep -q 'retention.ms=60000' && ok \
    || bad "a setting of one line is still taken" "$code $("$BIN" sr topic show fine 2>&1 | head -5)"

# ─── REST consumers: only what the instance subscribed ──────────────────────
RJ=(-u rest:rest-pencil-long -H 'Content-Type: application/vnd.kafka.v2+json')
curl -s "${RJ[@]}" -d '{"name":"i1","format":"json"}' "http://127.0.0.1:$W/consumers/g" >/dev/null
code=$(curl -s -o /dev/null -w '%{http_code}' "${RJ[@]}" -d '{"topics":["t"]}' "http://127.0.0.1:$W/consumers/g/instances/i1/subscription")
[ "$code" = 204 ] && ok || bad "a REST consumer subscribes the topic it may read" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' "${RJ[@]}" -d '{"offsets":[{"topic":"geheim","partition":0,"offset":5}]}' \
    "http://127.0.0.1:$W/consumers/g/instances/i1/offsets")
[ "$code" = 422 ] && ok || bad "an offset for a topic the instance did not subscribe is refused (422)" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' "${RJ[@]}" -d '{"offsets":[{"topic":"nosuch","partition":7,"offset":5}]}' \
    "http://127.0.0.1:$W/consumers/g/instances/i1/positions")
[ "$code" = 422 ] && ok || bad "a position for a topic that is none is refused (422)" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' "${RJ[@]}" -d '{"offsets":[{"topic":"t","partition":0,"offset":0}]}' \
    "http://127.0.0.1:$W/consumers/g/instances/i1/offsets")
[ "$code" = 200 ] && ok || bad "an offset for the subscribed topic is committed" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' "${RJ[@]}" -d '{"offsets":[{"topic":"t","partition":0,"offset":0}]}' \
    "http://127.0.0.1:$W/consumers/g/instances/i1/positions")
[ "$code" = 204 ] && ok || bad "and a position for it is set" "$code"

# ─── NATS, JetStream, the WebSocket and Kafka by hand ───────────────────────
tally_to_end < <(timeout 150 python3 -u - "$N" "$W" "$P" "$HERE" "$T/users" 2>&1 <<'PY'
import asyncio, base64, json, os, socket, struct, sys, time
import nats
from nats.js.api import ConsumerConfig, AckPolicy
from nats.js.errors import APIError
N, W, P, USERS = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[5]
sys.path.insert(0, sys.argv[4])
import lib_kafka as k
URL = "nats://127.0.0.1:%d" % N
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)

# A client that never says CONNECT: PING is answered, and after ten seconds it is let go.
idle = socket.create_connection(("127.0.0.1", N), timeout=5)
idle.recv(4096)
idle.sendall(b"PING\r\n")
check("a client not signed in is answered PONG", b"PONG" in idle.recv(4096))
idle_since = time.time()

# NATS over --web's WebSocket, signing in by CONNECT, from the client the entrance names.
def ws_connect(forwarded, user, pw):
    s = socket.create_connection(("127.0.0.1", W), timeout=5)
    s.sendall(("GET /~nats HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Forwarded-For: %s\r\n\r\n"
               % (base64.b64encode(os.urandom(16)).decode(), forwarded)).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(4096)
        if not d:
            return "closed"
        buf += d
    payload = ('CONNECT {"verbose":true,"user":"%s","pass":"%s"}\r\nPING\r\n' % (user, pw)).encode()
    mask = os.urandom(4)
    s.sendall(bytes([0x82, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
    got, end = buf.split(b"\r\n\r\n", 1)[1], time.time() + 5
    while time.time() < end and b"PONG" not in got and b"-ERR" not in got:
        try:
            d = s.recv(4096)
        except OSError:
            break
        if not d:
            break
        got += d
    s.close()
    return "in" if b"PONG" in got else "refused" if b"-ERR" in got else "nothing"
check("NATS over /~nats signs in with the right password", ws_connect("10.5.5.5", "shop", "shop-pencil-long") == "in")
for i in range(10):
    ws_connect("10.5.5.5", "shop", "wrong-%d" % i)
r = ws_connect("10.5.5.5", "shop", "shop-pencil-long")
check("after ten wrong passwords over /~nats the client is barred, the right one too", r == "refused", r)
r = ws_connect("10.6.6.6", "shop", "shop-pencil-long")
check("and another client still signs in", r == "in", r)

async def conn(user, pw, errs=None):
    async def on_err(e):
        if errs is not None:
            errs.append(str(e))
    return await nats.connect(URL, user=user, password=pw, allow_reconnect=False, max_reconnect_attempts=0,
                              connect_timeout=5, error_cb=on_err)

async def main():
    a = await conn("a", "a-pencil-longer")
    js = a.jetstream(timeout=5)
    # A stream takes what is published to its subjects: only subjects its maker may read.
    try:
        await js.add_stream(name="a1", subjects=["b.>"])
        check("a stream over another's subjects is refused", False, "made")
    except APIError as e:
        check("a stream over another's subjects is refused", e.code == 403, e)
    try:
        await js.add_stream(name="a2", subjects=["a.>"])
        check("a stream over its maker's own subjects is made", True)
    except Exception as e:
        check("a stream over its maker's own subjects is made", False, repr(e))
    try:
        await js.add_stream(name="a" + "x" * 300, subjects=["a.long"])
        check("a stream whose topic name no topic may have is refused", False, "made")
    except APIError as e:
        check("a stream whose topic name no topic may have is refused", e.code == 400, e)
    except Exception as e:
        check("a stream whose topic name no topic may have is refused", False, repr(e))
    r = await a.request("$JS.API.STREAM.CREATE.abad", b"this is no json", timeout=5)
    check("a stream whose body is no JSON is refused", json.loads(r.data).get("error", {}).get("code") == 400, r.data)

    # A push consumer's messages are published by the broker: only to a subject its maker may write.
    try:
        await js.add_consumer("a2", ConsumerConfig(deliver_subject="b.cmd", ack_policy=AckPolicy.NONE))
        check("a push consumer delivering to another's subject is refused", False, "made")
    except APIError as e:
        check("a push consumer delivering to another's subject is refused", e.code == 403, e)
    try:
        await js.add_consumer("a2", ConsumerConfig(deliver_subject="a.out", ack_policy=AckPolicy.NONE))
        check("one delivering to its maker's own subject is made", True)
    except Exception as e:
        check("one delivering to its maker's own subject is made", False, repr(e))

    # Pulls waiting: 512 a consumer, the next told so.
    await js.add_consumer("a2", ConsumerConfig(durable_name="p", ack_policy=AckPolicy.EXPLICIT))
    inbox = a.new_inbox()
    full = []
    async def on_status(m):
        if m.headers and m.headers.get("Status") == "409":
            full.append(m)
    await a.subscribe(inbox, cb=on_status)
    await a.flush()
    for _ in range(600):
        await a.publish("$JS.API.CONSUMER.MSG.NEXT.a2.p", b'{"batch":1}', reply=inbox)
    await a.flush()
    await asyncio.sleep(1.0)
    check("past 512 waiting pulls a consumer answers 409 Exceeded MaxWaiting", len(full) == 600 - 512, len(full))

    # A wildcard reaches every subject it matches: one a deny names refuses it.
    shop = await conn("shop", "shop-pencil-long")
    errs = []
    bob = await conn("bob", "bob-pencil-long", errs)
    got = []
    async def on_msg(m):
        got.append(m.subject)
    await bob.subscribe(">", cb=on_msg)
    await bob.subscribe("offen.>", cb=on_msg)
    await bob.flush()
    await shop.publish("geheim", b"s3cret")
    await shop.publish("offen.x", b"hello")
    await shop.flush()
    await asyncio.sleep(0.7)
    check("a subscription to > does not bring what a deny names", "geheim" not in got, got)
    check("and is told so", any("permissions violation" in e.lower() for e in errs), errs)
    check("a wildcard that reaches no denied subject still delivers", got.count("offen.x") == 1, got)

    # Streams are listed to who may see them.
    b = await conn("b", "b-pencil-longer")
    r = await b.request("$JS.API.STREAM.NAMES", b"", timeout=5)
    check("STREAM.NAMES names no stream its asker may not describe", "a2" not in (json.loads(r.data).get("streams") or []), r.data)
    r = await a.request("$JS.API.STREAM.NAMES", b"", timeout=5)
    check("and names its maker's own", "a2" in (json.loads(r.data).get("streams") or []), r.data)

    # An account taken out of --users: its connection ends.
    tmp = await conn("tmp", "tmp-pencil-longer")
    check("an account signs in", tmp.is_connected)
    lines = [l for l in open(USERS).read().splitlines() if not l.startswith("tmp")]
    open(USERS + ".new", "w").write("\n".join(lines) + "\n")
    os.replace(USERS + ".new", USERS)
    end = time.time() + 8
    while time.time() < end and not tmp.is_closed:
        await asyncio.sleep(0.2)
    check("and is let go within seconds of its --users line going", tmp.is_closed)
    check("while another account's connection stays", a.is_connected)
    for c in (a, b, bob, shop):
        await c.close()
asyncio.run(main())

# Kafka by hand: the broker's settings, and a token's renewal.
c = k.Conn(P)
k.sign_in_plain(c, "rest", "rest-pencil-long")
r = c.call(32, 1, k.W().i32(1).i8(4).string("0").i32(-1).i8(0).b)
r.i32(); r.i32()
e = r.i16()
check("the broker's settings are not described to one the ACL gives no describe-configs on the cluster", e == 31, e)
c = k.Conn(P)
k.sign_in_plain(c, "shop", "shop-pencil-long")
r = c.call(32, 1, k.W().i32(1).i8(4).string("0").i32(-1).i8(0).b)
r.i32(); r.i32()
e = r.i16()
check("and are to one it does", e == 0, e)
r = c.call(38, 1, k.W().i32(0).i64(-1).b)
e = r.i16(); r.string(); r.string(); r.i64(); r.i64(); mx = r.i64(); r.string(); hmac = r.bytes_()
check("a delegation token is made", e == 0 and mx > time.time() * 1000, (e, mx))
r = c.call(39, 1, k.W().bytes_(hmac).i64((1 << 63) - 1000).b)
e = r.i16(); exp = r.i64()
check("renewed for longer than there is, it lasts to its last day and no period runs over", e == 0 and exp == mx, (e, exp, mx))

wait = 12.5 - (time.time() - idle_since)
if wait > 0:
    time.sleep(wait)
idle.settimeout(3)
try:
    idle.sendall(b"PING\r\n")
    d = idle.recv(4096)
    d2 = idle.recv(4096) if d and b"Authentication Timeout" in d else d
    gone = b"Authentication Timeout" in d or d == b"" or d2 == b""
except OSError:
    gone = True
check("a client that says no CONNECT in ten seconds is let go", gone)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
