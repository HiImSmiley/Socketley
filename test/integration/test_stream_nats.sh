#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# NATS core and JetStream on a stream's --nats, driven by nats-py: sign-in by user and password, publish and subscribe
# with * and > wildcards, queue groups, request and reply, no responders, headers, ACL refusals; JetStream streams made,
# published to (Msg-Id dedup, Expected-Last-Sequence), read by pull and push consumers with explicit acks, nak, term,
# redelivery after ack_wait up to max_deliver, a workqueue stream letting go of what is acked, purge and delete; a
# consumer's place kept over a restart; and the Kafka side: kcat reads a JetStream stream's topic, and a Kafka produce
# reaches a NATS consumer.
#
# What each part would catch:
#   * a sign-in with a wrong password taken, or a right one refused
#   * a wildcard matching too much or too little, a queue group's message given to two members or to none
#   * a request answered by nobody hanging instead of no responders (503), headers lost on the way
#   * a publish or subscription the ACL forbids let through, or one it allows refused
#   * a duplicate Msg-Id stored twice, a wrong Expected-Last-Sequence taken
#   * an acked message delivered again, a nak'd or unacked one never again, a term'd one again, max_deliver not held
#   * a workqueue stream keeping acked messages, a purge or delete that leaves them
#   * a durable consumer starting over after a restart
#   * JetStream records a Kafka client cannot read (key = subject), or a Kafka record no NATS consumer sees
#   * a connection kept open after an -ERR that closes it (a wrong password, a PUB past max_payload, a stale client)
#   * a subscriber that reads nothing kept with all that is published to it (no slow-consumer bound)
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

echo "=== Integration: NATS core and JetStream on --nats ==="
python3 -c 'import nats' 2>/dev/null || { echo "  SKIP: python module nats (nats-py) is required"; exit 0; }
daemon_isolate streamnats
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1600))
N=$((SL_PORT_BASE + 1609))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'app-pencil-long\n' | "$BIN" stream passwd "$T/users" app >/dev/null 2>&1
printf 'ro-pencil-longer\n' | "$BIN" stream passwd "$T/users" ro >/dev/null 2>&1
cat > "$T/acl" <<'EOF'
allow User:app all topic:*
allow User:app all group:*
allow User:app all cluster
allow User:ro read topic:feed.*
allow User:ro write topic:_INBOX.*
EOF
"$BIN" create stream s -p "$P" --nats "$N" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --nats is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
up "$P" "$N"

tally_to_end < <(timeout 150 python3 -u - "$N" 2>&1 <<'PY'
import asyncio, sys
import nats
from nats.errors import NoRespondersError
from nats.js.api import ConsumerConfig, AckPolicy, RetentionPolicy, StreamConfig
from nats.js.errors import APIError, NotFoundError
N = int(sys.argv[1]); URL = "nats://127.0.0.1:%d" % N
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
async def conn(user, pw, errs=None):
    async def on_err(e):
        if errs is not None:
            errs.append(str(e))
    return await nats.connect(URL, user=user, password=pw, allow_reconnect=False, max_reconnect_attempts=0,
                              connect_timeout=5, error_cb=on_err)
async def drain(sub, n, wait=2.0):
    got = []
    try:
        while len(got) < n:
            got.append(await sub.next_msg(timeout=wait))
    except Exception:
        pass
    return got
async def main():
    # ─── sign-in ───
    try:
        x = await conn("app", "not-the-password"); await x.close(); refused = False
    except Exception:
        refused = True
    check("a wrong password is refused", refused)
    nc = await conn("app", "app-pencil-long")
    check("user and password sign in", nc.is_connected)
    # ─── wildcards ───
    star = await nc.subscribe("w.*.x"); full = await nc.subscribe("w.>")
    for s in ("w.a.x", "w.b.x", "w.a.y", "w.a.x.z"):
        await nc.publish(s, s.encode())
    await nc.flush()
    a = sorted(m.subject for m in await drain(star, 2, 1.0)); b = sorted(m.subject for m in await drain(full, 4, 1.0))
    check("* matches one token", a == ["w.a.x", "w.b.x"], a)
    check("> matches the rest", b == ["w.a.x", "w.a.x.z", "w.a.y", "w.b.x"], b)
    # ─── queue groups ───
    other = await conn("app", "app-pencil-long")
    got = {0: [], 1: []}
    def taker(i):
        async def cb(m):
            got[i].append(int(m.data))
        return cb
    await nc.subscribe("work", queue="q", cb=taker(0)); await other.subscribe("work", queue="q", cb=taker(1))
    await nc.flush(); await other.flush()
    for i in range(100):
        await nc.publish("work", b"%d" % i)
    await nc.flush()
    for _ in range(30):
        if len(got[0]) + len(got[1]) >= 100:
            break
        await asyncio.sleep(0.1)
    await asyncio.sleep(0.2)
    check("a queue group's 100 messages each go to one member", sorted(got[0] + got[1]) == list(range(100)),
          (len(got[0]), len(got[1])))
    check("and both members get some", got[0] and got[1], (len(got[0]), len(got[1])))
    # ─── request, reply, no responders, headers ───
    async def pong(m):
        await m.respond(b"pong:" + m.data)
    await other.subscribe("svc", cb=pong); await other.flush()
    r = await nc.request("svc", b"ping", timeout=3)
    check("a request is answered", r.data == b"pong:ping", r.data)
    try:
        await nc.request("nobody.here", b"x", timeout=3); nr = "answered"
    except NoRespondersError:
        nr = "no responders"
    except Exception as e:
        nr = repr(e)
    check("a request nobody hears is told no responders", nr == "no responders", nr)
    hs = await nc.subscribe("h.x")
    await nc.publish("h.x", b"v", headers={"Trace": "t-1", "Two": "2"}); await nc.flush()
    m = await drain(hs, 1)
    check("headers come with the message", m and m[0].headers and m[0].headers.get("Trace") == "t-1" and m[0].headers.get("Two") == "2",
          m and m[0].headers)
    # ─── ACL ───
    errs = []
    ro = await conn("ro", "ro-pencil-longer", errs)
    # Flushed before the publish: nats-py sends the SUB from its buffer, and a message published before the server has
    # it is no subscriber's (core NATS keeps nothing).
    feed = await ro.subscribe("feed.>"); await ro.flush()
    await nc.publish("feed.a", b"f"); await nc.flush()
    check("a subscription the ACL allows gets its messages", [x.data for x in await drain(feed, 1)] == [b"f"])
    await ro.publish("feed.a", b"from-ro"); await ro.flush(); await asyncio.sleep(0.3)
    check("a publish the ACL forbids is refused (Permissions Violation)", any("permissions violation" in e.lower() and "publish" in e.lower() for e in errs), errs)
    await ro.subscribe("secret.x"); await ro.flush(); await asyncio.sleep(0.3)
    check("a subscription the ACL forbids is refused", any("permissions violation" in e.lower() and "subscription" in e.lower() for e in errs), errs)
    check("the refused publish reached nobody", [x.data for x in await drain(feed, 1, 0.5)] == [])
    await ro.close()

    # ─── JetStream ───
    js = nc.jetstream()
    await js.add_stream(name="ORDERS", subjects=["orders.>"])
    acks = [await js.publish("orders.new", b"o%d" % i) for i in range(1, 6)]
    check("each JetStream publish is acked with the next sequence", [a.seq for a in acks] == [1, 2, 3, 4, 5] and all(a.stream == "ORDERS" for a in acks),
          [(a.stream, a.seq) for a in acks])
    d1 = await js.publish("orders.new", b"once", headers={"Nats-Msg-Id": "m-1"})
    d2 = await js.publish("orders.new", b"once", headers={"Nats-Msg-Id": "m-1"})
    check("a Msg-Id published twice is stored once (the second ack a duplicate)", d2.duplicate and d2.seq == d1.seq and not d1.duplicate, (d1, d2))
    await asyncio.sleep(0.3)
    d3 = await js.publish("orders.new", b"once", headers={"Nats-Msg-Id": "m-1"})
    check("and still once 300 ms later (nats-py's duplicate_window 0 is the 2 minutes of the default)", d3.duplicate and d3.seq == d1.seq, d3)
    try:
        await js.publish("orders.new", b"x", headers={"Nats-Expected-Last-Sequence": "2"}); el = "taken"
    except APIError as e:
        el = "refused %s" % getattr(e, "err_code", "")
    check("a wrong Expected-Last-Sequence is refused", el.startswith("refused"), el)
    si = await js.stream_info("ORDERS")
    check("the stream holds six messages", si.state.messages == 6 and si.state.last_seq == 6, si.state)
    # pull, explicit acks
    pull = await js.pull_subscribe("orders.new", durable="C", stream="ORDERS")
    first = await pull.fetch(2, timeout=3)
    check("a pull consumer fetches from the first", [x.data for x in first] == [b"o1", b"o2"], [x.data for x in first])
    for x in first:
        await x.ack_sync()
    rest = await pull.fetch(10, timeout=2)
    check("and then the rest, the acked not again", [x.data for x in rest] == [b"o3", b"o4", b"o5", b"once"], [x.data for x in rest])
    for x in rest:
        await x.ack_sync()
    # push
    push = await js.subscribe("orders.>", durable="P", stream="ORDERS", manual_ack=True)
    pm = await drain(push, 6)
    check("a push consumer is sent every message", [x.data for x in pm] == [b"o1", b"o2", b"o3", b"o4", b"o5", b"once"], [x.data for x in pm])
    for x in pm:
        await x.ack()
    # nak, term, ack_wait, max_deliver
    await js.add_consumer("ORDERS", ConsumerConfig(durable_name="R", ack_policy=AckPolicy.EXPLICIT, ack_wait=1.0,
                                                   max_deliver=2, filter_subject="orders.retry"))
    for v in (b"nak-me", b"term-me", b"let-wait"):
        await js.publish("orders.retry", v)
    r = await js.pull_subscribe_bind("R", stream="ORDERS")
    one = {x.data: x for x in await r.fetch(3, timeout=3)}
    check("a filtered consumer gets only its subject", sorted(one) == [b"let-wait", b"nak-me", b"term-me"], sorted(one))
    await one[b"nak-me"].nak(); await one[b"term-me"].term()
    again = await r.fetch(3, timeout=3)
    check("a nak'd message comes again at once, a term'd one not", [x.data for x in again][:1] == [b"nak-me"] and b"term-me" not in [x.data for x in again],
          [x.data for x in again])
    seen = [x.data for x in again]
    if b"let-wait" not in seen:
        seen += [x.data for x in await r.fetch(3, timeout=3)]
    check("an unacked message comes again after ack_wait", b"let-wait" in seen, seen)
    await asyncio.sleep(1.5)
    third = []
    try:
        third = [x.data for x in await r.fetch(3, timeout=2)]
    except Exception:
        pass
    check("but not past max_deliver (2)", third == [], third)
    ci = await js.consumer_info("ORDERS", "R")
    check("consumer info names the consumer and its stream", ci.name == "R" and ci.stream_name == "ORDERS", ci)
    # workqueue
    await js.add_stream(StreamConfig(name="JOBS", subjects=["jobs.*"], retention=RetentionPolicy.WORK_QUEUE))
    for i in range(3):
        await js.publish("jobs.x", b"j%d" % i)
    try:
        w = await js.pull_subscribe("jobs.*", durable="W", stream="JOBS"); made = True
    except Exception as e:
        made = repr(e)
    check("a consumer with a wildcard filter is made (the filter in $JS.API.CONSUMER.CREATE.<s>.<c>.<filter>)", made is True, made)
    if made is not True:
        return
    for x in await w.fetch(3, timeout=3):
        await x.ack_sync()
    left = None
    for _ in range(30):
        left = (await js.stream_info("JOBS")).state.messages
        if left == 0:
            break
        await asyncio.sleep(0.1)
    check("a workqueue stream lets go of what its consumer acked", left == 0, left)
    await js.delete_stream("JOBS")
    try:
        await js.stream_info("JOBS"); gone = False
    except NotFoundError:
        gone = True
    check("a deleted stream is not found", gone)
    # a stream as nats.go makes it: its unset limits sent as 0
    go = {"name": "GO", "subjects": ["go.>"], "retention": "limits", "max_consumers": 0, "max_msgs": 0, "max_bytes": 0,
          "max_age": 0, "max_msg_size": 0, "storage": "file", "discard": "old", "num_replicas": 0, "duplicate_window": 0}
    import json
    r = await nc.request("$JS.API.STREAM.CREATE.GO", json.dumps(go).encode(), timeout=5)
    check("a stream with nats.go's zeros is made", "error" not in json.loads(r.data), r.data)
    gacks = []
    for i in range(3):
        try:
            gacks.append((await js.publish("go.x", b"g%d" % i)).seq)
        except Exception as e:
            gacks.append(repr(e))
    check("and takes messages: 0 is no limit (max_msgs, max_bytes, max_msg_size)", gacks == [1, 2, 3], gacks)
    check("and holds them", (await js.stream_info("GO")).state.messages == 3)
    # the place to start from after the restart: C has acked all six; one more for it
    await js.publish("orders.new", b"after")
    await nc.close(); await other.close()
asyncio.run(main())
print("end")
PY
)

# ─── a control line past 4 KiB, its CRLF in the same read ───
out=$(timeout 20 python3 - "$N" <<'PY' 2>&1
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.recv(65536)   # INFO
s.sendall(b'CONNECT {"verbose":false,"user":"app","pass":"app-pencil-long"}\r\nPING\r\n')
time.sleep(0.3); s.recv(65536)
s.sendall(b"SUB " + b"x" * 5000 + b" 1\r\nPING\r\n")
got = b""
try:
    while True:
        b = s.recv(65536)
        if not b:
            got += b"<closed>"; break
        got += b
except socket.timeout:
    pass
print(got.decode(errors="replace"))
PY
)
grep -q "Maximum Control Line Exceeded" <<<"$out" && grep -q '<closed>' <<<"$out" && ok \
    || bad "a control line past 4 KiB is refused and the connection closed, however its bytes arrive" "$(head -c 300 <<<"$out")"

# ─── the Kafka side ───
KC=(-b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 -X sasl.username=app -X sasl.password=app-pencil-long)
if command -v kcat >/dev/null 2>&1; then
    out=$(timeout 20 kcat -C "${KC[@]}" -t nats.ORDERS -o beginning -e -q -f '%k=%s\n' 2>&1)
    grep -qx 'orders.new=o1' <<<"$out" && grep -qx 'orders.retry=nak-me' <<<"$out" && [ "$(grep -c '=once$' <<<"$out")" = 1 ] && ok \
        || bad "kcat reads the stream's topic nats.ORDERS, the subject as the key, the duplicate once" "$(head -c 400 <<<"$out")"
    echo "from-kafka" | timeout 20 kcat -P "${KC[@]}" -t nats.ORDERS -k orders.new -X message.timeout.ms=5000 2>/dev/null
fi
sleep 1.5   # a consumer's place is saved each second when it changed

# ─── a restart keeps the durable consumer's place ───
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; up "$P" "$N"

# ─── B.101: an -ERR that closes, closes ───
# Raw NATS, so what the server does after the -ERR is seen: a wrong password, a PUB past max_payload (1 MiB), and a
# client that answers no PING (one every 60 s, the third unanswered closes: about three minutes, so it runs in the
# background beside the rest and is waited for at the end). Each is its -ERR line and then EOF.
timeout 260 python3 -u - "$N" > "$T/closing.out" 2>&1 <<'PY' &
import asyncio, sys, time
N = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
async def session(user, pw):
    r, w = await asyncio.open_connection("127.0.0.1", N)
    info = await asyncio.wait_for(r.readline(), 5)
    w.write(b'CONNECT {"verbose":false,"pedantic":false,"user":"%s","pass":"%s"}\r\nPING\r\n' % (user.encode(), pw.encode()))
    await w.drain()
    return r, w, info
async def until_eof(r, secs):
    """Every line until EOF (or the time is up: then the last element is None)."""
    lines, end = [], time.time() + secs
    while True:
        try:
            line = await asyncio.wait_for(r.readline(), max(0.1, end - time.time()))
        except asyncio.TimeoutError:
            return lines + [None]
        if not line:
            return lines
        lines.append(line.decode().strip())
async def stale():
    r, w, _ = await session("app", "app-pencil-long")
    first = await asyncio.wait_for(r.readline(), 5)   # the PONG to our PING: signed in
    lines = await until_eof(r, 230)
    check("a client that answers no PING is told Stale Connection and let go (%d PINGs before)" % lines.count("PING"),
          first.strip() == b"PONG" and lines[-1:] == ["-ERR 'Stale Connection'"] and 1 <= lines.count("PING") <= 3, (first, lines))
async def quick():
    r, w, _ = await session("app", "not-the-password")
    lines = await until_eof(r, 15)
    check("a wrong password is -ERR 'Authorization Violation' and then EOF", lines == ["-ERR 'Authorization Violation'"], lines)
    r, w, _ = await session("app", "app-pencil-long")
    pong = await asyncio.wait_for(r.readline(), 5)
    w.write(b"PUB big %d\r\n" % (2 << 20) + b"x" * 1024); await w.drain()
    lines = await until_eof(r, 15)
    check("a PUB past max_payload is -ERR 'Maximum Payload Violation' and then EOF",
          pong.strip() == b"PONG" and lines == ["-ERR 'Maximum Payload Violation'"], (pong, lines))
async def slow():
    # R13-S12: a subscriber that stops reading is let go past 64 MiB owed (nats-server's max_pending), not kept with
    # everything published to it in the broker's memory. A small receive buffer, nothing read; ~96 MiB published.
    import socket
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536); s.connect(("127.0.0.1", N))
    r, w = await asyncio.open_connection(sock=s)
    await asyncio.wait_for(r.readline(), 5)
    w.write(b'CONNECT {"verbose":false,"user":"app","pass":"app-pencil-long"}\r\nSUB slow.x 1\r\nPING\r\n'); await w.drain()
    pr, pw, _ = await session("app", "app-pencil-long")
    await asyncio.wait_for(pr.readline(), 5)
    chunk = b"y" * 65536
    for i in range(1536):
        pw.write(b"PUB slow.x %d\r\n" % len(chunk) + chunk + b"\r\n")
        if i % 64 == 0:
            await pw.drain()
    pw.write(b"PING\r\n"); await pw.drain()
    pong = None
    try:
        while pong is None:
            line = await asyncio.wait_for(pr.readline(), 30)
            if line.strip() == b"PONG":
                pong = True
    except asyncio.TimeoutError:
        pong = False
    # Now read the slow one: what the kernel holds, then EOF when it was let go (none while it is kept).
    got, eof = 0, False
    try:
        while True:
            b = await asyncio.wait_for(r.read(1 << 20), 10)
            if not b:
                eof = True
                break
            got += len(b)
    except asyncio.TimeoutError:
        pass
    check("a subscriber that reads nothing is let go past 64 MiB owed (got %d MB before EOF)" % (got >> 20),
          eof and got < (96 << 20), (eof, got))
    check("and the publisher beside it is answered on", pong is True, pong)
async def main():
    await asyncio.gather(stale(), quick(), slow())
asyncio.run(main())
print("end")
PY
closing=$!
tally_to_end < <(timeout 60 python3 -u - "$N" "$(command -v kcat >/dev/null 2>&1 && echo 1 || echo 0)" 2>&1 <<'PY'
import asyncio, sys
import nats
N, kafka = int(sys.argv[1]), sys.argv[2] == "1"
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
async def main():
    nc = await nats.connect("nats://127.0.0.1:%d" % N, user="app", password="app-pencil-long", allow_reconnect=False,
                            max_reconnect_attempts=0, connect_timeout=5)
    js = nc.jetstream()
    c = await js.pull_subscribe_bind("C", stream="ORDERS")
    got = []
    try:
        for x in await c.fetch(10, timeout=3):
            got.append((x.subject, x.data)); await x.ack_sync()
    except Exception:
        pass
    want = [("orders.new", b"after")] + ([("orders.new", b"from-kafka")] if kafka else [])
    check("after a restart the durable consumer goes on from its place (only what it had not acked)%s" % (", a Kafka produce among them" if kafka else ""),
          got == want, got)
    await js.purge_stream("ORDERS")
    si = await js.stream_info("ORDERS")
    check("a purge leaves the stream empty", si.state.messages == 0, si.state)
    await nc.close()
asyncio.run(main())
print("end")
PY
)

wait "$closing"
tally_to_end < "$T/closing.out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
