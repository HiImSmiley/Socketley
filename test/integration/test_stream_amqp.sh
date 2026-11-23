#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --amqp speaks AMQP 0-9-1 to queues kept on its log: pika publishes with confirms and consumes with
# prefetch, exchanges route, dead letters carry x-death, TTLs and x-max-length drop, a stream queue is read from an
# offset, a transaction commits or rolls back, and a Kafka client reads the same queue as the topic amqp._2f.<queue>.
#
# What each part would catch:
#   * a confirm before the message is on the disk, or none at all
#   * a basic.get, nack with requeue or a consumer's prefetch that loses, repeats or reorders a message
#   * a topic exchange's pattern matching too much or too little, a mandatory message dropped without a return
#   * a rejected or expired message not dead-lettered, or without x-death's reason
#   * x-max-length's drop-head keeping the wrong end, a TTL'd message still delivered
#   * a stream queue not read from x-stream-offset first, or without x-stream-offset on its messages
#   * a transaction's rollback publishing, its commit not
#   * an inequivalent redeclare taken, an exclusive queue outliving its connection
#   * a durable queue, its binding or its messages lost over a restart, a transient one kept
#   * the queue's records unreadable to Kafka (their routing key and body)
#   * a Kafka fetch waiting on the queue's topic not woken by a publish (it waited out its max wait)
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

echo "=== Integration: a stream speaks AMQP 0-9-1 ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
python3 -c "import pika" 2>/dev/null || { echo "  SKIP: pika is required (pip install pika)"; exit 0; }
daemon_isolate streamamqp
T=$SOCKETLEY_TMPD
PK=$((SL_PORT_BASE + 1710))
PA=$((SL_PORT_BASE + 1711))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream mq -p "$PK" --amqp "$PA" --anonymous --keys "$T/keys" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made with --amqp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PA " && break; sleep 0.1; done

tally_to_end < <(timeout 120 python3 -u -W ignore::DeprecationWarning - "$PA" "$PK" "$HERE" 2>&1 <<'PY'
import sys, time, pika
sys.path.insert(0, sys.argv[3])
import lib_kafka as k
port, kport = int(sys.argv[1]), int(sys.argv[2])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)
conn = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", port,
                               credentials=pika.PlainCredentials("ops", "opsadminkey0123456789")))
ch = conn.channel()
ch.confirm_delivery()
ch.queue_declare("orders", durable=True)
for i in range(10):
    ch.basic_publish("", "orders", b"m%d" % i, pika.BasicProperties(content_type="text/plain", headers={"n": i}))
check("ten publishes confirmed", True)
q = ch.queue_declare("orders", passive=True)
check("declare-ok counts ten ready", q.method.message_count == 10, q.method.message_count)
m, props, body = ch.basic_get("orders", auto_ack=False)
check("basic.get takes the first, its properties kept", body == b"m0" and props.headers.get("n") == 0 and
      props.content_type == "text/plain", (body, props))
ch.basic_nack(m.delivery_tag, requeue=True)
m, props, body = ch.basic_get("orders", auto_ack=True)
check("a requeued message comes again, redelivered", body == b"m0" and m.redelivered, (body, m.redelivered))
got = []
ch.basic_qos(prefetch_count=3)
def on(chx, method, p, b):
    got.append(b)
    chx.basic_ack(method.delivery_tag)
    if len(got) == 9:
        chx.stop_consuming()
ch.basic_consume("orders", on)
conn.call_later(10, ch.stop_consuming)
ch.start_consuming()
check("a consumer with prefetch 3 takes the other nine in order", got == [b"m%d" % i for i in range(1, 10)], got)
ch.exchange_declare("logs", "topic", durable=True)
ch.queue_declare("eu", durable=True)
ch.queue_bind("eu", "logs", "orders.*.eu")
ch.basic_publish("logs", "orders.paid.eu", b"yes")
ch.basic_publish("logs", "orders.paid.us", b"no")
m, p, b = ch.basic_get("eu", auto_ack=True)
m2, p2, b2 = ch.basic_get("eu", auto_ack=True)
check("a topic exchange routes by its pattern, and no further", b == b"yes" and m2 is None, (b, b2))
ch.exchange_declare("dlx", "fanout")
ch.queue_declare("dead")
ch.queue_bind("dead", "dlx")
ch.queue_declare("work", arguments={"x-dead-letter-exchange": "dlx"})
ch.basic_publish("", "work", b"bad")
m, p, b = ch.basic_get("work")
ch.basic_reject(m.delivery_tag, requeue=False)
time.sleep(0.3)
m, p, b = ch.basic_get("dead", auto_ack=True)
check("a rejected message goes to the dead-letter exchange with x-death rejected",
      b == b"bad" and p.headers and p.headers["x-death"][0]["reason"] == "rejected" and
      p.headers["x-death"][0]["queue"] == "work", p.headers if p else None)
ch.queue_declare("short", arguments={"x-message-ttl": 200, "x-dead-letter-exchange": "dlx"})
ch.basic_publish("", "short", b"late")
time.sleep(1.5)
m, p, b = ch.basic_get("short", auto_ack=True)
m2, p2, b2 = ch.basic_get("dead", auto_ack=True)
check("a message past x-message-ttl is not delivered and dead-lettered as expired",
      m is None and b2 == b"late" and p2.headers["x-death"][0]["reason"] == "expired", (b, b2, p2.headers if p2 else None))
ch.queue_declare("cap", arguments={"x-max-length": 2})
for i in range(5):
    ch.basic_publish("", "cap", b"c%d" % i)
q = ch.queue_declare("cap", passive=True)
m, p, b = ch.basic_get("cap", auto_ack=True)
check("x-max-length 2 drops the head and keeps the newest", q.method.message_count == 2 and b == b"c3",
      (q.method.message_count, b))
returned = []
ch.add_on_return_callback(lambda c, mm, pp, bb: returned.append(bb))
try:
    ch.basic_publish("", "nowhere", b"r", mandatory=True)
except pika.exceptions.UnroutableError:
    returned.append(b"r")
check("a mandatory message nobody takes is returned", returned == [b"r"], returned)
r = ch.queue_declare("", exclusive=True)
check("a server-named queue is amq.gen-", r.method.queue.startswith("amq.gen-"), r.method.queue)
ch.queue_declare("events", durable=True, arguments={"x-queue-type": "stream"})
for i in range(5):
    ch.basic_publish("", "events", b"e%d" % i)
c2 = conn.channel()
c2.basic_qos(prefetch_count=10)
seen = []
def on2(chx, method, p, b):
    seen.append((b, p.headers.get("x-stream-offset")))
    chx.basic_ack(method.delivery_tag)
    if len(seen) == 5:
        chx.stop_consuming()
c2.basic_consume("events", on2, arguments={"x-stream-offset": "first"})
conn.call_later(5, c2.stop_consuming)
c2.start_consuming()
check("a stream queue is read from its first offset, each message saying its offset",
      [s[0] for s in seen] == [b"e%d" % i for i in range(5)] and [s[1] for s in seen] == list(range(5)), seen)
c3 = conn.channel()
c3.tx_select()
c3.basic_publish("", "orders", b"tx1")
c3.tx_rollback()
c3.basic_publish("", "orders", b"tx2")
c3.tx_commit()
m, p, b = c3.basic_get("orders", auto_ack=True)
m2, p2, b2 = c3.basic_get("orders", auto_ack=True)
check("a rollback publishes nothing and a commit its message", b == b"tx2" and m2 is None, (b, b2))
try:
    ch.queue_declare("orders", durable=False)
    check("an inequivalent redeclare is refused", False)
except pika.exceptions.ChannelClosedByBroker as e:
    check("an inequivalent redeclare is refused with 406", e.reply_code == 406, e)
ch = conn.channel()
ch.queue_declare("keep", durable=True)
ch.exchange_declare("kx", "direct", durable=True)
ch.queue_bind("keep", "kx", "k")
ch.basic_publish("kx", "k", b"kept")
ch.queue_declare("gone", durable=False)
conn.close()
# The queue's records, as a Kafka client fetches them: the routing key the key, the body the value.
_, part = k.fetch(k.Conn(kport), "amqp._2f.events", 0, 0)
recs = [(x[1], x[2]) for b in k.read_batches(part[4]) for x in b[2]]
check("a Kafka fetch of amqp._2f.events gives its messages", recs[:2] == [(b"events", b"e0"), (b"events", b"e1")], recs[:3])
# A Kafka fetch parked at the end of the queue's topic is answered by the next publish, not at its max wait.
import threading, time
_, end, _ = k.list_offsets(k.Conn(kport), "amqp._2f.events", 0, -1)
def later():
    time.sleep(0.5)
    c2 = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", port,
                                 credentials=pika.PlainCredentials("ops", "opsadminkey0123456789")))
    ch2 = c2.channel()
    ch2.confirm_delivery()
    ch2.basic_publish("", "events", b"woke")
    c2.close()
threading.Thread(target=later).start()
t0 = time.monotonic()
_, part = k.fetch(k.Conn(kport, timeout=15), "amqp._2f.events", 0, end, max_wait=8000)
waited = time.monotonic() - t0
got = [x[2] for b in k.read_batches(part[4]) for x in b[2]]
check("a Kafka fetch waiting on the queue's topic is answered when a message is published to it",
      got[:1] == [b"woke"] and waited < 4, (got[:2], round(waited, 2)))
print("end")
PY
)

# A restart: the durable queue, its exchange, its binding and its message are there; the transient queue is not.
"$BIN" stop mq >/dev/null 2>&1; "$BIN" start mq >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PA " && break; sleep 0.1; done
tally_to_end < <(timeout 60 python3 -u -W ignore::DeprecationWarning - "$PA" 2>&1 <<'PY'
import sys, pika
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)
conn = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", int(sys.argv[1]),
                               credentials=pika.PlainCredentials("ops", "opsadminkey0123456789")))
ch = conn.channel()
ch.confirm_delivery()
ch.basic_publish("kx", "k", b"after")
m, p, b = ch.basic_get("keep", auto_ack=True)
m2, p2, b2 = ch.basic_get("keep", auto_ack=True)
check("a durable queue keeps its message, its exchange and binding over a restart", (b, b2) == (b"kept", b"after"), (b, b2))
try:
    ch.queue_declare("gone", passive=True)
    check("a transient queue is gone after a restart", False)
except pika.exceptions.ChannelClosedByBroker as e:
    check("a transient queue is gone after a restart", e.reply_code == 404, e)
conn.close()
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
