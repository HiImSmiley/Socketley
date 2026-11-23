#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --amqp speaks AMQP 1.0 on the same port as 0-9-1 (P5): Qpid Proton's examples run against it (a bare
# address made a queue, a sender and a receiver of it, request and response over a dynamic reply queue), its links
# reach /queues/ and /exchanges/ addresses, and a message crosses between AMQP 1.0 and 0-9-1 with its properties.
#
# What each part would catch:
#   * SASL PLAIN or the open/begin/attach handshake not as Proton speaks it (the container never starts)
#   * link credit not honoured, a message lost, repeated or reordered on a bare address
#   * application properties or the body not carried to 0-9-1, or 0-9-1's back to 1.0
#   * a /queues/ address to a queue that does not exist taken instead of amqp:not-found
#   * a dynamic source without an address told back, or an anonymous sender's `to` not followed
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

echo "=== Integration: a stream speaks AMQP 1.0 ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
python3 -c "import proton, pika" 2>/dev/null || { echo "  SKIP: python-qpid-proton and pika are required"; exit 0; }
daemon_isolate streamamqp10
T=$SOCKETLEY_TMPD
PK=$((SL_PORT_BASE + 1720))
PA=$((SL_PORT_BASE + 1721))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream mq -p "$PK" --amqp "$PA" --anonymous --keys "$T/keys" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made with --amqp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PA " && break; sleep 0.1; done

tally_to_end < <(timeout 120 python3 -u -W ignore::DeprecationWarning - "$PA" 2>&1 <<'PY'
import sys, pika
from proton import Message
from proton.handlers import MessagingHandler
from proton.reactor import Container

port = int(sys.argv[1])
url = "amqp://ops:opsadminkey0123456789@127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)

class HelloWorld(MessagingHandler):
    # Qpid's helloworld.py: a sender and a receiver of one address in one container.
    def __init__(self, address, n):
        super().__init__()
        self.address, self.n, self.got, self.sent = address, n, [], 0
    def on_start(self, event):
        conn = event.container.connect(url)
        event.container.create_receiver(conn, self.address)
        event.container.create_sender(conn, self.address)
    def on_sendable(self, event):
        while event.sender.credit and self.sent < self.n:
            event.sender.send(Message(body="hello %d" % self.sent, properties={"n": self.sent}, subject="s"))
            self.sent += 1
    def on_message(self, event):
        self.got.append((event.message.body, event.message.properties))
        if len(self.got) == self.n:
            event.connection.close()

h = HelloWorld("examples", 20)
Container(h).run()
check("helloworld on a bare address", [g[0] for g in h.got] == ["hello %d" % i for i in range(20)], h.got[:3])
check("application properties kept", h.got and h.got[0][1] == {"n": 0}, h.got[:1])

class Send(MessagingHandler):
    def __init__(self, address, bodies):
        super().__init__()
        self.address, self.bodies, self.acc = address, list(bodies), 0
    def on_start(self, event):
        event.container.create_sender(url + "/" + self.address)
    def on_sendable(self, event):
        while event.sender.credit and self.bodies:
            event.sender.send(Message(body=self.bodies.pop(0), content_type="text/plain", properties={"origin": "proton"}))
    def on_accepted(self, event):
        self.acc += 1
        if not self.bodies:
            event.connection.close()

# 1.0 → a queue declared by 0-9-1 → read by 0-9-1
pc = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", port, credentials=pika.PlainCredentials("ops", "opsadminkey0123456789")))
ch = pc.channel()
ch.queue_declare("tenzero", durable=True)
s = Send("/queues/tenzero", ["a", "b", "c"])
Container(s).run()
check("sender accepted 3", s.acc == 3, s.acc)
got, heads = [], []
for _ in range(3):
    m, p, b = ch.basic_get("tenzero", auto_ack=True)
    got.append(b)
    heads.append((p.headers or {}).get("origin") if p else None)
check("0-9-1 reads 1.0's messages", got == [b"a", b"b", b"c"], got)
check("their application properties are 0-9-1's headers", heads == ["proton"] * 3, heads)
# 0-9-1 → 1.0
for i in range(3):
    ch.basic_publish("", "tenzero", b"x%d" % i, pika.BasicProperties(content_type="text/plain", headers={"k": "v"}))
class Recv(MessagingHandler):
    def __init__(self, address, n):
        super().__init__()
        self.address, self.n, self.got = address, n, []
    def on_start(self, event):
        event.container.create_receiver(url + "/" + self.address)
    def on_message(self, event):
        self.got.append((bytes(event.message.body), event.message.properties))
        if len(self.got) == self.n:
            event.connection.close()
r = Recv("/queues/tenzero", 3)
Container(r).run()
check("1.0 reads 0-9-1's messages", [g[0] for g in r.got] == [b"x0", b"x1", b"x2"], r.got)
# exchange target
ch.exchange_declare("t10", "topic")
ch.queue_declare("t10q")
ch.queue_bind("t10q", "t10", "a.*")
s = Send("/exchanges/t10/a.b", ["via exchange"])
Container(s).run()
m, p, b = ch.basic_get("t10q", auto_ack=True)
check("1.0 to /exchanges/<x>/<key>", b == b"via exchange", b)
# missing queue refused
class Missing(MessagingHandler):
    def __init__(self):
        super().__init__()
        self.err = None
    def on_start(self, event):
        event.container.create_receiver(url + "//queues/nope")
    def on_link_error(self, event):
        self.err = event.link.remote_condition.name if event.link.remote_condition else "?"
        event.connection.close()
mi = Missing()
Container(mi).run()
check("/queues/<missing> refused amqp:not-found", mi.err == "amqp:not-found", mi.err)
# request/response with a dynamic reply queue (Qpid's client.py/server.py)
class Server(MessagingHandler):
    def __init__(self, address, done_after):
        super().__init__()
        self.address, self.done_after, self.n = address, done_after, 0
    def on_start(self, event):
        # Each side's events on its own connection, as client.py and server.py are two processes.
        self.conn = event.container.connect(url, handler=self)
        event.container.create_receiver(self.conn, self.address)
        self.sender = event.container.create_sender(self.conn, None)
    def on_message(self, event):
        self.sender.send(Message(address=event.message.reply_to, body=event.message.body.upper(),
                                 correlation_id=event.message.correlation_id))
        self.n += 1
class Client(MessagingHandler):
    def __init__(self, address, reqs):
        super().__init__()
        self.address, self.reqs, self.answers = address, reqs, []
    def on_start(self, event):
        self.conn = event.container.connect(url, handler=self)
        self.sender = event.container.create_sender(self.conn, self.address)
        self.receiver = event.container.create_receiver(self.conn, None, dynamic=True)
    def on_link_opened(self, event):
        if event.receiver == self.receiver:
            for i, q in enumerate(self.reqs):
                self.sender.send(Message(reply_to=self.receiver.remote_source.address, body=q, correlation_id=i))
    def on_message(self, event):
        self.answers.append(event.message.body)
        if len(self.answers) == len(self.reqs):
            event.container.stop()
srv = Server("requests", 3)
cli = Client("requests", ["one", "two", "three"])
class Both(MessagingHandler):
    def on_start(self, event):
        srv.on_start(event)
        cli.on_start(event)
cont = Container(Both())
cont.run()
check("request/response over a dynamic reply queue", sorted(cli.answers) == ["ONE", "THREE", "TWO"], cli.answers)
pc.close()
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
