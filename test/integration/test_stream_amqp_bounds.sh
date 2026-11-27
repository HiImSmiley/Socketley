#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The AMQP 0-9-1 front's bounds and rights where a client chooses what the broker does for it later:
#   * a content header holds the broker to no more than what has arrived: two thousand channels each announcing a
#     16 MiB message and sending none of it grow the worker's address space by little (it reserved 16 MiB a header)
#   * a queue's x-dead-letter-exchange sends its dead letters only into queues its declarer may write, under --acl,
#     as a publish of its own is judged: a rejected message does not reach another account's queue bound there
#
# What it would catch:
#   * a worker that reserves what a header says before the body comes (32 GiB of address space a connection)
#   * dead-lettering as a way into a queue the declarer may not publish to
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

echo "=== Integration: the AMQP front's bounds and dead-letter rights ==="
python3 -c "import pika" 2>/dev/null || { echo "  SKIP: pika is required (pip install pika)"; exit 0; }
daemon_isolate streamamqpbounds
T=$SOCKETLEY_TMPD
PK=$((SL_PORT_BASE + 2010))
PA=$((SL_PORT_BASE + 2011))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
printf 'alice-pencil-long\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
{ echo 'allow User:alice all topic:amqp._2f.alice*'
  echo 'allow User:alice all group:amqp._2f.alice*'; } > "$T/acl"
"$BIN" create stream mq -p "$PK" --amqp "$PA" --keys "$T/keys" --users "$T/users" --acl "$T/acl" --dir "$T/data" -s \
    >/dev/null 2>&1 && ok || bad "a stream with --amqp and --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$PK" "$PA"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
WPID=$("$BIN" stats mq 2>/dev/null | sed -n 's/^pid://p' | head -1)

tally_to_end < <(timeout 120 python3 -u - "$PA" "$WPID" 2>&1 <<'PY'
import socket, struct, sys, time, pika
port, wpid = int(sys.argv[1]), sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
def vm_kb():
    for l in open("/proc/%s/status" % wpid):
        if l.startswith("VmSize:"):
            return int(l.split()[1])
    return -1

# ─── a content header reserves nothing it was not sent ───
def frame(t, ch, payload):
    return struct.pack(">BHI", t, ch, len(payload)) + payload + b"\xce"
def method(cls, mid, args=b""):
    return struct.pack(">HH", cls, mid) + args
def shortstr(s):
    return bytes([len(s)]) + s
def longstr(s):
    return struct.pack(">I", len(s)) + s
s = socket.create_connection(("127.0.0.1", port))
s.sendall(b"AMQP\x00\x00\x09\x01")
buf = b""
def read_frame():
    global buf
    while len(buf) < 7 or len(buf) < 8 + struct.unpack(">I", buf[3:7])[0]:
        d = s.recv(65536)
        if not d:
            raise EOFError("closed")
        buf += d
    n = struct.unpack(">I", buf[3:7])[0]
    f, buf = buf[:8 + n], buf[8 + n:]
    return f[0], struct.unpack(">H", f[1:3])[0], f[7:7 + n]
read_frame()                                                     # connection.start
s.sendall(frame(1, 0, method(10, 11, struct.pack(">I", 0) + shortstr(b"PLAIN")
                             + longstr(b"\0ops\0opsadminkey0123456789") + shortstr(b"en_US"))))
read_frame()                                                     # connection.tune
s.sendall(frame(1, 0, method(10, 31, struct.pack(">HIH", 2047, 131072, 0))))
s.sendall(frame(1, 0, method(10, 40, shortstr(b"/") + shortstr(b"") + b"\x00")))
read_frame()                                                     # connection.open-ok
before = vm_kb()
for ch in range(1, 2001):
    s.sendall(frame(1, ch, method(20, 10, shortstr(b""))))      # channel.open
for ch in range(1, 2001):
    read_frame()
out = b""
for ch in range(1, 2001):
    out += frame(1, ch, method(60, 40, struct.pack(">H", 0) + shortstr(b"") + shortstr(b"q") + b"\x00"))
    out += frame(2, ch, struct.pack(">HHQH", 60, 0, 16 << 20, 0))
s.sendall(out)
time.sleep(1.5)
grew = vm_kb() - before
check("two thousand headers of 16 MiB messages with no body grow the worker by under 1 GiB", grew < (1 << 20),
      "%d MiB" % (grew // 1024))
s.close()

# ─── dead letters go only where the declarer may write ───
ops = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", port,
                              credentials=pika.PlainCredentials("ops", "opsadminkey0123456789")))
oc = ops.channel()
oc.exchange_declare("x", "direct")
oc.queue_declare("victim")
oc.queue_bind("victim", "x", "k")
al = pika.BlockingConnection(pika.ConnectionParameters("127.0.0.1", port,
                             credentials=pika.PlainCredentials("alice", "alice-pencil-long")))
ac = al.channel()
ac.queue_declare("alice-q", arguments={"x-dead-letter-exchange": "x", "x-dead-letter-routing-key": "k"})
ac.basic_publish("", "alice-q", b"for the victim")
m = None
for _ in range(40):
    m = ac.basic_get("alice-q")
    if m[0]:
        break
    time.sleep(0.1)
check("alice reads her own queue", m and m[0], m)
if m and m[0]:
    ac.basic_reject(m[0].delivery_tag, requeue=False)
time.sleep(1.5)
n = oc.queue_declare("victim", passive=True).method.message_count
check("her rejected message is not dead-lettered into a queue she may not write", n == 0, n)
# What she may write still takes her dead letters: a queue of her own bound to the exchange.
oc.queue_declare("alice-dl")
oc.queue_bind("alice-dl", "x", "k")
ac.basic_publish("", "alice-q", b"for her own")
for _ in range(40):
    m = ac.basic_get("alice-q")
    if m[0]:
        break
    time.sleep(0.1)
if m and m[0]:
    ac.basic_reject(m[0].delivery_tag, requeue=False)
time.sleep(1.5)
n = oc.queue_declare("alice-dl", passive=True).method.message_count
check("and is into a queue she may write", n == 1, n)
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
