#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Messages of one publisher reach a subscriber on another shard in the order they were published, while many
# publishers on every shard stream into one subscriber (fan-in), so each batch between two shards holds runs of
# several publishers' messages side by side.
#
# What each part would catch:
#   * a batch between shards walked out of the order it was made, or frames of one publisher split over batches
#     taken in another order: a publisher's numbers arrive going down (MQTT 4.6 asks for order per topic and client)
#   * a forwarded message lost whole: far fewer than the publishers sent arrive at QoS 1
#   * a message delivered twice, a batch sent again and taken again: a number arrives a second time
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate mqtt_shards_order
P=$((SL_PORT_BASE + 1889))
trap 'daemon_stop' EXIT

echo "=== Integration: one publisher's messages keep their order across shards ==="
daemon_start "$BIN"
"$BIN" create mqtt m -p "$P" --anonymous --shards 4 --session-queue 100000 -s >/dev/null 2>&1 ||
    { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
ready_tcp 127.0.0.1 "$P" || { bad "the runtime listens" "-"; exit 1; }

out=$(timeout 240 python3 - "$P" 16 4000 <<'PY'
import socket, struct, sys, time, threading
port, npub, per = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
def rl(x):
    out = b''
    while True:
        d = x % 128; x //= 128
        out += bytes([d | (0x80 if x else 0)])
        if not x:
            return out
def pkt(t, body): return bytes([t]) + rl(len(body)) + body
def s16(b): return struct.pack('>H', len(b)) + b
def connect(cid):
    s = socket.create_connection(('127.0.0.1', port)); s.settimeout(20)
    s.sendall(pkt(0x10, s16(b'MQTT') + bytes([4, 2]) + struct.pack('>H', 60) + s16(cid)))
    assert s.recv(4)[:1] == b'\x20'
    return s
def packets(s):
    buf = b''
    while True:
        try:
            d = s.recv(1 << 16)
        except socket.timeout:
            return
        if not d:
            return
        buf += d
        while len(buf) >= 2:
            i, mul, ln = 1, 1, 0
            while i < len(buf):
                ln += (buf[i] & 127) * mul; mul *= 128; i += 1
                if not buf[i - 1] & 128:
                    break
            else:
                break
            if len(buf) < i + ln:
                break
            yield buf[0], buf[i:i + ln]
            buf = buf[i + ln:]
sub = connect(b'order-sub')
sub.sendall(pkt(0x82, struct.pack('>H', 1) + s16(b'ord/#') + b'\x01'))
for t, b in packets(sub):
    if t & 0xF0 == 0x90:
        break
# The SUBACK of a runtime of several shards comes once every shard knows the filter.
def pub(i):
    s = connect(b'order-pub%d' % i)
    topic = s16(b'ord/%d' % i)
    for k in range(0, per, 50):
        s.sendall(b''.join(pkt(0x32, topic + struct.pack('>H', (n % 65535) + 1) + struct.pack('>I', n))
                           for n in range(k, min(per, k + 50))))
    # Every PUBACK read, so the publisher's messages are all accepted before it goes.
    acks = 0
    for t, b in packets(s):
        acks += t & 0xF0 == 0x40
        if acks == per:
            break
    s.close()
ts = [threading.Thread(target=pub, args=(i,)) for i in range(npub)]
for t in ts:
    t.start()
last = [-1] * npub
got = backwards = twice = 0
first_bad = ''
sub.settimeout(5)
for t, b in packets(sub):
    if t & 0xF0 != 0x30:
        continue
    tl = struct.unpack('>H', b[:2])[0]
    topic = b[2:2 + tl]
    at = 2 + tl + (2 if t & 0x06 else 0)
    if t & 0x06:
        sub.sendall(pkt(0x40, b[2 + tl:4 + tl]))
    i = int(topic.split(b'/')[1]); n = struct.unpack('>I', b[at:at + 4])[0]
    got += 1
    if n == last[i]:
        twice += 1
    elif n < last[i]:
        backwards += 1
        first_bad = first_bad or f"pub{i}: {n} after {last[i]}"
    last[i] = max(last[i], n)
    if got == npub * per:
        break
for t in ts:
    t.join()
print(f"{got} {backwards} {twice} {first_bad or '-'}")
PY
)
read -r got backwards twice first_bad <<<"$out"
want=$((16 * 4000))
[ "${backwards:-x}" = 0 ] && ok "each publisher's messages arrive in the order published" ||
    bad "each publisher's messages arrive in the order published" "$backwards went back, first $first_bad"
[ "${twice:-x}" = 0 ] && ok "no message arrives twice" || bad "no message arrives twice" "$twice did"
[ "${got:-0}" -eq "$want" ] && ok "all $want messages at QoS 1 arrive" || bad "all $want messages at QoS 1 arrive" "${got:-none} did"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
