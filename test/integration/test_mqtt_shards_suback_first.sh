#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A subscriber of a runtime of several shards gets its SUBACK before any PUBLISH of the filter it asked for, while the
# SUBACK waits for the other shards to hear of the filter and publishers stream on its own shard.
#
# What each part would catch:
#   * a PUBLISH written ahead of the SUBACK it follows: a client that reads the SUBACK as the next packet (the rig's
#     load generator, many test clients) fails with "no suback"; 27 of 40 subscribes saw up to 64,210 first on
#     2026-12-10 at --shards 4 under 16 publishers
#   * a SUBACK never sent, or one held past the shards' patience
#   * a held PUBLISH lost: the subscriber gets nothing after its SUBACK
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

daemon_isolate mqtt_suback_first
P=$((SL_PORT_BASE + 1888))
trap 'daemon_stop' EXIT

echo "=== Integration: a SUBACK comes before the PUBLISHes it answers for, across shards ==="
daemon_start "$BIN"
"$BIN" create mqtt m -p "$P" --anonymous --shards 4 -s >/dev/null 2>&1 ||
    { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
ready_tcp 127.0.0.1 "$P" || { bad "the runtime listens" "-"; exit 1; }

out=$(timeout 240 python3 - "$P" 30 <<'PY'
import socket, struct, sys, time, threading
port, n = int(sys.argv[1]), int(sys.argv[2])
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
    s = socket.create_connection(('127.0.0.1', port)); s.settimeout(10)
    s.sendall(pkt(0x10, s16(b'MQTT') + bytes([4, 2]) + struct.pack('>H', 60) + s16(cid)))
    assert s.recv(4)[:1] == b'\x20'
    return s
stop = False
def pub(i):
    s = connect(b'pub%d' % i); body = pkt(0x30, s16(b'bench/in') + b'x' * 64) * 64
    while not stop:
        try:
            s.sendall(body)
        except OSError:
            return
for i in range(16):
    threading.Thread(target=pub, args=(i,), daemon=True).start()
time.sleep(0.5)
first, missing, slow, quiet = 0, 0, 0, 0
for k in range(n):
    s = connect(b'sub%d' % k)
    t0 = time.time()
    s.sendall(pkt(0x82, struct.pack('>H', 1) + s16(b'bench/in') + b'\x00'))
    buf, seen, after, got = b'', 0, 0, False
    end = time.time() + 5
    while time.time() < end and not (got and after):
        try:
            d = s.recv(65536)
        except socket.timeout:
            d = b''
        if not d:
            break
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
            t = buf[0] & 0xF0; buf = buf[i + ln:]
            if t == 0x90:
                got = True
                if time.time() - t0 > 2.0:
                    slow += 1
            elif t == 0x30:
                if got:
                    after += 1
                else:
                    seen += 1
    first += seen > 0
    missing += not got
    quiet += got and not after
    s.close()
stop = True
print(f"{first} {missing} {slow} {quiet}")
PY
)
read -r first missing slow quiet <<<"$out"
[ "${missing:-x}" = 0 ] && ok "every SUBSCRIBE of 30 is answered" || bad "every SUBSCRIBE of 30 is answered" "$out"
[ "${first:-x}" = 0 ] && ok "no subscriber is sent a PUBLISH before its SUBACK" || bad "no subscriber is sent a PUBLISH before its SUBACK" "$first of 30 were"
[ "${slow:-x}" = 0 ] && ok "no SUBACK waits past two seconds" || bad "no SUBACK waits past two seconds" "$slow of 30 did"
[ "${quiet:-x}" = 0 ] && ok "every subscriber is sent the stream after its SUBACK" || bad "every subscriber is sent the stream after its SUBACK" "$quiet of 30 were not"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
