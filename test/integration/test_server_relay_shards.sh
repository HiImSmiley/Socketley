#!/usr/bin/env bash
# Integration test: a client's message relayed by a server without a script reaches every other client of the
# runtime, on every shard, exactly once, and never its sender.
#
# inout (--send-to others is its default) and master mode relayed through this process's own connections only, so on
# four shards about a quarter of the receivers were reached ("23 of 100"); a script's self.broadcast had gone to the
# siblings since the shard fan-out, and this path had not.  Line and WebSocket clients side by side, since a sibling
# frames the message as the shard it came from does: a binary WebSocket frame stays binary on another shard.
# suite: isolated
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check(){ [[ "$2" == "$3" ]] && ok "$1" || bad "$1: expected '$3', got '$2'"; }

daemon_isolate relayshards
daemon_start "$BIN"

P_IO=$((SL_PORT_BASE+2495))
P_MA=$((SL_PORT_BASE+2496))
P_ONE=$((SL_PORT_BASE+2497))
WORK=$(mktemp -d)

cleanup() {
    for r in rio rma rone; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in rio rma rone; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    rm -rf "$WORK"
    daemon_stop
}
trap cleanup EXIT

# Each socket's copies of each message, counted: a line client's lines and a WebSocket client's frames by opcode.
cat > "$WORK/relay.py" <<'PY'
import base64, os, socket, struct, sys, time
port, mode, n = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])

def ws_connect():
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    c.sendall(("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
               % base64.b64encode(os.urandom(16)).decode()).encode())
    data = b""
    while b"\r\n\r\n" not in data:
        b = c.recv(4096)
        if not b:
            raise SystemExit("no handshake")
        data += b
    head, _, rest = data.partition(b"\r\n\r\n")
    if b" 101 " not in head.split(b"\r\n")[0]:
        raise SystemExit("no 101")
    return c, rest

def ws_send(c, op, payload):
    mask = os.urandom(4)
    hdr = bytes([0x80 | op])
    if len(payload) < 126:
        hdr += bytes([0x80 | len(payload)])
    else:
        hdr += bytes([0x80 | 126]) + struct.pack("!H", len(payload))
    c.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

def ws_frames(data):
    out, pos = [], 0
    while len(data) - pos >= 2:
        b0, b1 = data[pos], data[pos + 1]
        ln, hl = b1 & 0x7F, 2
        if ln == 126:
            ln, hl = struct.unpack_from("!H", data, pos + 2)[0], 4
        elif ln == 127:
            ln, hl = struct.unpack_from("!Q", data, pos + 2)[0], 10
        if len(data) - pos < hl + ln:
            break
        out.append((b0 & 0x0F, bytes(data[pos + hl:pos + hl + ln])))
        pos += hl + ln
    return out

lines = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(n)]
wss, pre = [], {}
for _ in range(n):
    c, rest = ws_connect()
    pre[c] = rest
    wss.append(c)
time.sleep(1.0)

def drain(s, base=b""):
    s.settimeout(0.3)
    buf = bytearray(base)
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    except Exception:
        pass
    return bytes(buf)

if mode == "master":
    lines[0].sendall(b"master pw\n")
    time.sleep(0.5)
    if drain(lines[0]) != b"master: ok\n":
        raise SystemExit("no master")

# Who sends what: in master mode the master first, then a non-master line and a non-master WebSocket.
sends = []
if mode == "master":
    sends.append((lines[0], "line", b"M-ALL"))
sends.append((lines[1], "line", b"L-HELLO"))
sends.append((wss[0], "ws", b"W-BIN"))
for s, kind, word in sends:
    if kind == "line":
        s.sendall(word + b"\n")
    else:
        ws_send(s, 2, word)
    time.sleep(0.6)

got = {}
for s in lines:
    data = drain(s)
    got[s] = [(None, l) for l in data.split(b"\n") if l]
for s in wss:
    got[s] = ws_frames(drain(s, pre[s]))

wrong = []
for s, kind, word in sends:
    for r in lines + wss:
        copies = [op for op, m in got[r] if m == word]
        if mode == "master" and word != b"M-ALL" and r is lines[0]:
            # Not among the others, but forwarded with the sender's shard and descriptor in front, from any shard.
            fwd = [m for op, m in got[r] if m.startswith(b"[") and m.endswith(b"] " + word) and b":" in m]
            if len(copies) != 0 or len(fwd) != 1:
                wrong.append("%s: %d copies and %d forwarded at the master" % (word.decode(), len(copies), len(fwd)))
            continue
        else:
            want = 0 if r is s else 1
        if len(copies) != want:
            wrong.append("%s: %d copies at a %s client" % (word.decode(), len(copies), "ws" if r in wss else "line"))
        elif want and r in wss and word == b"W-BIN" and copies[0] != 2:
            wrong.append("W-BIN as opcode %d" % copies[0])
        elif want and r in wss and word != b"W-BIN" and copies[0] != 1:
            wrong.append("%s as opcode %d" % (word.decode(), copies[0]))
print("ok" if not wrong else "%d wrong, first: %s" % (len(wrong), "; ".join(wrong[:3])))
PY

N=24
"$BIN" create server rio -p "$P_IO" --shards 4 -s >/dev/null 2>&1 || true
OUT=$(timeout 60 python3 "$WORK/relay.py" "$P_IO" inout "$N" 2>&1 | tail -1)
check "inout on 4 shards: every other line and WebSocket client gets each message once, the sender none ($OUT)" "$OUT" "ok"

"$BIN" create server rma -p "$P_MA" --shards 4 --mode master --master-pw pw --send-to others,master -s >/dev/null 2>&1 || true
OUT=$(timeout 60 python3 "$WORK/relay.py" "$P_MA" master "$N" 2>&1 | tail -1)
check "master on 4 shards: the master's message to all, a client's to all but the master and forwarded to it once ($OUT)" "$OUT" "ok"

# The same on one shard, so the test is about the shards and not the relay.
"$BIN" create server rone -p "$P_ONE" -s >/dev/null 2>&1 || true
OUT=$(timeout 60 python3 "$WORK/relay.py" "$P_ONE" inout "$N" 2>&1 | tail -1)
check "inout on one shard, the control ($OUT)" "$OUT" "ok"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[[ $FAIL -eq 0 ]]
