#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Who a request over the request channel comes from is the channel's to say, never the payload's (R12-S11): a
# stream believes the principal and admin flag of a forwarded Kafka request only from its own shards, and a server's
# --cache carries its clients' bytes to a cache alone.
#
# What each part would catch:
#   * a server whose --cache names a stream handing a client's WebSocket message, a crafted Kafka DeleteTopics with
#     the admin flag set, to the stream as its own shard's, which deletes the topic
#   * --cache to a real cache no longer carrying a client's `cache set` and `cache get`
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

echo "=== Integration: the request channel names who asks ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v nc >/dev/null 2>&1 || { echo "  SKIP: nc is required"; exit 0; }
daemon_isolate streamsender
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1900))
S=$((SL_PORT_BASE + 1901))
C=$((SL_PORT_BASE + 1902))
S2=$((SL_PORT_BASE + 1903))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ev -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create victim --partitions 1 >/dev/null 2>&1 || bad "topic victim is made" ""
"$BIN" create server srv -p "$S" --cache ev -s >/dev/null 2>&1 || bad "a server whose --cache names the stream is made" ""
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$S " && break; sleep 0.1; done

# A WebSocket message may hold the newline the stream's command prefix ends in, which a line may not.
tally_to_end < <(timeout 60 python3 -u - "$S" 2>&1 <<'PY'
import base64, os, socket, struct, sys, time
S = int(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def b(s):  # socketley::bytes' bytes(): a little-endian u32 length, then the bytes
    return struct.pack("<I", len(s)) + s
def kstr(s):
    return struct.pack(">h", len(s)) + s
# DeleteTopics v1 for victim, as a shard forwards it: api, version, correlation id, client id, then the body.
kafka = struct.pack(">hhi", 20, 1, 7) + kstr(b"forger") + struct.pack(">i", 1) + kstr(b"victim") + struct.pack(">i", 5000)
cmd = (b"\x02skl-stream\n" + bytes([11]) + b(kafka) + b(b"User:root") + b(bytes(128)) + bytes([1]) + bytes([1]))
msg = b"cache " + cmd
c = socket.create_connection(("127.0.0.1", S), timeout=10)
c.sendall(("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % base64.b64encode(os.urandom(16)).decode()).encode())
head = b""
while b"\r\n\r\n" not in head:
    got = c.recv(4096)
    if not got:
        break
    head += got
check("the server takes the WebSocket upgrade", b" 101 " in head.split(b"\r\n")[0], head[:80])
mask = os.urandom(4)
n = len(msg)
frame = bytes([0x82]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n)) + mask
frame += bytes(x ^ mask[i % 4] for i, x in enumerate(msg))
c.sendall(frame)
time.sleep(1.5)
c.close()
print("end")
PY
)
"$BIN" ev topic show victim >/dev/null 2>&1 && ok \
    || bad "a client's message through a server's --cache naming the stream deletes no topic" "victim is gone"

# --cache to a cache still carries a client's commands, from the daemon's server to the cache's worker.
"$BIN" create cache kv -p "$C" -s >/dev/null 2>&1 || bad "the cache is made" ""
"$BIN" create server srv2 -p "$S2" --cache kv -s >/dev/null 2>&1 || bad "a server whose --cache names the cache is made" ""
for q in "$C" "$S2"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
printf 'cache set foo bar\n' | timeout 5 nc -q1 127.0.0.1 "$S2" >/dev/null 2>&1
sleep 0.3
got=$(printf 'cache get foo\n' | timeout 5 nc -q1 127.0.0.1 "$S2" 2>/dev/null | head -1)
[ "$got" = bar ] && ok || bad "a server's --cache naming a cache carries a client's set and get" "get said '$got'"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
