#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Which web page may open the broker's WebSocket.
#
# What each part would catch:
#   * a page of any site opening ws://<broker> through the browser of someone on the broker's network, and with
#     --anonymous publishing and subscribing as that person's machine may (the upgrade never read Origin)
#   * --origins not reaching the worker that serves the port, so a listed page is refused or an unlisted one let in
#   * a client that is no browser (no Origin), or a page of the broker's own host, refused by the new rule
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: which page may open an mqtt broker's WebSocket ==="
daemon_isolate mqttorigin
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1731)); PW=$((SL_PORT_BASE + 1732))
P2=$((SL_PORT_BASE + 1733)); PW2=$((SL_PORT_BASE + 1734))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create mqtt wo -p "$P" --anonymous --ws "$PW" -s >/dev/null 2>&1 \
    && ok || bad "an anonymous broker with WebSocket is made" "$(tail -3 "$SOCKETLEY_DLOG")"
out=$("$BIN" create mqtt wl -p "$P2" --anonymous --ws "$PW2" --origins https://app.example.com -s 2>&1) \
    && ok || bad "a broker with --origins is made" "$out"
for p in "$P" "$PW" "$P2" "$PW2"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -5 "$SOCKETLEY_DLOG")"; done

out=$("$BIN" create mqtt wn -p $((SL_PORT_BASE + 1735)) --anonymous --ws $((SL_PORT_BASE + 1736)) --origins null 2>&1); rc=$?
case "$rc:$out" in 1:*"--origins requires"*) ok ;; *) bad "--origins null is refused" "rc $rc: $out" ;; esac

run() {
    PYTHONPATH="$HERE" python3 - "$P" "$PW" "$P2" "$PW2" 2>&1 <<'PY'
import base64, os, socket, struct, sys
from lib_mqtt import *
port, wsport, port2, wsport2 = (int(a) for a in sys.argv[1:5])

def upgrade(wsport, origin):
    """A browser's handshake from a page of `origin` (None: a client that is no browser); the status and the socket."""
    sock = socket.create_connection(("127.0.0.1", wsport), timeout=5)
    req = ("GET /mqtt HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n"
           % (wsport, base64.b64encode(os.urandom(16)).decode()))
    if origin is not None:
        req += "Origin: %s\r\n" % origin
    sock.sendall((req + "\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        c = sock.recv(4096)
        if not c:
            break
        head += c
    return int(head.split(b" ")[1]) if head.count(b" ") >= 2 else 0, sock

def frame(b):
    mask = os.urandom(4)
    return bytes([0x82, 0x80 | len(b)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(b))

def publish_as_page(sock, topic, payload):
    """CONNECT and a retained PUBLISH inside the socket, as the page's script would send them."""
    body = s("MQTT") + bytes([4, 0x02]) + struct.pack(">H", 0) + s("page")
    pub = s(topic) + payload
    try:
        sock.sendall(frame(bytes([CONNECT << 4]) + varint(len(body)) + body) +
                     frame(bytes([0x31]) + varint(len(pub)) + pub))
        sock.settimeout(1)
        while sock.recv(4096):
            pass
    except OSError:
        pass

def retained(port, topic):
    c = connected(port, "reader-" + topic.replace("/", "-"))
    c.subscribe(topic)
    m = c.message(timeout=1.0)
    c.disconnect()
    return m.payload if m else None

status, sock = upgrade(wsport, "http://evil.example")
check("a page of another site is refused the broker's WebSocket", status, 403)
publish_as_page(sock, "evil/note", b"from-another-site")
check("and what its script publishes reaches no topic", retained(port, "evil/note"), None)
sock.close()

status, sock = upgrade(wsport, "http://127.0.0.1:%d" % wsport)
check("a page of the broker's own host opens it", status, 101)
publish_as_page(sock, "own/note", b"from-its-own-page")
check("and publishes", retained(port, "own/note"), b"from-its-own-page")
sock.close()

status, sock = upgrade(wsport, None)
check("a client that sends no Origin opens it", status, 101)
sock.close()

status, sock = upgrade(wsport2, "https://app.example.com")
check("a page --origins names opens the broker", status, 101)
publish_as_page(sock, "app/note", b"from-the-app")
check("and publishes", retained(port2, "app/note"), b"from-the-app")
sock.close()
status, sock = upgrade(wsport2, "https://other.example.com")
check("a page --origins does not name is refused there", status, 403)
sock.close()
print("end")
PY
}
tally_to_end < <(run)

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
