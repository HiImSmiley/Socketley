#!/usr/bin/env bash
# suite: isolated -- a daemon, socket and port window of its own, so it runs beside the others
# A TLS connection whose handshake fails leaves nothing on its thread's OpenSSL error queue that another connection of
# the same loop reads as its own failure: SSL_get_error reads that queue first, so a stale entry turned the next
# "wants more bytes" of a healthy connection into a fatal error. Strangers fail handshakes on every open port (scanners,
# plaintext clients, a wrong CA), and the record path no longer empties the queue before each record.
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ready.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"

echo "=== Integration: a failed TLS handshake leaves no error for the next connection ==="
command -v python3 >/dev/null 2>&1 && python3 -c 'import ssl' 2>/dev/null || { echo "  SKIP: python3 with ssl needed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl CLI needed for a certificate"; exit 0; }

PASS=0; FAIL=0
check() {   # got expected label
    if [ "$1" = "$2" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$3]: expected '$2', got '$1'"; fi
}

daemon_isolate tlsstale
trap 'daemon_stop' EXIT
CERTS="$SOCKETLEY_TMPD/certs"; mkdir -p "$CERTS"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$CERTS/key.pem" -out "$CERTS/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
PORT=$((SL_PORT_BASE+761))
daemon_start "$BIN"
"$BIN" create cache c -p "$PORT" --tls --cert "$CERTS/cert.pem" --key "$CERTS/key.pem" -s >/dev/null
ready_tls 127.0.0.1 "$PORT" "$CERTS/cert.pem" || { echo "  FATAL: the cache never answered TLS on $PORT"; exit 2; }

# One healthy connection held open across them; after each failed handshake it and a new one both answer PING,
# each read of theirs ending on "wants more bytes" -- the call a stale entry turned into a failure.
OUT=$(python3 - "$PORT" "$CERTS/cert.pem" <<'PY'
import socket, ssl, sys
port, ca = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
def ping(t):
    t.sendall(b"*1\r\n$4\r\nPING\r\n")
    got = b""
    while not got.endswith(b"\r\n"):
        b = t.recv(64)
        if not b:
            return "closed"
        got += b
    return got.decode().strip()
held = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost")
held.settimeout(5)
ok_held = ok_new = 0
bad = [
    b"\x16\x03\x01\x00\x05hello",                                   # a handshake record that is no ClientHello
    b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + b"\x00" * 40,  # a ClientHello cut short inside
    b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",                            # a plaintext client
]
for i in range(30):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(5)
    s.sendall(bad[i % len(bad)])
    try:
        while s.recv(4096):
            pass
    except OSError:
        pass
    s.close()
    try:
        ok_held += ping(held) == "+PONG"
    except Exception as e:
        print("held:", type(e).__name__, e, file=sys.stderr)
        held = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost")
        held.settimeout(5)
    try:
        with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost") as t:
            t.settimeout(5)
            ok_new += ping(t) == "+PONG"
    except Exception as e:
        print("new:", type(e).__name__, e, file=sys.stderr)
print(ok_held, ok_new)
PY
)
check "$(echo "$OUT" | tail -1 | cut -d' ' -f1)" "30" "the connection held open answers after each of 30 failed handshakes"
check "$(echo "$OUT" | tail -1 | cut -d' ' -f2)" "30" "a new connection answers after each of 30 failed handshakes"

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
