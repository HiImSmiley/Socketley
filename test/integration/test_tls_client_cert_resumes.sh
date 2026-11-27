#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A client that signs in with a certificate comes back with the session of its last connection, as curl, a browser,
# Java and Go all do, and is answered again.
#
# What each part would catch:
#   * a listener that asks for client certificates answering every returning client with a fatal internal_error alert
#     (OpenSSL refuses to resume for a context that verifies peers and has no session id context), over TLS 1.2 and 1.3,
#     on a server (--ca), a proxy (--client-ca) and an mqtt broker (--ca)
#   * a resumed session that no longer names its certificate: the broker lets a certificate's CN in with no password
#   * a session of a listener that asks for no certificate resumed at one that does, without one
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

echo "=== Integration: a client certificate's session is resumed ==="
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
daemon_isolate tlsclientresume
T=$SOCKETLEY_TMPD
PB=$((SL_PORT_BASE + 1900)); PS=$((SL_PORT_BASE + 1901)); PP=$((SL_PORT_BASE + 1902))
PO=$((SL_PORT_BASE + 1903)); PM=$((SL_PORT_BASE + 1904))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout "$T/ca.key" -out "$T/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=alice -keyout "$T/c.key" -out "$T/c.csr" >/dev/null 2>&1
openssl x509 -req -in "$T/c.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 -out "$T/c.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" \
    -keyout "$T/s.key" -out "$T/s.pem" >/dev/null 2>&1
mkdir -p "$T/www"; echo hello > "$T/www/index.html"

"$BIN" create server be -p "$PB" --bind 127.0.0.1 --http "$T/www" -s >/dev/null 2>&1 || bad "the backend is made" ""
"$BIN" create server srv -p "$PS" --bind 127.0.0.1 --http "$T/www" --tls --cert "$T/s.pem" --key "$T/s.key" \
    --ca "$T/ca.pem" -s >/dev/null 2>&1 || bad "a server asking for client certificates is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create proxy px -p "$PP" --bind 127.0.0.1 --backend "127.0.0.1:$PB" --protocol http --tls --cert "$T/s.pem" \
    --key "$T/s.key" --client-ca "$T/ca.pem" -s >/dev/null 2>&1 || bad "a proxy asking for client certificates is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create server open -p "$PO" --bind 127.0.0.1 --http "$T/www" --tls --cert "$T/s.pem" --key "$T/s.key" -s \
    >/dev/null 2>&1 || bad "a server asking for none is made" ""
"$BIN" create mqtt mq -p "$PM" --tls --cert "$T/s.pem" --key "$T/s.key" --ca "$T/ca.pem" -s >/dev/null 2>&1 \
    || bad "a broker asking for client certificates is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$PB" "$PS" "$PP" "$PO" "$PM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -5 "$SOCKETLEY_DLOG")"; done

out=$(python3 - "$T" "$PS" "$PP" "$PO" "$PM" 2>&1 <<'PY'
import socket, ssl, sys
T = sys.argv[1]
srv, px, opn, mq = (int(a) for a in sys.argv[2:6])
HTTP = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
PREFIX = {px: b"GET /px/index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"}
# An MQTT 3.1.1 CONNECT with no user name and no password, which only a certificate's name lets in.
CONNECT = bytes([0x10, 12, 0, 4]) + b"MQTT" + bytes([4, 2, 0, 60, 0, 0])

def context(version, cert):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.load_verify_locations(T + "/s.pem")
    c.minimum_version = c.maximum_version = version
    if cert:
        c.load_cert_chain(T + "/c.pem", T + "/c.key")
    return c

def exchange(port, c, request, session=None, want=None):
    """One connection: (answer, session, reused), the answer empty and the reason given when it failed."""
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s = c.wrap_socket(raw, server_hostname="localhost", session=session)
        s.sendall(request)
        data = b""
        while want is None or len(data) < want:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        return data, s.session, s.session_reused, ""
    except (ssl.SSLError, OSError) as e:
        return b"", None, False, str(e)
    finally:
        raw.close()

fails = 0
def check(name, cond, detail=""):
    global fails
    if cond:
        print("ok " + name)
    else:
        fails += 1
        print("bad " + name + " :: " + str(detail)[:200])

for label, version in (("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3)):
    for name, port in (("server", srv), ("proxy", px)):
        c = context(version, True)
        req = PREFIX.get(port, HTTP)
        a, session, _, why = exchange(port, c, req)
        check("%s, %s: a certificate's first connection is answered" % (name, label), a.startswith(b"HTTP/1.1 200"), why or a[:60])
        b, _, reused, why = exchange(port, c, req, session)
        check("%s, %s: it is answered again with its session" % (name, label), b.startswith(b"HTTP/1.1 200"), why or b[:60])
        check("%s, %s: and the session was resumed" % (name, label), reused, why)
        n, _, _, why = exchange(port, context(version, False), req)
        check("%s, %s: no certificate, no answer" % (name, label), n == b"", n[:60])
    # A session from a listener that asks for no certificate is no way past one that does.
    nc = context(version, False)
    a, session, _, why = exchange(opn, nc, HTTP)
    check("%s: the listener without a client CA answers" % label, a.startswith(b"HTTP/1.1 200"), why or a[:60])
    for name, port in (("server", srv), ("proxy", px)):
        b, _, reused, why = exchange(port, nc, PREFIX.get(port, HTTP), session)
        check("%s, %s: another listener's session without a certificate is refused" % (name, label), b == b"" and not reused, b[:60])
    c = context(version, True)
    a, session, _, why = exchange(mq, c, CONNECT, want=4)
    check("broker, %s: a certificate's name is let in" % label, a == bytes([0x20, 2, 0, 0]), why or a.hex())
    b, _, reused, why = exchange(mq, c, CONNECT, session, want=4)
    check("broker, %s: and again with its session, still by its name" % label, b == bytes([0x20, 2, 0, 0]) and reused,
          why or "%s reused=%s" % (b.hex(), reused))
sys.exit(1 if fails else 0)
PY
)
while IFS= read -r line; do
    case "$line" in
        "ok "*) ok ;;
        "bad "*) bad "${line#bad }" "" ;;
        *) [ -n "$line" ] && bad "the client ran" "$line" ;;
    esac
done <<<"$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
