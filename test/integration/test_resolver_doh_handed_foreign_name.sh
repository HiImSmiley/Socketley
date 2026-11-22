#!/usr/bin/env bash
# Integration test: a resolver answers a connection handed to it only for a name its certificate carries.
#
# The entrance hands a resolver a client's TLS connection, its ClientHello unread, when the hello asks for one of the
# resolver's names. Any process of this user may connect to the resolver's DoH mailbox and hand it a connection, so
# the resolver does not take the entrance's word for it: it reads the hello itself and answers only a name its own
# certificate names. Here a stand-in for the entrance hands over real connections -- accepted on a TCP socket of its
# own, the client's hello read off it as the entrance reads it -- asking for the resolver's name, for another name,
# and for none.
#
#   named    the resolver's own name: the handshake completes and the request is answered 200 over HTTP/1.1
#   foreign  another name (evil.example), and a hello with no name: the connection is closed with nothing answered,
#            and counted as doh_handed_refused
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

echo "=== Integration: a connection handed over is answered only for a name the resolver's certificate carries ==="
for c in openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate doh_handed_foreign_name
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993)) DOH=$((SL_PORT_BASE + 1994))
unset SOCKETLEY_CONFIG
export SOCKETLEY_DNS_TRUST_ANCHOR=none
trap '"$BIN" stop home >/dev/null 2>&1; "$BIN" remove home >/dev/null 2>&1; daemon_stop' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout "$T/ca.key" -out "$T/ca.pem" >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=doh.home.lab" -keyout "$T/doh.key" \
    -out "$T/doh.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:doh.home.lab\n' > "$T/doh.ext"
openssl x509 -req -in "$T/doh.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 -extfile "$T/doh.ext" \
    -out "$T/doh.pem" >/dev/null 2>&1

daemon_start "$BIN"
"$BIN" create dns home -p "$P" --bind 127.0.0.1 --recursion local --doh "$DOH" --tls --cert "$T/doh.pem" \
    --key "$T/doh.key" --proxy none -s >/dev/null 2>&1
box="$SOCKETLEY_SOCKET.rt/home.resolver/doh-0.sock"
for _ in $(seq 1 100); do [ -S "$box" ] && break; sleep 0.1; done
[ -S "$box" ] || { echo "  FATAL: no DoH mailbox at $box: $(tail -3 "$SOCKETLEY_DLOG" 2>/dev/null)"; exit 2; }

# A client connection to a TCP socket of this script's, its ClientHello asking for `name` ("-" for none) read off the
# accepted end and handed with it to the mailbox, as the entrance hands one; then the client's handshake and a GET of
# localhost A over HTTP/1.1. Prints the status line, or "closed" when the connection ended without an answer.
hand() { python3 - "$box" "$1" "$T/ca.pem" <<'PY' 2>&1
import array, base64, socket, ssl, struct, sys
box, name, ca = sys.argv[1], sys.argv[2], sys.argv[3]
mb = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
mb.settimeout(5)
mb.connect(box)
word = mb.recv(64)
if word != bytes([0, 0, 0, 0, 0x80]):
    print("the mailbox did not say it takes connections"); sys.exit()
lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
cli = socket.create_connection(lst.getsockname())
srv, _ = lst.accept()
ctx = ssl.create_default_context(cafile=ca)
ctx.set_alpn_protocols(["http/1.1"])
if name != "doh.home.lab":
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
tls = ctx.wrap_socket(cli, server_hostname=None if name == "-" else name, do_handshake_on_connect=False)
tls.setblocking(False)
try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
srv.settimeout(5)
hello = srv.recv(65536)
mb.sendmsg([bytes([0x80, 0, 0, 0]) + hello], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [srv.fileno()]))])
srv.close()
tls.setblocking(True)
tls.settimeout(5)
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
try:
    tls.do_handshake()
    tls.sendall(b"GET /dns-query?dns=" + base64.urlsafe_b64encode(q).rstrip(b"=") +
                b" HTTP/1.1\r\nHost: doh.home.lab\r\nConnection: close\r\n\r\n")
    resp = b""
    while True:
        d = tls.recv(4096)
        if not d:
            break
        resp += d
    print(resp.split(b"\r\n")[0].decode() if resp else "closed")
except (ssl.SSLError, OSError):
    print("closed")
PY
}
refused() { "$BIN" stats home | awk -F: '$1=="doh_handed_refused"{print $2}'; }
refused_is() { local v; for _ in $(seq 1 50); do v=$(refused); [ "$v" = "$1" ] && break; sleep 0.1; done; echo "$v"; }

expect "a connection asking for the resolver's name is answered" "$(hand doh.home.lab)" "HTTP/1.1 200 OK"
r0=$(refused)
expect "one asking for another name is closed unanswered" "$(hand evil.example)" "closed"
expect "one asking for no name is closed unanswered" "$(hand -)" "closed"
expect "both counted as refused" "$(refused_is $((r0 + 2)))" "$((r0 + 2))"
expect "and the resolver's own name is answered still" "$(hand doh.home.lab)" "HTTP/1.1 200 OK"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
