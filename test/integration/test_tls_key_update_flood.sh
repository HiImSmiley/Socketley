#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A TLS 1.3 client may ask the other side for a new key (KeyUpdate, update_requested), and each ask is owed an answer.
# One that asks without end and reads nothing had every answer kept for it: 27 bytes held for every 27 it sent, on any
# TLS port and before any sign-in, for as long as it kept the connection.
#
# What each part would catch:
#   * a server or a proxy holding the answers to a peer that takes none, without bound (40 MB for the 1.5 million
#     key updates of one connection here)
#   * the bound ending a client that asks for a new key now and then and reads its answers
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

echo "=== Integration: a TLS peer's key updates it never reads the answers of ==="
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
python3 -c 'import ctypes, ctypes.util, sys; sys.exit(0 if ctypes.util.find_library("ssl") else 1)' 2>/dev/null \
    || { echo "  SKIP: python3 with a libssl to load is required"; exit 0; }
daemon_isolate tlskeyupdate
T=$SOCKETLEY_TMPD
PB=$((SL_PORT_BASE + 1900)); PS=$((SL_PORT_BASE + 1901)); PP=$((SL_PORT_BASE + 1902))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" \
    -keyout "$T/s.key" -out "$T/s.pem" >/dev/null 2>&1
mkdir -p "$T/www"; echo hello > "$T/www/index.html"
"$BIN" create server be -p "$PB" --bind 127.0.0.1 --http "$T/www" -s >/dev/null 2>&1 || bad "the backend is made" ""
"$BIN" create server srv -p "$PS" --bind 127.0.0.1 --http "$T/www" --tls --cert "$T/s.pem" --key "$T/s.key" -s \
    >/dev/null 2>&1 || bad "a TLS server is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create proxy px -p "$PP" --bind 127.0.0.1 --backend "127.0.0.1:$PB" --protocol http --tls --cert "$T/s.pem" \
    --key "$T/s.key" -s >/dev/null 2>&1 || bad "a TLS proxy is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$PB" "$PS" "$PP"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -5 "$SOCKETLEY_DLOG")"; done

cat > "$T/flood.py" <<'PY'
# flood.py <port> <count> <read: 0|1> <path>: a TLS 1.3 client asking for <count> key updates, reading the answers of
# a request every 200 or nothing at all; says whether all were taken or how many before the server stopped taking them.
import ctypes, ctypes.util, socket, struct, sys, time
port, count, reads, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3] == "1", sys.argv[4]
ssl = ctypes.CDLL(ctypes.util.find_library("ssl"))
P = ctypes.c_void_p
for name, res, args in (("TLS_client_method", P, []), ("SSL_CTX_new", P, [P]), ("SSL_new", P, [P]),
                        ("SSL_set_fd", ctypes.c_int, [P, ctypes.c_int]), ("SSL_connect", ctypes.c_int, [P]),
                        ("SSL_key_update", ctypes.c_int, [P, ctypes.c_int]), ("SSL_do_handshake", ctypes.c_int, [P]),
                        ("SSL_read", ctypes.c_int, [P, ctypes.c_char_p, ctypes.c_int]),
                        ("SSL_write", ctypes.c_int, [P, ctypes.c_char_p, ctypes.c_int])):
    f = getattr(ssl, name); f.restype = res; f.argtypes = args
sock = socket.create_connection(("127.0.0.1", port))
sock.setblocking(True)
# A small window of its own, so what the server writes backs up at once when nothing is read; and a write the server
# no longer takes gives up after three seconds.
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", 3, 0))
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 10, 0))
s = ssl.SSL_new(ssl.SSL_CTX_new(ssl.TLS_client_method()))
ssl.SSL_set_fd(s, sock.fileno())
if ssl.SSL_connect(s) != 1:
    print("handshake failed"); sys.exit(2)
SSL_KEY_UPDATE_REQUESTED = 1
sent, started, stopped = 0, time.time(), False
buf = ctypes.create_string_buffer(65536)
req = ("GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n" % path).encode()
while sent < count and time.time() - started < 60:
    if ssl.SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED) != 1 or ssl.SSL_do_handshake(s) != 1:
        stopped = True
        break
    sent += 1
    if reads and sent % 200 == 0 and (ssl.SSL_write(s, req, len(req)) <= 0 or ssl.SSL_read(s, buf, 65536) <= 0):
        stopped = True
        break
print(("stopped %d" if stopped else "took %d") % sent)
PY

rss() { awk '/^VmRSS/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
flood() { # name port path
    local name=$1 port=$2 path=$3 pid before after out n
    pid=$("$BIN" stats "$name" 2>/dev/null | awk -F: '/^pid:/{gsub(/ /,"",$2); print $2}')
    [ -n "$pid" ] || { bad "$name: its worker is found" "$("$BIN" stats "$name" 2>&1 | head -3)"; return; }
    before=$(rss "$pid")
    # 1.5 million key updates are 40 MB of answers, which the worker held to the last byte.
    out=$(timeout 90 python3 "$T/flood.py" "$port" 1500000 0 "$path" 2>&1 | tail -1)
    after=$(rss "$pid")
    n=${out#* }
    case "$out" in
        "stopped "*) ok ;;
        "took 1500000") ok ;;
        *) bad "$name: the client sent its key updates" "$out: too few in the time to say what the worker keeps" ;;
    esac
    # RSS under a sanitizer is its shadow, redzones and quarantine, which no bound written for Release holds.
    if build_sanitized; then
        echo "  not asserted under $(build_kind): the worker grew $((after - before)) kB over ${n:-?} key updates"
    else
        [ $((after - before)) -lt 14000 ] && ok \
            || bad "$name: the answers kept for a peer that reads none are bounded" "the worker grew $((after - before)) kB over ${n:-?} key updates"
    fi
    kill -0 "$pid" 2>/dev/null && ok || bad "$name: its worker is still there" "pid $pid gone"
    # And the port still serves whoever asks properly.
    out=$(timeout 60 python3 "$T/flood.py" "$port" 200 1 "$path" 2>&1 | tail -1)
    [ "$out" = "took 200" ] && ok || bad "$name: the next client is served" "$out"
}
flood srv "$PS" /index.html
flood px "$PP" /px/index.html

# A client that asks now and then, and reads, is served all the way: 2,000 key updates, a request every 200.
for trio in "srv:$PS:/index.html" "px:$PP:/px/index.html"; do
    name=${trio%%:*}; rest=${trio#*:}; port=${rest%%:*}; path=${rest#*:}
    out=$(timeout 60 python3 "$T/flood.py" "$port" 2000 1 "$path" 2>&1 | tail -1)
    [ "$out" = "took 2000" ] && ok || bad "$name: a client that reads its answers keeps its connection" "$out"
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
