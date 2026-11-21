#!/usr/bin/env bash
# Integration test: a request whose backend closes before a byte of the answer is sent again once, on a fresh
# connection, when asking twice changes nothing; otherwise, or when the second try fails as well, it is answered 502,
# and the log says so.
#
# The backend reads each request whole and then, by its path, answers it or closes on it:
#   /once/...    closes on the first try of each, answers the second
#   /always/...  closes on every try
#
#   retried   a GET of /once/ is answered 200, the backend having seen it twice -- where it was 502 at once
#   doh       a DoH query POSTed (application/dns-message) is a question asked again, and is retried the same
#   not       a POST of another type is not sent twice: 502, the backend having seen it once
#   502       a GET of /always/ is 502 after two tries, never more
#   said      one line in the log for the requests answered 502 that way
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate proxy_closes_before_answer
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1780))
BE=$((SL_PORT_BASE+1781))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
BPID=""
trap '[ -n "$BPID" ] && kill "$BPID" 2>/dev/null; "$BIN" stop px >/dev/null 2>&1; "$BIN" remove px >/dev/null 2>&1; daemon_stop' EXIT

echo "=== Integration: a backend that closes before answering ==="
command -v python3 >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 || {
    echo "  SKIP: python3 and curl are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

# The backend: each request's head and body read, then by its path answered or closed on; every try written to a log.
python3 - "$BE" "$T/tries" <<'PY' &
import socket, sys, threading
port, log = int(sys.argv[1]), sys.argv[2]
seen = {}; lock = threading.Lock()
def serve(c):
    f = c.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line: return
            method, path = line.split()[0].decode(), line.split()[1].decode()
            length = 0
            while True:
                h = f.readline()
                if h in (b"\r\n", b"\n", b""): break
                if h.lower().startswith(b"content-length:"): length = int(h.split(b":")[1])
            if length: f.read(length)
            with lock:
                seen[path] = seen.get(path, 0) + 1
                n = seen[path]
                open(log, "a").write("%s %s\n" % (method, path))
            if "/always/" in path or ("/once/" in path and n == 1):
                c.close(); return
            body = b"answered\n"
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
    except OSError:
        pass
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
BPID=$!
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$BE " && break; sleep 0.1; done
unset SOCKETLEY_CONFIG
daemon_start "$BIN"
"$BIN" create proxy px -p "$P" --backend "127.0.0.1:$BE" -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
tries() { grep -c " $1\$" "$T/tries" 2>/dev/null || echo 0; }

expect "a GET whose backend closed before answering is answered, sent again once" \
    "$(code "http://127.0.0.1:$P/px/once/a")" 200
expect "the backend saw it twice" "$(tries /once/a)" 2
expect "a DoH query POSTed is a question asked again: retried and answered" \
    "$(code -X POST -H 'Content-Type: application/dns-message' --data-binary 'abcdefghijkl' "http://127.0.0.1:$P/px/once/doh")" 200
expect "seen twice" "$(tries /once/doh)" 2
expect "a POST of another type is not sent twice: 502" \
    "$(code -X POST -H 'Content-Type: application/json' --data-binary '{"a":1}' "http://127.0.0.1:$P/px/once/form")" 502
expect "seen once" "$(tries /once/form)" 1
expect "a GET whose backend closes on every try is 502" "$(code "http://127.0.0.1:$P/px/always/b")" 502
expect "after two tries, not more" "$(tries /always/b)" 2
sleep 1
expect "the log says the requests answered 502 because their backend closed" \
    "$(grep -q "answered 502, their backend .* having closed before answering" "$SOCKETLEY_DLOG" && echo said)" "said"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
