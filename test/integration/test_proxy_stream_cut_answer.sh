#!/usr/bin/env bash
# suite: isolated -- a daemon, socket and port window of its own, so it runs beside the others
# Integration test: over HTTP/2 an answer its backend cut short is reset, and one its backend's close ended is whole.
#
# ─── THE DEFECT (core audit 3c, P1, P3 and P5) ──────────────────────────────
#
# A stream ended with END_STREAM whenever everything queued for it had been framed, whether or not the backend's
# HTTP/1.1 answer had reached its end.  Measured on dev 23a6a24fb through the entrance: a chunked answer cut after
# 65636 of 131072 bytes arrived as `200`, curl exit 0 -- over HTTP/1.1 the missing last chunk says so, over HTTP/2
# nothing did.  The other way round, an answer framed by its backend's close was reset (CANCEL) with whatever the
# stream's window still held back: 26.7 of 30 MB reached a client reading at 3 MB/s.  And a backend that said
# `Connection: close` and stayed kept the stream open behind a whole answer until the client gave up.
#
# ─── WHAT IS ASSERTED ───────────────────────────────────────────────────────
#
#   A  chunked, cut by the backend's close      -> the stream is reset (INTERNAL_ERROR), curl fails
#   B  Content-Length, cut by the backend's close -> the stream is reset, not the connection
#   C  20 MB ended by the backend's close, read at 5 MB/s -> every byte, exit 0
#   D  Connection: close, backend stays          -> the stream ends with the answer; HTTP/1.1: the proxy closes
#   E  a small answer ended by the close, a 204 with a length, a field value ending in a tab -> whole (controls)
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_create.sh"

daemon_isolate streamcut
PASS=0; FAIL=0; TOTAL=0
T=$SOCKETLEY_TMPD
BE=$((SL_PORT_BASE+1966)); AP=$((SL_PORT_BASE+1967)); E=$((SL_PORT_BASE+1968))
BEPID=""
cleanup() { [ -n "$BEPID" ] && kill "$BEPID" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
ok()  { PASS=$((PASS+1)); TOTAL=$((TOTAL+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); TOTAL=$((TOTAL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's answer, cut or ended by its backend's close ==="

if ! curl -V 2>/dev/null | grep -qi nghttp2; then
    echo "  SKIP: this curl has no HTTP/2, so nothing here can ask for it"
    echo "=== Results: 0/0 passed, 0 failed ==="
    exit 0
fi

python3 "$(dirname "$0")/lib_backend_misbehaves.py" "$BE" "$T/be.log" >"$T/backend.out" 2>&1 &
BEPID=$!

daemon_start "$BIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=example.com \
    -addext "subjectAltName=DNS:*.example.com,DNS:example.com" \
    -keyout "$T/e.key" -out "$T/e.pem" >/dev/null 2>&1
"$BIN" create proxy app -p "$AP" --bind 127.0.0.1 --backend "127.0.0.1:$BE" --protocol http \
    --domain app.example.com --circuit-threshold 1000 -s >/dev/null 2>&1
"$BIN" create proxy ent -p "$E" --tls --cert "$T/e.pem" --key "$T/e.key" -s >/dev/null 2>&1
routed() { local f; f=$(find "$T" -name 'routes-ent' | head -1); [ -n "$f" ] && grep -q app.example.com "$f"; }
for _ in $(seq 1 60); do routed && break; sleep 0.2; done

# rc, status, bytes and curl's own message for one request over the entrance.
hc() { local path=$1; shift
       curl -sk --noproxy '*' -m 20 --resolve "app.example.com:$E:127.0.0.1" -o "$T/out" \
            -w '%{http_code} %{size_download} %{errormsg}' "$@" "https://app.example.com:$E$path" 2>/dev/null; }

got=$(hc /ok --http2) && rc=0 || rc=$?
[ "$rc" = 0 ] && [ "${got%% *}" = 200 ] && ok "the entrance routes to the backend over HTTP/2" \
    || bad "the entrance routes to the backend over HTTP/2" "rc=$rc $got"

got=$(hc /chunk-cut --http2) && rc=0 || rc=$?
[ "$rc" != 0 ] && ok "A: a chunked answer cut by its backend is not a whole answer (curl exit $rc)" \
    || bad "A: a chunked answer cut by its backend is not a whole answer" "rc=$rc $got"
case "$got" in *INTERNAL_ERROR*) ok "A: the stream is reset with INTERNAL_ERROR" ;;
               *) bad "A: the stream is reset with INTERNAL_ERROR" "$got" ;; esac

got=$(hc /cl-cut --http2) && rc=0 || rc=$?
case "$got" in *INTERNAL_ERROR*) ok "B: a short Content-Length answer resets its stream" ;;
               *) bad "B: a short Content-Length answer resets its stream" "rc=$rc $got" ;; esac
# One connection, the cut answer and then a sound one: the reset is the stream's and the connection carries on.
got=$(curl -sk --noproxy '*' -m 20 --http2 --resolve "app.example.com:$E:127.0.0.1" -o /dev/null \
      "https://app.example.com:$E/cl-cut" --next -sk --noproxy '*' -m 20 --http2 \
      --resolve "app.example.com:$E:127.0.0.1" -o "$T/second" -w '%{http_code} %{num_connects}' \
      "https://app.example.com:$E/ok" 2>/dev/null) || true
[ "$got" = "200 0" ] && ok "B: the connection outlives the reset stream" \
    || bad "B: the connection outlives the reset stream" "second request: '$got' (status, new connections)"

got=$(hc /close-big --http2 --limit-rate 5M) && rc=0 || rc=$?
[ "$rc" = 0 ] && [ "$(echo "$got" | cut -d' ' -f2)" = 20000000 ] \
    && ok "C: 20 MB ended by the backend's close reach a slow reader whole" \
    || bad "C: 20 MB ended by the backend's close reach a slow reader whole" "rc=$rc $got"

t0=$(date +%s)
got=$(hc /say-close-stay --http2 -m 8) && rc=0 || rc=$?
[ "$rc" = 0 ] && [ $(( $(date +%s) - t0 )) -lt 5 ] && ok "D: a backend that says close and stays does not hold the stream" \
    || bad "D: a backend that says close and stays does not hold the stream" "rc=$rc $got after $(( $(date +%s) - t0 )) s"
closed=$(python3 - "$AP" <<'PYEOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1]))); s.settimeout(4)
s.sendall(b"GET /say-close-stay HTTP/1.1\r\nHost: app.example.com\r\n\r\n")
got = b""
try:
    while True:
        d = s.recv(65536)
        if not d:
            print("closed" if b"said close" in got else "closed-early"); break
        got += d
except socket.timeout:
    print("open")
PYEOF
)
[ "$closed" = closed ] && ok "D: over HTTP/1.1 the proxy closes behind the answer it passed the close of" \
    || bad "D: over HTTP/1.1 the proxy closes behind the answer it passed the close of" "$closed"

got=$(hc /close-small --http2) && rc=0 || rc=$?
[ "$rc" = 0 ] && [ "$(cat "$T/out")" = whole ] && ok "E: a small answer ended by the close is whole" \
    || bad "E: a small answer ended by the close is whole" "rc=$rc $got"
got=$(hc /no-content-length --http2) && rc=0 || rc=$?
[ "$rc" = 0 ] && [ "${got%% *}" = 204 ] && ok "E: a 204 that carried a length reaches the client as a 204" \
    || bad "E: a 204 that carried a length reaches the client as a 204" "rc=$rc $got"
got=$(hc /tab-value --http2 -D "$T/hdr") && rc=0 || rc=$?
[ "$rc" = 0 ] && grep -qi '^x-tab: v' "$T/hdr" && ok "E: a field value ending in a tab is carried without it" \
    || bad "E: a field value ending in a tab is carried without it" "rc=$rc $got"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
