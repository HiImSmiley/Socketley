#!/usr/bin/env bash
# Integration test: an HTTP/3 client that lets the server open fewer streams than the server lets it open is served,
# and the worker that serves it lives on.
#
# What it would catch: the QUIC endpoint told a server's application of the streams the client allows the server to
# open (ngtcp2's extend_max_local_streams_bidi, which only a client's application asks for) as if it were the client's
# own limit, and HTTP/3 handed it to nghttp3_conn_set_max_client_streams_bidi, which asserts on a limit lower than it
# had: an entrance's or a storage runtime's worker aborted (SIGABRT) for any client whose limit was below its own, and
# whatever else it served went with it until the daemon started it again. test_resolver_doh_entrance.sh's eight-streams
# check, whose connection came in that window, was refused one run in a few.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

echo "=== Integration: an HTTP/3 client with a low stream limit ==="
for tool in openssl python3; do command -v "$tool" >/dev/null 2>&1 || skip "$tool is not available"; done
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || skip "the python aioquic library 1.0 or later is not installed (pip install aioquic)"
daemon_isolate h3lowlimit
T="$SOCKETLEY_TMPD"
PX=$((SL_PORT_BASE + 1896)); PS=$((PX + 1))
unset SOCKETLEY_CONFIG
cleanup() {
    for r in px st; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
# --no-name-check: the entrance answers a name it does not route, with 404, which is the answer counted here.
"$BIN" create proxy px -p "$PX" --tls --cert "$T/cert.pem" --key "$T/key.pem" --no-name-check -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous --tls --cert "$T/cert.pem" --key "$T/key.pem" \
    --shards 1 -s >/dev/null 2>&1
for p in "$PX" "$PS"; do for _ in $(seq 1 100); do ss -Hlun "sport = :$p" | grep -q . && break; sleep 0.1; done; done

# Three GETs, each from a client that lets the server open 4 bidirectional streams; the status each was answered.
low() { python3 - "$1" "$T/cert.pem" <<'PY' 2>/dev/null | tail -1
import asyncio, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._quic._local_max_streams_bidi.value = 4
        self._quic._local_max_streams_bidi.sent = 4
        self.h3 = H3Connection(self._quic); self.status = "none"; self.ev = asyncio.Event()
    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.status = dict(ev.headers).get(b":status", b"").decode(); self.ev.set()
async def one():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    cfg.load_verify_locations(sys.argv[2])
    async with connect("127.0.0.1", int(sys.argv[1]), configuration=cfg, create_protocol=P) as c:
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                                (b":path", b"/")], end_stream=True)
        c.transmit()
        try:
            await asyncio.wait_for(c.ev.wait(), 5)
        except asyncio.TimeoutError:
            pass
        return c.status
async def main():
    print(" ".join([await one() for _ in range(3)]))
asyncio.run(main())
PY
}
expect "an entrance answers each of the three" "$(low "$PX")" "404 404 404"
expect "a storage runtime answers each of the three" "$(low "$PS")" "200 200 200"
sleep 0.5
expect "and no worker aborted" "$(grep -c 'killed by signal\|Assertion' "$SOCKETLEY_DLOG")" 0

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
