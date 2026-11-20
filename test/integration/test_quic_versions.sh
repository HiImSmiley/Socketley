#!/usr/bin/env bash
# Integration test: a QUIC endpoint speaks v2 (RFC 9369) beside v1, and moves a client that offers v2 to it without a
# round trip more (compatible version negotiation, RFC 9368).
#
#   v1         a client of v1 alone is served in v1
#   v2         a client of v2 alone is served in v2
#   upgrade    a client that begins in v1 and offers v2 is served in v2
#   VN         a packet of a version this side does not speak is answered with a Version Negotiation that names v2
#              and v1, in that order
# test_resolver_forward_quic.sh holds the client's side: a quic:// forwarder is moved to v2 by a server that prefers it.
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

echo "=== Integration: QUIC v1 and v2 ==="
for tool in openssl python3; do command -v "$tool" >/dev/null 2>&1 || skip "$tool is not available"; done
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || skip "the python aioquic library 1.0 or later is not installed (pip install aioquic)"
daemon_isolate quicversions
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1898))
unset SOCKETLEY_CONFIG
cleanup() { "$BIN" stop st >/dev/null 2>&1; "$BIN" remove st >/dev/null 2>&1; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
"$BIN" create storage st -p "$P" --dir "$T/data" --anonymous --tls --cert "$T/cert.pem" --key "$T/key.pem" \
    --shards 1 -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -Hlun "sport = :$P" | grep -q . && break; sleep 0.1; done

# A GET by aioquic offering the versions given (the first the one it begins in): its status and the version it ended in.
get() { python3 - "$P" "$T/cert.pem" "$1" <<'PY' 2>/dev/null | tail -1
import asyncio, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion as V
class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic); self.status = "none"; self.ev = asyncio.Event()
    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.status = dict(ev.headers).get(b":status", b"").decode(); self.ev.set()
async def main():
    vs = [{"1": V.VERSION_1, "2": V.VERSION_2}[x] for x in sys.argv[3].split(",")]
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost", supported_versions=vs)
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
        print(c.status, {V.VERSION_1: "v1", V.VERSION_2: "v2"}.get(c._quic._version, "other"))
asyncio.run(main())
PY
}
expect "a client of v1 alone is served in v1" "$(get 1)" "200 v1"
expect "a client of v2 alone is served in v2" "$(get 2)" "200 v2"
expect "a client that begins in v1 and offers v2 is moved to v2" "$(get 1,2)" "200 v2"
expect "a packet of an unknown version is answered with a Version Negotiation naming v2, then v1" \
    "$(python3 - "$P" <<'PY' 2>&1
import os, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
dcid, scid = os.urandom(8), os.urandom(8)
p = bytes([0xc0]) + struct.pack("!I", 0x1a2a3a4a) + bytes([8]) + dcid + bytes([8]) + scid
s.sendto(p + b"\0" * (1200 - len(p)), ("127.0.0.1", int(sys.argv[1])))
try:
    d, _ = s.recvfrom(2048)
except socket.timeout:
    print("no answer"); sys.exit()
if struct.unpack("!I", d[1:5])[0] != 0:
    print("no Version Negotiation"); sys.exit()
at = 5; at += 1 + d[at]; at += 1 + d[at]
print(" ".join("%08x" % struct.unpack("!I", d[i:i + 4])[0] for i in range(at, len(d), 4)))
PY
)" "6b3343cf 00000001"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
