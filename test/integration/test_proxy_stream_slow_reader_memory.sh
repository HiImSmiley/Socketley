#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
# A client slower than the backend behind an entrance costs the entrance what its client takes now, not what it was
# sent.  On a live entrance a video played over HTTP/2 from a storage held 480-540 MB in the proxy, rising with every
# byte the stream carried and let go at once when the stream ended: a stream's unsent bytes were one string read by an
# offset, appended to while the window and the wire held some back, so it never ran empty and kept every byte it had
# ever framed.  The stream's backend is also read only as far as its client takes -- its windows and the socket
# beneath on HTTP/2, the congestion window and the stream's credit on HTTP/3 -- not to a fixed point megabytes ahead.
#
#   http/2   a reader that opens its window a piece at a time takes 48 MiB through one stream, and the entrance's
#            worker grows by far less than that
#   http/1.1 and http/3, the same slow reader, under the same bound
#   whole    each reader got the whole object, byte for byte
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_verdicts.sh"

daemon_isolate pxslow
P=$((SL_PORT_BASE+1850))
E=$((P+1))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
below() { if [ "$2" -lt "$3" ]; then ok "$1 ($2 < $3 MiB)"; else bad "$1" "grew $2 MiB, bound $3 MiB"; fi; }
trap daemon_stop EXIT

echo "=== Integration: a slow reader costs the entrance what it takes, not what it was sent ==="

if ! command -v openssl >/dev/null 2>&1 || ! python3 -c 'import h2.connection' 2>/dev/null; then
    echo "  SKIP: openssl or the python h2 library is missing, so nothing here can speak HTTP/2 over TLS"
    echo ""
    echo "=== Results: 0/0 passed, 0 failed ==="
    exit 0
fi

daemon_start "$BIN"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=example.com \
    -addext "subjectAltName=DNS:*.example.com,DNS:example.com" \
    -keyout "$T/e.key" -out "$T/e.pem" >/dev/null 2>&1
MIB=48
head -c $((MIB << 20)) /dev/urandom >"$T/v.bin"
SUM=$(sha256sum <"$T/v.bin" | cut -d' ' -f1)

"$BIN" create storage vid -p "$P" --dir "$T/st" --anonymous --domain vid.example.com -s >/dev/null 2>&1
"$BIN" create proxy ent -p "$E" --tls --cert "$T/e.pem" --key "$T/e.key" -s >/dev/null 2>&1
# The storage answers its --domain alone, so the requests that fill it name it.
for _ in $(seq 1 100); do curl -s -o /dev/null -H "Host: vid.example.com" "http://127.0.0.1:$P/" && break; sleep 0.1; done
curl -s -X PUT -H "Host: vid.example.com" "http://127.0.0.1:$P/bkt" >/dev/null
curl -s -T "$T/v.bin" -H "Host: vid.example.com" "http://127.0.0.1:$P/bkt/v.bin" >/dev/null
H=vid.example.com
code=""
for _ in $(seq 1 100); do
    code=$(curl -sk --noproxy '*' -m 5 --resolve "$H:$E:127.0.0.1" -r 0-0 -o /dev/null -w '%{http_code}' \
           "https://$H:$E/bkt/v.bin")
    [ "$code" = 206 ] && break; sleep 0.1
done
expect "the entrance reaches the storage by its name" "$code" "206"

# The entrance's worker is the process holding its listening socket.
WP=$(ss -ltnpH "sport = :$E" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
if [ -z "$WP" ] || [ ! -r "/proc/$WP/status" ]; then
    bad "the entrance's worker is found" "no process holds port $E"
    echo ""
    echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
    exit 1
fi
mib() { awk -v k="$1:" '$1==k{print int($2/1024)}' "/proc/$WP/status"; }
# The peak is set back to what the worker holds now, so each reader is measured from where it starts; where the
# kernel refuses, the peak so far is the start, which only makes the bound easier to meet.
mark() { if echo 5 >"/proc/$WP/clear_refs" 2>/dev/null; then mib VmRSS; else mib VmHWM; fi; }

# What one reader may cost: the windows, the session's queue, a read or two of the backend's and the allocator's
# slack -- a few MiB.  The defect kept every byte the stream had carried, so it grew by most of the 48.
BOUND=16

# ── http/2: a reader that gives its window back a piece at a time ──────────
before=$(mark)
got=$(python3 - "$E" "$H" <<'PY'
import hashlib, socket, ssl, sys, time
import h2.config, h2.connection, h2.events, h2.settings
port, host = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2"])
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname=host)
c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
c.initiate_connection()
# A stream window of 256 KiB, given back in 32 KiB steps a little later than the bytes came: the client is the slower
# side of the chain, as a player on a real line is.
c.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 256 << 10})
c.increment_flow_control_window(16 << 20)
sid = c.get_next_available_stream_id()
c.send_headers(sid, [(":method", "GET"), (":scheme", "https"), (":authority", host), (":path", "/bkt/v.bin")],
               end_stream=True)
s.sendall(c.data_to_send())
h = hashlib.sha256(); n = 0; owed = 0; done = False; status = ""
s.settimeout(30)
while not done:
    data = s.recv(65536)
    if not data:
        break
    for ev in c.receive_data(data):
        if isinstance(ev, h2.events.ResponseReceived):
            status = dict(ev.headers).get(b":status", b"").decode()
        elif isinstance(ev, h2.events.DataReceived):
            h.update(ev.data); n += len(ev.data); owed += ev.flow_controlled_length
        elif isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
            done = True
    if owed >= 32 << 10 and not done:
        time.sleep(0.002)
        c.increment_flow_control_window(owed, stream_id=sid)
        c.increment_flow_control_window(owed)
        owed = 0
    s.sendall(c.data_to_send())
print("%s %d %s" % (status, n, h.hexdigest()))
PY
)
after=$(mib VmHWM)
expect "http/2: the slow reader got the whole object" "$got" "200 $((MIB << 20)) $SUM"
below "http/2: the entrance's worker grew by far less than the stream carried" "$((after - before))" "$BOUND"

# ── http/1.1: the same reader, held by TCP ──────────────────────────────────
before=$(mark)
got=$(curl -sk --noproxy '*' --http1.1 --limit-rate 24M -m 60 --resolve "$H:$E:127.0.0.1" \
      "https://$H:$E/bkt/v.bin" | { sha256sum | cut -d' ' -f1; })
after=$(mib VmHWM)
expect "http/1.1: the slow reader got the whole object" "$got" "$SUM"
below "http/1.1: the entrance's worker grew by far less than the answer" "$((after - before))" "$BOUND"

# ── http/3: the stream's credit given back as the clock allows ─────────────
if python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null; then
    before=$(mark)
    got=$(python3 - "$E" "$H" <<'PY'
import asyncio, hashlib, socket, sys, time
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicFrameType
port, host = int(sys.argv[1]), sys.argv[2]
RATE = 24 << 20
T0 = [0.0]

# aioquic doubles a stream's credit as data arrives; here it is raised only as the clock allows, so the entrance is
# held at the stream's window the way a player whose buffer is full holds it.
def limits(self, builder, space, stream):
    if not stream.max_stream_data_local:
        return
    if T0[0]:
        stream.max_stream_data_local = max(stream.max_stream_data_local,
                                           int(RATE * (time.time() - T0[0])) + (1 << 20))
    if stream.max_stream_data_local_sent != stream.max_stream_data_local:
        buf = builder.start_frame(QuicFrameType.MAX_STREAM_DATA, capacity=16,
                                  handler=self._on_max_stream_data_delivery, handler_args=(stream,))
        buf.push_uint_var(stream.stream_id)
        buf.push_uint_var(stream.max_stream_data_local)
        stream.max_stream_data_local_sent = stream.max_stream_data_local
QuicConnection._write_stream_limits = limits

class C(QuicConnectionProtocol):
    def __init__(s, *a, **k):
        super().__init__(*a, **k); s.h3 = H3Connection(s._quic); s.h = hashlib.sha256(); s.n = 0
        s.status = ""; s.done = asyncio.Event()
    def quic_event_received(s, ev):
        for e in s.h3.handle_event(ev):
            if isinstance(e, HeadersReceived): s.status = dict(e.headers).get(b":status", b"").decode()
            elif isinstance(e, DataReceived): s.h.update(e.data); s.n += len(e.data)
            if getattr(e, "stream_ended", False): s.done.set()

async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, verify_mode=0, server_name=host,
                            max_stream_data=1 << 20, max_data=256 << 20)
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.bind(("127.0.0.1", 0))
    tr, p = await loop.create_datagram_endpoint(lambda: C(QuicConnection(configuration=cfg)), sock=sock)
    p.connect(("127.0.0.1", port)); await asyncio.wait_for(p.wait_connected(), 5)
    sid = p._quic.get_next_available_stream_id()
    p.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", host.encode()),
                            (b":path", b"/bkt/v.bin")], end_stream=True)
    T0[0] = time.time(); p.transmit()
    end = T0[0] + 60
    while not p.done.is_set() and time.time() < end:
        p.transmit()
        try: await asyncio.wait_for(p.done.wait(), 0.02)
        except asyncio.TimeoutError: pass
    print("%s %d %s" % (p.status, p.n, p.h.hexdigest()))
    p.close(); tr.close()

asyncio.run(main())
PY
)
    after=$(mib VmHWM)
    expect "http/3: the slow reader got the whole object" "$got" "200 $((MIB << 20)) $SUM"
    below "http/3: the entrance's worker grew by far less than the stream carried" "$((after - before))" "$BOUND"
else
    echo "  SKIP: the python aioquic library (1.0 or later) is missing, so http/3 is not asked"
fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
