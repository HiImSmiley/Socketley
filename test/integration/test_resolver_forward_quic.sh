#!/usr/bin/env bash
# Integration test: --forward quic:// (DNS over QUIC, RFC 9250) and h3:// (DNS over HTTPS over HTTP/3), the QUIC
# endpoint's client role.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   own        quic:// to a dns runtime's --doq, h3:// to an entrance serving a dns runtime's --doh: the answers come
#              that way (counted at both ends), ten questions at once on one connection
#   foreign    the same against aioquic's servers, a DoQ one and an HTTP/3 one of the test's own
#   refused    a certificate not for the name the target gives: SERVFAIL; a target without '#name' refused at create
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: --forward quic:// and h3:// ==="
for c in dig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import aioquic.h3.connection, dns.message' 2>/dev/null || { echo "  SKIP: python3 aioquic and dnspython are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for a in 127.0.0.2 127.0.0.60; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_fwd_quic
T="$SOCKETLEY_TMPD"
RS="rs up up-proxy bad"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=resolver.lab" -keyout s.key -out s.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:resolver.lab,DNS:doh.up.lab,DNS:up.lab\n' > s.ext
openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile s.ext -out s.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
export SOCKETLEY_DNS_UPSTREAM_CA="$T/ca.pem"
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# Foreign servers on aioquic: DoQ on 127.0.0.60:8853 and DoH over HTTP/3 on 127.0.0.60:4433, each answering every A
# question with 198.18.0.99 and counting what it was asked.
cat > "$T/foreign.py" <<'PY'
import asyncio, sys
import dns.message, dns.rrset
from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import QuicProtocolVersion
cert, key, out = sys.argv[1], sys.argv[2], sys.argv[3]
def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "198.18.0.99"))
    with open(out, "a") as f:
        f.write(str(q.question[0].name) + "\n")
    return r.to_wire()
class DoQ(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.buf = {}
    def quic_event_received(self, e):
        if isinstance(e, StreamDataReceived):
            self.buf[e.stream_id] = self.buf.get(e.stream_id, b"") + e.data
            if e.end_stream:
                # The version the connection ended up in, which a server preferring v2 moves a client offering it to.
                with open(out + ".versions", "a") as f:
                    f.write("v2\n" if self._quic._version == QuicProtocolVersion.VERSION_2 else "v1\n")
                m = answer(self.buf.pop(e.stream_id)[2:])
                self._quic.send_stream_data(e.stream_id, len(m).to_bytes(2, "big") + m, end_stream=True)
                self.transmit()
class H3(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = None; self.body = {}
    def quic_event_received(self, e):
        if self.h3 is None:
            self.h3 = H3Connection(self._quic)
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.body.setdefault(ev.stream_id, b"")
            if isinstance(ev, DataReceived):
                self.body[ev.stream_id] = self.body.get(ev.stream_id, b"") + ev.data
            if getattr(ev, "stream_ended", False):
                m = answer(self.body.pop(ev.stream_id, b""))
                self.h3.send_headers(ev.stream_id, [(b":status", b"200"), (b"content-type", b"application/dns-message"),
                                                    (b"content-length", str(len(m)).encode())])
                self.h3.send_data(ev.stream_id, m, end_stream=True)
                self.transmit()
async def main():
    c1 = QuicConfiguration(is_client=False, alpn_protocols=["doq"],
                           supported_versions=[QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1])
    c1.load_cert_chain(cert, key)
    c2 = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN); c2.load_cert_chain(cert, key)
    await serve("127.0.0.60", 8853, configuration=c1, create_protocol=DoQ)
    await serve("127.0.0.60", 4433, configuration=c2, create_protocol=H3)
    await asyncio.Future()
asyncio.run(main())
PY
python3 "$T/foreign.py" "$T/s.pem" "$T/s.key" "$T/foreign.asked" >/dev/null 2>&1 &
PIDS+=($!)

out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --forward quic://127.0.0.2:853 2>&1)
has "quic:// without the certificate's name is refused" "$out" "needs the name its certificate is for after '#'"
"$BIN" remove bad >/dev/null 2>&1

# Our own upstream: a resolver answering DoQ on 127.0.0.2:853, and DoH behind its entrance on 8443 over HTTP/3.
"$BIN" create proxy up-proxy -p 8443 --tls --cert "$T/s.pem" --key "$T/s.key" -s >/dev/null 2>&1
# rs asks it from 127.0.0.2, the address this test gives lo, which local does not take for this machine: named.
"$BIN" create dns up -p 53 --bind 127.0.0.2 --zone up.lab --publish 127.0.0.1 --proxy-port 8443 --recursion local,127.0.0.2/32 \
    --doq 853 --tls --cert "$T/s.pem" --key "$T/s.key" --doh 8054 --domain doh --rrl 0 -s >/dev/null 2>&1
lab_wait 127.0.0.2 853 udp || { echo "  FATAL: up's DoQ never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
route=""
for _ in $(seq 1 100); do
    route=$(find "$HOME" -name 'routes-*' -exec cat {} + 2>/dev/null | grep '^route doh.up.lab ')
    [ -n "$route" ] && break; sleep 0.1
done
# up answers its --domain alone (doh, doh.up.lab), so its DoQ is asked by that name.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --rrl 0 \
    --forward "example.lab=quic://127.0.0.2:853#doh.up.lab,other.lab=h3://127.0.0.1:8443/dns-query#doh.up.lab,fq.test=quic://127.0.0.60:8853#resolver.lab,fh.test=h3://127.0.0.60:4433/dns-query#resolver.lab,wrong.lab=quic://127.0.0.2:853#other.name" \
    -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }
sleep 1
q() { dig +tries=1 +time=8 @127.0.0.1 "$@" +short 2>&1 | tail -1; }
st() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k {s+=$2} END {print s+0}'; }
# A count a runtime's stats show once it has moved, waited for up to five seconds rather than slept.
st_moved() { local v=0; for _ in $(seq 1 50); do v=$(st "$1" "$2"); [ "$v" -ge 1 ] && break; sleep 0.1; done; echo "$v"; }

# ── our own ─────────────────────────────────────────────────────────────────
expect "quic:// to our own --doq: the answer" "$(q www.example.lab A)" "198.18.0.1"
sleep 0.6
if [ "$(st_moved rs upstream_doq_sent)" -ge 1 ]; then ok "sent over DoQ ($(st rs upstream_doq_sent))"; else bad "sent over DoQ" "upstream_doq_sent 0"; fi
if [ "$(st_moved up doq_queries)" -ge 1 ]; then ok "and taken by the --doq end ($(st up doq_queries))"; else bad "taken by --doq" "doq_queries 0"; fi
names=$(for i in $(seq 1 10); do echo "n$i.many.example.lab"; done)
got=$(python3 - $names <<'PY'
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
for i, n in enumerate(sys.argv[1:]):
    m = struct.pack("!HHHHHH", i + 1, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    s.sendto(m, ("127.0.0.1", 53))
ok, end = 0, time.time() + 8
while ok < len(sys.argv) - 1 and time.time() < end:
    try:
        d, _ = s.recvfrom(4096)
    except socket.timeout:
        break
    ok += d[-4:] == bytes([198, 18, 2, 1])
print(ok)
PY
)
expect "ten questions at once, every one answered over DoQ" "$got" 10
sleep 0.6
expect "on one QUIC connection" "$(st rs upstream_quic_connects)" 1
expect "h3:// to our own entrance: the answer" "$(q www.other.lab A)" "198.18.1.7"
sleep 0.6
if [ "$(st_moved rs upstream_h3_sent)" -ge 1 ]; then ok "sent over HTTP/3 ($(st rs upstream_h3_sent))"; else bad "sent over HTTP/3" "upstream_h3_sent 0"; fi
if [ "$(st_moved up doh_post)" -ge 1 ]; then ok "and taken by the --doh behind the entrance ($(st up doh_post))"; else bad "taken by --doh" "doh_post 0"; fi

# ── foreign ─────────────────────────────────────────────────────────────────
# aioquic's handshake is Python's, seconds under load: a question it did not answer in time is asked again, as a stub does.
q3() { local got="" _; for _ in 1 2 3; do got=$(q "$@"); [ -n "$got" ] && [ "${got#;;}" = "$got" ] && break; done; echo "$got"; }
expect "quic:// to aioquic's DoQ server" "$(q3 a.fq.test A)" "198.18.0.99"
expect "h3:// to aioquic's HTTP/3 server" "$(q3 a.fh.test A)" "198.18.0.99"
expect "each asked by name" "$(tr A-Z a-z < "$T/foreign.asked" 2>/dev/null | sort -u | tr '\n' ' ')" "a.fh.test. a.fq.test. "
expect "a quic:// forwarder offering QUIC v2 is moved to it by a server that prefers it" \
    "$(sort -u "$T/foreign.asked.versions" 2>/dev/null | tr '\n' ' ')" "v2 "

# ── refused ─────────────────────────────────────────────────────────────────
has "a certificate not for the name the target gives: SERVFAIL" \
    "$(dig +tries=1 +time=12 @127.0.0.1 www.wrong.lab A 2>&1)" "status: SERVFAIL"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
