#!/usr/bin/env bash
# Integration test: DNS over HTTPS (RFC 8484) from a resolver's --doh listener, directly over HTTP/1.1 and through
# its entrance over HTTP/2 and HTTP/1.1 under TLS, as the clients people use see it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   flags      --doh without --recursion, --domain without --doh, and --doh on a port the runtime already has refused
#   direct     GET ?dns= (base64url, unpadded) and POST application/dns-message on 127.0.0.1, answered with the DNS
#              message, its media type and Cache-Control max-age within the answer's TTL; a POST of another type 415, a
#              PUT 405, a ?dns= that does not decode 400, another path 404
#   entrance   the entrance routes the --domain name to it: curl over HTTP/2 and HTTP/1.1, curl --doh-url resolving a
#              name it then fetches, kdig +https, httpx over HTTP/2 (GET and POST) and HTTP/1.1, each checking the
#              certificate against the test's CA
#   streams    on one HTTP/2 connection, as many streams as the entrance allows at once, one held by a slow forwarder,
#              each answered with its own answer
#   client     the address the entrance forwards is the client: one --recursion does not name is refused 403; the
#              field is believed from 127.0.0.1 alone, not from the rest of 127/8 a tunnel's visitors come from, which
#              --recursion local refuses itself
#   options    a padded query is answered padded to 468 bytes over DoH; DoH questions logged as proto=doh and counted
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
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: DNS over HTTPS ==="
for c in curl kdig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import httpx, h2' 2>/dev/null || { echo "  SKIP: python3 httpx and h2 are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for a in 127.0.0.50 198.18.0.1; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_doh
T="$SOCKETLEY_TMPD"
RS="home bad home-proxy"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
GATE=8443 DOH=8053

# ── a CA of the test's, and the entrance's certificate for doh.home.lab ─────
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=doh.home.lab" -keyout doh.key -out doh.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:doh.home.lab,DNS:home.lab,DNS:*.home.lab\n' > doh.ext
openssl x509 -req -in doh.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile doh.ext -out doh.pem \
    >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 800 normal x.slow.lab=198.18.7.7 >/dev/null 2>&1 &
PIDS+=($!)
# A web server at www.example.lab's address, for curl --doh-url to fetch from once DoH has found it.
python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"fetched through DoH\n"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(("198.18.0.1", 8080), H).serve_forever()' &
PIDS+=($!)

# ── flags ───────────────────────────────────────────────────────────────────
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --zone "$T/other.zone" --proxy none --doh 5392 2>&1)
has "--doh without --recursion is refused" "$out" "--doh answers what it resolves"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --domain doh 2>&1)
has "--domain without --doh is refused, naming --doh" "$out" "--doh"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --doh 5390 2>&1)
has "--doh on the runtime's own port is refused" "$out" "a port of its own"
"$BIN" remove bad >/dev/null 2>&1

# The entrance, made first with the test's certificate as a CA would have issued it; the dns runtime takes it as its
# own rather than making one.
"$BIN" create proxy home-proxy -p "$GATE" --tls --cert "$T/doh.pem" --key "$T/doh.key" -s >/dev/null 2>&1
# A zone of its own, so its entrance routes doh.home.lab, and the resolver on a private address beside it.
"$BIN" create dns home -p 53 --bind 127.0.0.1 --zone home.lab --publish 127.0.0.1 --proxy-port "$GATE" \
    --recursion local --forward slow.lab=127.0.0.50:5353 --doh "$DOH" --domain doh -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: home never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
lab_wait 127.0.0.1 "$DOH" tcp || { echo "  FATAL: --doh never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
# doh.home.lab is this machine for every client, as a name the home network's DNS gives it would be.
{ cat /etc/hosts; echo "127.0.0.1 doh.home.lab"; } > "$T/hosts" && mount --bind "$T/hosts" /etc/hosts 2>/dev/null

# The query for `name` of `type` in wire form, base64url without padding, and raw in a file; padded when asked.
query() { python3 - "$@" <<'PY'
import base64, struct, sys
name, qtype, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
pad = len(sys.argv) > 4
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 1)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
opts = struct.pack("!HH", 12, 0) if pad else b""
q += b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(opts)) + opts
open(out, "wb").write(q)
print(base64.urlsafe_b64encode(q).decode().rstrip("="))
PY
}
# What an answer in file $1 says: rcode, the first A or AAAA, its length.
answer() { python3 - "$1" <<'PY'
import socket, struct, sys
m = open(sys.argv[1], "rb").read()
if len(m) < 12: print("none - 0"); sys.exit()
at = 12
while m[at]: at += 1 + m[at]
at += 5
addr = "-"
if struct.unpack("!H", m[6:8])[0]:
    at += 2 if m[at] >= 0xC0 else 1
    t, n = struct.unpack("!H", m[at:at+2])[0], struct.unpack("!H", m[at+8:at+10])[0]
    rd = m[at+10:at+10+n]
    addr = socket.inet_ntop(socket.AF_INET if t == 1 else socket.AF_INET6, rd) if t in (1, 28) else "-"
print(m[3] & 15, addr, len(m))
PY
}

# ── directly, over HTTP/1.1 ─────────────────────────────────────────────────
# The resolver's own DoH port answers its --domain alone, as the entrance asks it.
b64=$(query www.example.lab 1 "$T/q.bin")
hdr=$(curl -s --max-time 10 --max-time 10 -D - -o "$T/a.bin" -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query?dns=$b64")
has "GET ?dns= is answered 200" "$hdr" "HTTP/1.1 200"
has "as application/dns-message" "$hdr" "Content-Type: application/dns-message"
read -r rc addr _ <<<"$(answer "$T/a.bin")"
expect "with the answer" "$rc $addr" "0 198.18.0.1"
age=$(sed -n 's/^Cache-Control: max-age=\([0-9]*\).*/\1/p' <<<"$hdr" | tr -d '\r')
if [ -n "$age" ] && [ "$age" -gt 0 ] && [ "$age" -le 300 ]; then ok "and Cache-Control max-age within its TTL ($age)"; else
    bad "and Cache-Control max-age within its TTL" "'$age'"; fi
code=$(curl -s --max-time 10 --max-time 10 -o "$T/a.bin" -w '%{http_code}' -H 'Content-Type: application/dns-message' --data-binary "@$T/q.bin" \
    -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query")
read -r rc addr _ <<<"$(answer "$T/a.bin")"
expect "POST application/dns-message is answered" "$code $rc $addr" "200 0 198.18.0.1"
expect "a POST of another type: 415" \
    "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H 'Content-Type: text/plain' --data-binary "@$T/q.bin" -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query")" 415
expect "a PUT: 405" "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X PUT --data-binary "@$T/q.bin" -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query")" 405
expect "a ?dns= that does not decode: 400" "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query?dns=%%%")" 400
expect "another path: 404" "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/other")" 404

# ── through the entrance ────────────────────────────────────────────────────
route=""
for _ in $(seq 1 100); do
    route=$(find "$HOME" -name 'routes-*' -exec cat {} + 2>/dev/null | grep '^route doh.home.lab ')
    [ -n "$route" ] && break; sleep 0.1
done
expect "the entrance routes doh.home.lab to --doh" "$route" "route doh.home.lab 127.0.0.1:$DOH"
via() { curl -s --max-time 10 --cacert "$T/ca.pem" "$@"; }
code=""
for _ in $(seq 1 100); do
    code=$(via --http2 -o "$T/a.bin" -w '%{http_code} %{http_version}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")
    [ "${code%% *}" = 200 ] && break; sleep 0.1
done
read -r rc addr _ <<<"$(answer "$T/a.bin")"
expect "curl over HTTP/2 through the entrance, the certificate checked" "$code $rc $addr" "200 2 0 198.18.0.1"
code=$(via --http1.1 -o "$T/a.bin" -w '%{http_code} %{http_version}' -H 'Content-Type: application/dns-message' \
    --data-binary "@$T/q.bin" "https://doh.home.lab:$GATE/dns-query")
read -r rc addr _ <<<"$(answer "$T/a.bin")"
expect "curl POST over HTTP/1.1 through the entrance" "$code $rc $addr" "200 1.1 0 198.18.0.1"
expect "curl --doh-url finds a name and fetches from it" \
    "$(curl -s --max-time 10 --max-time 10 --cacert "$T/ca.pem" \
        --doh-url "https://doh.home.lab:$GATE/dns-query" "http://www.example.lab:8080/")" "fetched through DoH"
expect "kdig +https" \
    "$(kdig +https +tls-ca="$T/ca.pem" +tls-hostname=doh.home.lab +time=5 +retry=0 @127.0.0.1 -p "$GATE" www.example.lab AAAA +short)" \
    "2001:db8::1"
httpx_py() { python3 - "$T/ca.pem" "$GATE" "$@" <<'PY'
import base64, httpx, ssl, struct, sys, time, socket
ca, gate, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def q(name, qtype=1):
    m = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    return m + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
def a(m):
    at = 12
    while m[at]: at += 1 + m[at]
    at += 5
    if not struct.unpack("!H", m[6:8])[0]: return "-"
    at += 2 if m[at] >= 0xC0 else 1
    return socket.inet_ntoa(m[at+10:at+14])
ctx = ssl.create_default_context(cafile=ca)
transport = httpx.HTTPTransport(verify=ctx, http2=(mode != "h1"), http1=(mode == "h1"))
url = "https://doh.home.lab:%d/dns-query" % gate
with httpx.Client(transport=transport, timeout=10) as c:
    if mode in ("h2", "h1"):
        r = c.post(url, content=q("www.example.lab"), headers={"content-type": "application/dns-message",
                                                                 "accept": "application/dns-message"})
        print(r.status_code, r.http_version, a(r.content))
    elif mode == "h2get":
        r = c.get(url, params={"dns": base64.urlsafe_b64encode(q("www.example.lab")).decode().rstrip("=")})
        print(r.status_code, r.http_version, a(r.content))
PY
}
expect "httpx over HTTP/2, POST" "$(httpx_py h2 2>&1 | tail -1)" "200 HTTP/2 198.18.0.1"
expect "httpx over HTTP/2, GET" "$(httpx_py h2get 2>&1 | tail -1)" "200 HTTP/2 198.18.0.1"
expect "httpx over HTTP/1.1" "$(httpx_py h1 2>&1 | tail -1)" "200 HTTP/1.1 198.18.0.1"

# ── over HTTP/3 ─────────────────────────────────────────────────────────────
# The entrance's HTTP/3 on the same port over UDP, through aioquic: a POST and a GET of /dns-query, as a browser's DoH.
if python3 -c 'import aioquic.h3.connection' 2>/dev/null; then
h3_py() { python3 - "$T/ca.pem" "$GATE" "$1" <<'PY'
import asyncio, base64, socket, struct, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
ca, gate, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def q(name):
    m = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    return m + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic); self.status = None; self.body = b""
        self.done = asyncio.Event()
    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.status = dict(ev.headers).get(b":status", b"").decode()
            elif isinstance(ev, DataReceived):
                self.body += ev.data
            if getattr(ev, "stream_ended", False):
                self.done.set()
async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="doh.home.lab")
    cfg.load_verify_locations(ca)
    async with connect("127.0.0.1", gate, configuration=cfg, create_protocol=P) as c:
        sid = c._quic.get_next_available_stream_id()
        body = q("www.example.lab")
        if mode == "post":
            c.h3.send_headers(sid, [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"doh.home.lab"),
                                    (b":path", b"/dns-query"), (b"content-type", b"application/dns-message"),
                                    (b"content-length", str(len(body)).encode())])
            c.h3.send_data(sid, body, end_stream=True)
        else:
            path = b"/dns-query?dns=" + base64.urlsafe_b64encode(body).rstrip(b"=")
            c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"doh.home.lab"),
                                    (b":path", path)], end_stream=True)
        c.transmit()
        await asyncio.wait_for(c.done.wait(), 10)
        m = c.body
        addr = socket.inet_ntoa(m[-4:]) if len(m) > 16 and struct.unpack("!H", m[6:8])[0] else "-"
        print(c.status, addr)
asyncio.run(main())
PY
}
expect "DoH over HTTP/3 through the entrance, POST (aioquic)" "$(h3_py post 2>&1 | tail -1)" "200 198.18.0.1"
expect "DoH over HTTP/3 through the entrance, GET" "$(h3_py get 2>&1 | tail -1)" "200 198.18.0.1"
else
    echo "  SKIP: DoH over HTTP/3 needs python3 aioquic"
fi

# ── streams on one HTTP/2 connection ────────────────────────────────────────
# As many as the entrance's SETTINGS allow, read before any is opened: one a slow forwarder holds and the rest
# from the cache. Behind the entrance DoH is HTTP/1.1, whose answers go in the order asked, so what is held down is
# that every stream is answered with its own answer and none is lost behind the slow one.
out=$(python3 - "$T/ca.pem" "$GATE" <<'PY'
import h2.connection, h2.config, h2.events, socket, ssl, struct, sys, time
ca, gate = sys.argv[1], int(sys.argv[2])
def q(name):
    m = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
    return m + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
ctx = ssl.create_default_context(cafile=ca); ctx.set_alpn_protocols(["h2"])
s = ctx.wrap_socket(socket.create_connection(("doh.home.lab", gate), 5), server_hostname="doh.home.lab")
c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True)); c.initiate_connection()
s.sendall(c.data_to_send()); s.settimeout(10)
limit = None
while limit is None:
    for e in c.receive_data(s.recv(65536)):
        if isinstance(e, h2.events.RemoteSettingsChanged):
            limit = c.remote_settings.max_concurrent_streams
s.sendall(c.data_to_send())
names = ["x.slow.lab"] + ["www.example.lab"] * (min(limit, 8) - 1)
ids = []
for n in names:
    sid = c.get_next_available_stream_id(); ids.append(sid)
    body = q(n)
    c.send_headers(sid, [(":method", "POST"), (":scheme", "https"), (":authority", "doh.home.lab"), (":path", "/dns-query"),
                         ("content-type", "application/dns-message"), ("content-length", str(len(body)))])
    c.send_data(sid, body, end_stream=True)
s.sendall(c.data_to_send())
done, data = set(), {}
t0 = time.time()
while len(done) < len(ids) and time.time() - t0 < 10:
    d = s.recv(65536)
    if not d: break
    for e in c.receive_data(d):
        if isinstance(e, h2.events.DataReceived):
            data.setdefault(e.stream_id, b""); data[e.stream_id] += e.data
            c.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
        if isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)):
            done.add(e.stream_id)
    s.sendall(c.data_to_send())
def addr(m):
    return ".".join(str(b) for b in m[-4:]) if len(m) > 4 else "-"
print(len(ids), sum(1 for i in ids if i in data), addr(data.get(ids[0], b"")),
      int(all(addr(data.get(i, b"")) == "198.18.0.1" for i in ids[1:])))
PY
)
read -r nstreams answered slowaddr fastok <<<"$out"
expect "eight streams on one HTTP/2 connection, each answered" "$nstreams $answered" "8 8"
expect "the slow one with its own answer" "$slowaddr" "198.18.7.7"
expect "and every other with its own" "$fastok" 1

# ── the client the entrance forwards ────────────────────────────────────────
# 127.0.0.2 is not this machine to --recursion local (a tunnel's visitors come from it), so it is refused; claiming
# 127.0.0.1, which is admitted, would be answered if the field were believed from it.
expect "a request from the rest of 127/8, as a tunnel's visitors come, is refused 403" \
    "$(curl -s --max-time 10 --interface 127.0.0.2 -o /dev/null -w '%{http_code}' -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query?dns=$b64")" 403
expect "and its X-Forwarded-For naming 127.0.0.1 is not believed" \
    "$(curl -s --max-time 10 --interface 127.0.0.2 -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 127.0.0.1' -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query?dns=$b64")" 403
expect "a forwarded client --recursion does not name is refused 403" \
    "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 10.9.0.1' -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query?dns=$b64")" 403

# ── options, log and counts ─────────────────────────────────────────────────
query www.example.lab 1 "$T/qp.bin" pad >/dev/null
curl -s --max-time 10 -o "$T/a.bin" -H 'Content-Type: application/dns-message' --data-binary "@$T/qp.bin" -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query"
read -r rc addr len <<<"$(answer "$T/a.bin")"
expect "a padded query over DoH is answered padded to 468 bytes" "$rc $((len % 468))" "0 0"
sleep 1.5
logf=$(find "$HOME" -path '*home.resolver/queries-0/*' -name '*.log' | head -1)
if [ -n "$logf" ] && grep -aq 'proto=doh q=www.example.lab.' "$logf"; then ok "DoH questions are logged as proto=doh"; else
    bad "DoH questions are logged as proto=doh" "$(grep -ao 'proto=[a-z]*' "$logf" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; fi
st=""
for _ in $(seq 1 20); do
    st=$("$BIN" stats home 2>/dev/null)
    [ "$(awk -F: '$1=="doh_post"{print $2}' <<<"$st")" -ge 10 ] 2>/dev/null && break; sleep 0.25
done
get=$(awk -F: '$1=="doh_get"{print $2}' <<<"$st"); post=$(awk -F: '$1=="doh_post"{print $2}' <<<"$st")
if [ "${get:-0}" -ge 3 ] && [ "${post:-0}" -ge 10 ]; then ok "and counted, GET $get and POST $post"; else
    bad "and counted" "doh_get ${get:-none} doh_post ${post:-none}"; fi

# ── --doh unix ──────────────────────────────────────────────────────────────
# DoH on a socket beside the daemon's, shard 0's alone, which the entrance routes to as unix:<path>; the socket's
# peer is a process of this machine, and the client the entrance names in X-Forwarded-For is believed from it.
"$BIN" create dns uhome -p 53 --bind 127.0.0.6 --recursion local --doh unix --domain udoh.home.lab --shards 2 -s \
    >/dev/null 2>&1
RS="$RS uhome"
sock=""
for _ in $(seq 1 100); do
    sock=$(find "$(dirname "$SOCKETLEY_SOCKET")" -name 'uhome.doh.sock' 2>/dev/null | head -1)
    [ -S "$sock" ] && break; sleep 0.1
done
if [ -S "$sock" ]; then ok "--doh unix: a socket beside the daemon's"; else bad "--doh unix: a socket beside the daemon's" "none"; fi
expect "made this user's alone" "$(stat -c %a "$sock" 2>/dev/null)" 660
code=$(curl -s --max-time 10 --unix-socket "$sock" -o "$T/u.bin" -w '%{http_code}' "http://x/dns-query?dns=$b64")
read -r rc addr _ <<<"$(answer "$T/u.bin")"
expect "answered on it" "$code $rc $addr" "200 0 198.18.0.1"
expect "a forwarded client named from it is believed, and refused if --recursion lacks it" \
    "$(curl -s --max-time 10 --unix-socket "$sock" -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 10.9.0.1' "http://x/dns-query?dns=$b64")" 403
route=""
for _ in $(seq 1 100); do
    route=$(find "$HOME" -name 'routes-*' -exec cat {} + 2>/dev/null | grep '^route udoh.home.lab ')
    [ -n "$route" ] && break; sleep 0.1
done
expect "the entrance routes its --domain to the socket" "$route" "route udoh.home.lab unix:$sock"
code=""
for _ in $(seq 1 100); do
    code=$(via --http2 --resolve "udoh.home.lab:$GATE:127.0.0.1" -o "$T/u.bin" -w '%{http_code}' \
        "https://udoh.home.lab:$GATE/dns-query?dns=$b64")
    [ "$code" = 200 ] && break; sleep 0.1
done
read -r rc addr _ <<<"$(answer "$T/u.bin")"
expect "curl through the entrance to the socket" "$code $rc $addr" "200 0 198.18.0.1"
expect "curl --doh-url through it" \
    "$(curl -s --max-time 10 --cacert "$T/ca.pem" --resolve "udoh.home.lab:$GATE:127.0.0.1" \
        --doh-url "https://udoh.home.lab:$GATE/dns-query" "http://www.example.lab:8080/")" "fetched through DoH"
"$BIN" edit uhome --doh 18054 --restart >/dev/null 2>&1
if lab_wait 127.0.0.1 18054 tcp && [ ! -S "$sock" ]; then ok "edited to a port, the socket goes"; else
    bad "edited to a port, the socket goes" "$(ls -l "$sock" 2>&1)"; fi
lacks "and is no longer kept as unix" "$("$BIN" show uhome)" '"doh_unix"'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
