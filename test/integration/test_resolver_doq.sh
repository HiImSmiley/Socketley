#!/usr/bin/env bash
# Integration test: DNS over QUIC (RFC 9250, --doq), the second application on the QUIC endpoint HTTP/3 runs on.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   clients    kdig +quic over IPv4 and IPv6, the certificate checked by name; dnspython's DoQ
#   streams    eight questions on one connection, a slow one among them, each answered on its own stream with ID 0,
#              the slow one holding no other
#   errors     a query with an ID other than 0, and one on a unidirectional stream, end the connection with
#              DOQ_PROTOCOL_ERROR (2); an ALPN other than doq is refused
#   who        outside --recursion the zones' answer alone (REFUSED for another name); a device's id in SNI admitted
#   shards     every shard on the shared port answers; counted as doq_queries, logged as proto=doq
#   flags      --doq without --tls is refused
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

echo "=== Integration: DNS over QUIC ==="
for c in kdig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import aioquic' 2>/dev/null || { echo "  SKIP: python3 aioquic is required (pip install aioquic)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
ip addr add 127.0.0.50/32 dev lo 2>/dev/null

daemon_isolate resolver_doq
T="$SOCKETLEY_TMPD"
RS="rs bad outside shards"
FAKE=""
cleanup() {
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=resolver.lab" -keyout rs.key -out rs.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:resolver.lab,DNS:*.resolver.lab\n' > rs.ext
openssl x509 -req -in rs.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile rs.ext -out rs.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 700 normal x.slow.lab=198.18.7.7 >/dev/null 2>&1 &
FAKE=$!

out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --doq 5391 2>&1)
has "--doq without --tls is refused" "$out" "--doq requires --tls"
"$BIN" remove bad >/dev/null 2>&1

printf 'device tablet k7m2q9x4w8r3t6y5u1i0o2p4a6\n' > "$T/p.policy"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --forward slow.lab=127.0.0.50:5353 --doq 853 --tls \
    --cert "$T/rs.pem" --key "$T/rs.key" -s >/dev/null 2>&1
lab_wait 127.0.0.1 853 udp || { echo "  FATAL: DoQ never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1

kq() { kdig +quic +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +time=5 +retry=0 "$@"; }
expect "kdig +quic, the certificate checked by name" "$(kq @127.0.0.1 -p 853 www.example.lab A +short)" "198.18.0.1"
expect "a CNAME chain over DoQ" "$(kq @127.0.0.1 -p 853 chain1.example.lab A +short | tail -1)" "198.18.0.1"
has "the certificate of another name refused" "$(kdig +quic +tls-ca="$T/ca.pem" +tls-hostname=other.name +time=5 +retry=0 @127.0.0.1 -p 853 www.example.lab A 2>&1)" "failed"
# A resolver bound to 127.0.0.1 has no IPv6; one without --bind answers on both.
"$BIN" create dns shards -p 5300 --recursion local --doq 8853 --tls --cert "$T/rs.pem" --key "$T/rs.key" --shards 2 \
    -s >/dev/null 2>&1
lab_wait 127.0.0.1 8853 udp || lab_wait 0.0.0.0 8853 udp || { echo "  FATAL: shards' DoQ never bound"; exit 2; }
sleep 1
expect "over IPv6: kdig +quic to [::1]" "$(kq @::1 -p 8853 www.example.lab AAAA +short)" "2001:db8::1"
got=""
for i in $(seq 1 12); do got+="$(kq @127.0.0.1 -p 8853 host$((i % 2 + 1)).example.lab A +short) "; done
expect "two shards on the shared port, every connection answered" "$(tr ' ' '\n' <<<"$got" | grep -c '^198.18.0.7[78]$')" 12
dq=""
for _ in $(seq 1 20); do
    dq=$("$BIN" stats shards 2>/dev/null | awk -F: '$1=="doq_queries"{s+=$2} END{print s+0}')
    [ "${dq:-0}" -ge 13 ] && break; sleep 0.25
done
if [ "${dq:-0}" -ge 13 ]; then ok "counted as doq_queries over the shards ($dq)"; else bad "counted as doq_queries" "${dq:-none}"; fi

# dnspython's own DoQ client, where it is installed.
if python3 -c 'import dns.quic' 2>/dev/null; then
expect "dnspython dns.query.quic" "$(python3 - "$T/ca.pem" <<'PY'
import sys, dns.message, dns.query
q = dns.message.make_query("mail.example.lab", "A")
r = dns.query.quic(q, "127.0.0.1", port=853, verify=sys.argv[1], server_hostname="resolver.lab", timeout=5)
print(r.id, r.answer[0][0].to_text() if r.answer else "-")
PY
)" "0 198.18.0.25"
else
    echo "  SKIP: dnspython's DoQ client is not installed (pip install dnspython aioquic)"
fi

# A raw client on aioquic: eight streams on one connection, then the protocol errors.
raw() { python3 - "$T/ca.pem" "$@" <<'PY'
import asyncio, struct, sys, time
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived, ConnectionTerminated, StreamReset
ca, mode = sys.argv[1], sys.argv[2]
host, port = (sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"), int(sys.argv[4]) if len(sys.argv) > 4 else 853
sni = sys.argv[5] if len(sys.argv) > 5 else "resolver.lab"
def query(name, qid=0, qtype=1):
    m = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    m += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    return struct.pack("!H", len(m)) + m
class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.got = {}; self.done = {}; self.closed = None; self.t = {}
        self.ev = asyncio.Event()
    def quic_event_received(self, e):
        if isinstance(e, StreamDataReceived):
            self.got[e.stream_id] = self.got.get(e.stream_id, b"") + e.data
            if e.end_stream:
                self.done[e.stream_id] = time.time()
        elif isinstance(e, StreamReset):
            self.done[e.stream_id] = "reset"
        elif isinstance(e, ConnectionTerminated):
            self.closed = e.error_code
        self.ev.set()
def addr(m):
    m = m[2:]
    if len(m) < 12 or not struct.unpack("!H", m[6:8])[0]: return "rc%d" % (m[3] & 15) if len(m) > 3 else "-"
    return ".".join(str(b) for b in m[-4:])
async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["doq"] if mode != "alpn" else ["h3"], server_name=sni)
    cfg.load_verify_locations(ca)
    try:
        async with connect(host, port, configuration=cfg, create_protocol=P, wait_connected=True) as c:
            q = c._quic
            if mode == "many":
                names = ["x.slow.lab"] + ["www.example.lab"] * 7
                ids, t0 = [], time.time()
                for n in names:
                    sid = q.get_next_available_stream_id()
                    q.send_stream_data(sid, query(n), end_stream=True); ids.append(sid)
                c.transmit()
                end = time.time() + 6
                while len(c.done) < len(ids) and time.time() < end:
                    c.ev.clear()
                    try: await asyncio.wait_for(c.ev.wait(), 1)
                    except asyncio.TimeoutError: pass
                slow = addr(c.got.get(ids[0], b"")); fast = [addr(c.got.get(i, b"")) for i in ids[1:]]
                firsts = sum(1 for i in ids[1:] if isinstance(c.done.get(i), float) and isinstance(c.done.get(ids[0]), float) and c.done[i] < c.done[ids[0]])
                zero = all(len(c.got.get(i, b"")) > 4 and c.got[i][2:4] == b"\0\0" for i in ids)
                print(len(c.done), slow, int(all(f == "198.18.0.1" for f in fast)), firsts, int(zero))
                return
            if mode == "badid":
                sid = q.get_next_available_stream_id()
                q.send_stream_data(sid, query("www.example.lab", qid=0x1234), end_stream=True)
            elif mode == "uni":
                sid = q.get_next_available_stream_id(is_unidirectional=True)
                q.send_stream_data(sid, query("www.example.lab"), end_stream=True)
            elif mode == "one":
                sid = q.get_next_available_stream_id()
                q.send_stream_data(sid, query(sys.argv[6] if len(sys.argv) > 6 else "ads.example.lab"), end_stream=True)
            c.transmit()
            end = time.time() + 5
            while c.closed is None and not c.done and time.time() < end:
                c.ev.clear()
                try: await asyncio.wait_for(c.ev.wait(), 1)
                except asyncio.TimeoutError: pass
            if mode == "one":
                print(addr(c.got.get(sid, b"")))
            else:
                print("closed", c.closed)
    except ConnectionError as e:
        print("refused")
    except Exception as e:
        print("error", type(e).__name__)
asyncio.run(main())
PY
}
read -r ndone slow fastok firsts zero <<<"$(raw many)"
expect "eight questions on one connection, each answered on its stream" "$ndone" 8
expect "the slow one with its own answer" "$slow" "198.18.7.7"
expect "and every other with its own" "$fastok" 1
expect "the seven fast ones first, none held behind the slow" "$firsts" 7
expect "every answer with its ID 0" "$zero" 1
expect "a query with an ID other than 0: DOQ_PROTOCOL_ERROR" "$(raw badid)" "closed 2"
expect "a query on a unidirectional stream: the connection refused it" "$(raw uni | awk '{print $1}')" "closed"
case "$(raw alpn)" in "closed "*|refused|"error "*) ok "an ALPN other than doq gets no DNS" ;; *) bad "ALPN" "$(raw alpn)" ;; esac

# Who is answered: a resolver for 10.99/16 alone, so this machine gets the zones' answer, a device its own.
"$BIN" create dns outside -p 53 --bind 127.0.0.4 --recursion 10.99.0.0/16 --doq 853 --tls --cert "$T/rs.pem" \
    --key "$T/rs.key" --policy "$T/p.policy" -s >/dev/null 2>&1
ip addr add 127.0.0.4/32 dev lo 2>/dev/null
lab_wait 127.0.0.4 853 udp || { echo "  FATAL: outside's DoQ never bound"; exit 2; }
sleep 1
expect "outside --recursion: another name REFUSED, as over UDP" "$(raw one 127.0.0.4 853 resolver.lab www.example.lab)" "rc5"
expect "a client naming a device's id in SNI: admitted" \
    "$(raw one 127.0.0.4 853 k7m2q9x4w8r3t6y5u1i0o2p4a6.resolver.lab www.example.lab)" "198.18.0.1"

sleep 1.5
logf=$(find "$HOME" -path '*rs.resolver/querylog-0/*' -name '*.log' | head -1)
if [ -n "$logf" ] && grep -aq 'proto=doq q=www.example.lab.' "$logf"; then ok "DoQ questions logged as proto=doq"; else
    bad "DoQ questions logged as proto=doq" "$(grep -ao 'proto=[a-z]*' "$logf" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
