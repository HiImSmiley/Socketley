#!/usr/bin/env bash
# Integration test: the entrance hands a resolver's DoH questions to the resolver's DoH mailbox as messages, rather
# than relaying each request over HTTP/1.1 to its --doh listener, and writes the HTTP answer itself.
#
#   table      the entrance's routes table names the resolver's mailboxes (doh <name> <runtime>:<shards>)
#   direct     a GET over HTTP/2, a POST over HTTP/2 (its body in a DATA frame after the head), and a POST over HTTP/1.1,
#              one of them waiting for 100 Continue before its body, are answered with the DNS answer, application/dns-message, Cache-Control max-age within its TTL and HSTS,
#              counted as handed over (doh_direct), and no connection to the --doh listener is made
#   pipelined  two requests in one write on one HTTP/1.1 connection, each answered, in order, on that connection
#   client     the client is the one the entrance saw: from 127.0.0.2, which --recursion local does not admit, 403,
#              and an X-Forwarded-For of the client's own naming 127.0.0.1 changes nothing
#   restarted  a resolver stopped and started is connected to again at the next question, and answers it
#   relayed    a POST of another type is the listener's to refuse (415), not handed over; with the mailbox gone, a
#              request is relayed to the listener and answered as before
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

echo "=== Integration: DoH handed to the resolver's mailbox ==="
for c in curl openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
curl -V | grep -q HTTP2 || { echo "  SKIP: curl without HTTP/2"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_doh_direct
T="$SOCKETLEY_TMPD"
RS="home home-proxy"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
GATE=8443 DOH=8053

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=doh.home.lab" -keyout doh.key -out doh.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:doh.home.lab,DNS:home.lab\n' > doh.ext
openssl x509 -req -in doh.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile doh.ext -out doh.pem \
    >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create proxy home-proxy -p "$GATE" --tls --cert "$T/doh.pem" --key "$T/doh.key" -s >/dev/null 2>&1
"$BIN" create dns home -p 53 --bind 127.0.0.1 --zone home.lab --publish 127.0.0.1 --proxy-port "$GATE" \
    --recursion local --doh "$DOH" --domain doh -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: home never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
lab_wait 127.0.0.1 "$DOH" tcp || { echo "  FATAL: --doh never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }

# The query for `name` (A) in wire form with ID `id`, base64url without padding, and raw in a file.
query() { python3 - "$@" <<'PY'
import base64, struct, sys
name, out, qid = sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0
q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
open(out, "wb").write(q)
print(base64.urlsafe_b64encode(q).decode().rstrip("="))
PY
}
# What an answer in file $1 says: rcode and the first A.
answer() { python3 - "$1" <<'PY'
import socket, struct, sys
m = open(sys.argv[1], "rb").read()
if len(m) < 12: print("none -"); sys.exit()
at = 12
while m[at]: at += 1 + m[at]
at += 5
addr = "-"
if struct.unpack("!H", m[6:8])[0]:
    at += 2 if m[at] >= 0xC0 else 1
    addr = socket.inet_ntoa(m[at+10:at+14])
print(m[3] & 15, addr)
PY
}
direct() { "$BIN" stats home | awk -F: '$1=="doh_direct"{print $2}'; }
# The count once it is `$1`, as the worker publishes its figures a moment after: what it is after five seconds if not.
direct_is() { local v; for _ in $(seq 1 50); do v=$(direct); [ "$v" = "$1" ] && break; sleep 0.1; done; echo "$v"; }
listener_conns() { ss -Htn state established "( sport = :$DOH )" 2>/dev/null | wc -l; }
via() { curl -s --max-time 10 --cacert "$T/ca.pem" --resolve "doh.home.lab:$GATE:127.0.0.1" "$@"; }

# ── the table ───────────────────────────────────────────────────────────────
line=""
for _ in $(seq 1 100); do
    line=$(find "$HOME" -name 'routes-*' -exec cat {} + 2>/dev/null | grep '^doh doh.home.lab ')
    [ -n "$line" ] && break; sleep 0.1
done
expect "the entrance's table names the resolver's mailbox" "$line" "doh doh.home.lab home:1"

# ── handed over ─────────────────────────────────────────────────────────────
b64=$(query www.example.lab "$T/q.bin")
code=""
for _ in $(seq 1 100); do
    code=$(via --http2 -o "$T/a.bin" -w '%{http_code} %{http_version}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")
    [ "${code%% *}" = 200 ] && break; sleep 0.1
done
sleep 1.5; d0=$(direct)
hdr=$(via --http2 -D - -o "$T/a.bin" "https://doh.home.lab:$GATE/dns-query?dns=$b64")
has "a GET over HTTP/2 is answered 200" "$hdr" "HTTP/2 200"
has "as application/dns-message" "$hdr" "content-type: application/dns-message"
has "under HSTS, as any answer of a TLS entrance" "$hdr" "strict-transport-security: max-age=31536000"
age=$(sed -n 's/^cache-control: max-age=\([0-9]*\).*/\1/p' <<<"$hdr" | tr -d '\r')
if [ -n "$age" ] && [ "$age" -gt 0 ] && [ "$age" -le 86400 ]; then ok "with Cache-Control max-age within its TTL ($age)"
else bad "with Cache-Control max-age within its TTL" "'$age'"; fi
expect "with the answer" "$(answer "$T/a.bin")" "0 198.18.0.1"
expect "handed to the mailbox" "$(direct_is $((d0 + 1)))" "$((d0 + 1))"
code=$(via --http2 -o "$T/a.bin" -w '%{http_code}' -H 'Content-Type: application/dns-message' --data-binary "@$T/q.bin" \
    "https://doh.home.lab:$GATE/dns-query")
expect "a POST over HTTP/2, its body after its head, is answered" "$code $(answer "$T/a.bin")" "200 0 198.18.0.1"
code=$(via --http1.1 -o "$T/a.bin" -w '%{http_code}' -H 'Content-Type: application/dns-message' --data-binary "@$T/q.bin" \
    "https://doh.home.lab:$GATE/dns-query")
expect "a POST over HTTP/1.1 is answered" "$code $(answer "$T/a.bin")" "200 0 198.18.0.1"
t=$(via --http1.1 -o "$T/a.bin" -w '%{http_code} %{time_total}' -H 'Content-Type: application/dns-message' \
    -H 'Expect: 100-continue' --data-binary "@$T/q.bin" "https://doh.home.lab:$GATE/dns-query")
expect "a POST over HTTP/1.1 that waits for 100 Continue is told to go on, and answered" \
    "${t%% *} $(answer "$T/a.bin") $(awk '{print ($2 < 0.5) ? "at once" : "after " $2 " s"}' <<<"$t")" \
    "200 0 198.18.0.1 at once"
expect "all three handed over" "$(direct_is $((d0 + 4)))" "$((d0 + 4))"
expect "and the --doh listener was never connected to" "$(listener_conns)" 0

# ── pipelined ───────────────────────────────────────────────────────────────
query www.example.lab "$T/p1.bin" 4660 >/dev/null
query ns.home.lab "$T/p2.bin" 22136 >/dev/null
r=$(python3 - "$GATE" "$T/ca.pem" "$T/p1.bin" "$T/p2.bin" <<'PY'
import socket, ssl, struct, sys
gate, ca = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=ca); ctx.set_alpn_protocols(["http/1.1"])
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", gate), timeout=10), server_hostname="doh.home.lab")
reqs = b""
for f in sys.argv[3:]:
    body = open(f, "rb").read()
    reqs += (b"POST /dns-query HTTP/1.1\r\nHost: doh.home.lab\r\nContent-Type: application/dns-message\r\n"
             b"Content-Length: %d\r\n\r\n" % len(body)) + body
s.sendall(reqs)
buf, ids = b"", []
while len(ids) < 2:
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d: print("closed", ids); sys.exit()
        buf += d
    head, buf = buf.split(b"\r\n\r\n", 1)
    n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")][0])
    while len(buf) < n: buf += s.recv(65536)
    body, buf = buf[:n], buf[n:]
    ids.append("%s:%d" % (head.split(b" ")[1].decode(), struct.unpack("!H", body[:2])[0]))
print(" ".join(ids))
PY
)
expect "two requests in one write, each answered in order on the connection" "$r" "200:4660 200:22136"

# ── the client the entrance saw ─────────────────────────────────────────────
sleep 1.5; d0=$(direct)
expect "a client from 127.0.0.2, which --recursion local does not admit, is refused 403" \
    "$(via --http2 --interface 127.0.0.2 -o /dev/null -w '%{http_code}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")" 403
expect "and its own X-Forwarded-For naming 127.0.0.1 changes nothing" \
    "$(via --http2 --interface 127.0.0.2 -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 127.0.0.1' \
        "https://doh.home.lab:$GATE/dns-query?dns=$b64")" 403
expect "both handed over, and refused by the resolver" "$(direct_is $((d0 + 2)))" "$((d0 + 2))"

# ── relayed ─────────────────────────────────────────────────────────────────
sleep 1.5; d0=$(direct)
expect "a POST of another type is the listener's to refuse: 415" \
    "$(via --http2 -o /dev/null -w '%{http_code}' -H 'Content-Type: text/plain' --data-binary "@$T/q.bin" \
        "https://doh.home.lab:$GATE/dns-query")" 415
expect "not handed over" "$(sleep 1.5; direct)" "$d0"
# The entrance keeps a connection to the mailbox: a resolver started again is connected to again at the next question.
"$BIN" stop home >/dev/null 2>&1; "$BIN" start home >/dev/null 2>&1
lab_wait 127.0.0.1 "$DOH" tcp || { echo "  FATAL: --doh never came back"; exit 2; }
code=""
for _ in $(seq 1 50); do
    code=$(via --http2 -o "$T/a.bin" -w '%{http_code}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")
    [ "$code" = 200 ] && break; sleep 0.1
done
expect "a resolver started again is answered from at once" "$code $(answer "$T/a.bin")" "200 0 198.18.0.1"
expect "handed over to the new run" "$([ "$(direct_is 1)" -ge 1 ] && echo yes)" yes
# With no mailbox to connect to -- the resolver started again and its socket taken away before the next question --
# the request is relayed to the listener, and answered as before.
"$BIN" stop home >/dev/null 2>&1; "$BIN" start home >/dev/null 2>&1
lab_wait 127.0.0.1 "$DOH" tcp || { echo "  FATAL: --doh never came back"; exit 2; }
box=$(find "$(dirname "$SOCKETLEY_SOCKET")" -name 'doh-0.sock' 2>/dev/null | head -1)
[ -n "$box" ] && rm -f "$box"
sleep 1.5; d0=$(direct)
code=""
for _ in $(seq 1 50); do
    code=$(via --http2 -o "$T/a.bin" -w '%{http_code}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")
    [ "$code" = 200 ] && break; sleep 0.1
done
expect "with the mailbox gone, a request is relayed to the listener and answered" "$code $(answer "$T/a.bin")" \
    "200 0 198.18.0.1"
expect "not handed over" "$(sleep 1.5; direct)" "$d0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
