#!/usr/bin/env bash
# Integration test: with a certificate of its own, a resolver takes its DoH clients' connections whole. The entrance
# reads a TLS ClientHello that asks for the resolver's name and hands the connection, hello and all, to the resolver's
# DoH mailbox before answering anything; the resolver's process then speaks TLS, HTTP/2 or HTTP/1.1 and answers every
# request of the connection itself.
#
#   handed     a GET over HTTP/2 is answered 200 with the DNS answer, application/dns-message, a max-age within its TTL
#              and HSTS; the connection counted as handed by both sides (doh_handed), no question handed through the
#              mailbox (doh_direct) and none relayed to the --doh listener
#   streams    three GETs and a POST on one HTTP/2 connection: one connection handed, four streams, each answered
#   http/1.1   a client that offers no h2 is handed over all the same and answered over HTTP/1.1, keep-alive and all
#   client     the client is the connection's own far end: from 127.0.0.2, which --recursion local does not admit, 403
#   kept       a CA's TLS-ALPN-01 hello (acme-tls/1) and a hello for a name that is not the resolver's stay with the
#              entrance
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

echo "=== Integration: DoH connections handed to the resolver whole ==="
for c in curl openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
curl -V | grep -q HTTP2 || { echo "  SKIP: curl without HTTP/2"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_doh_handed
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
printf 'subjectAltName=DNS:doh.home.lab,DNS:home.lab,DNS:other.home.lab\n' > doh.ext
openssl x509 -req -in doh.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile doh.ext -out doh.pem \
    >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create proxy home-proxy -p "$GATE" --tls --cert "$T/doh.pem" --key "$T/doh.key" -s >/dev/null 2>&1
"$BIN" create dns home -p 53 --bind 127.0.0.1 --zone home.lab --publish 127.0.0.1 --proxy-port "$GATE" \
    --recursion local --doh "$DOH" --domain doh --tls --cert "$T/doh.pem" --key "$T/doh.key" -s >/dev/null 2>&1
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
stat() { "$BIN" stats "$1" | awk -F: -v k="$2" '$1==k{print $2}'; }
num() { local v; v=$(stat "$1" "$2"); echo "${v:-0}"; }
# A figure once it is `$3`, as a worker publishes its figures a moment after: what it is after five seconds if not.
stat_is() { local v; for _ in $(seq 1 50); do v=$(num "$1" "$2"); [ "$v" = "$3" ] && break; sleep 0.1; done; echo "$v"; }
listener_conns() { ss -Htn state established "( sport = :$DOH )" 2>/dev/null | wc -l; }
via() { curl -s --max-time 10 --cacert "$T/ca.pem" --resolve "doh.home.lab:$GATE:127.0.0.1" "$@"; }

b64=$(query www.example.lab "$T/q.bin")

# The entrance learns that the mailbox takes connections once it is connected to it, which its first question does:
# the requests before that are answered as before, through the mailbox.
handed=0
for _ in $(seq 1 100); do
    via --http2 -o /dev/null "https://doh.home.lab:$GATE/dns-query?dns=$b64"
    handed=$(num home doh_handed)
    [ "$handed" -gt 0 ] && break; sleep 0.1
done
[ "$handed" -gt 0 ] || { echo "  FATAL: no connection was ever handed over: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }

# ── handed ──────────────────────────────────────────────────────────────────
sleep 1.5
h0=$(num home doh_handed); p0=$(num home-proxy doh_handed); s0=$(num home doh_h2_streams); d0=$(num home doh_direct)
hdr=$(via --http2 -D - -o "$T/a.bin" "https://doh.home.lab:$GATE/dns-query?dns=$b64")
has "a GET over HTTP/2 is answered 200" "$hdr" "HTTP/2 200"
has "as application/dns-message" "$hdr" "content-type: application/dns-message"
has "under HSTS, as any answer of a TLS entrance" "$hdr" "strict-transport-security: max-age=31536000"
age=$(sed -n 's/^cache-control: max-age=\([0-9]*\).*/\1/p' <<<"$hdr" | tr -d '\r')
if [ -n "$age" ] && [ "$age" -gt 0 ] && [ "$age" -le 86400 ]; then ok "with Cache-Control max-age within its TTL ($age)"
else bad "with Cache-Control max-age within its TTL" "'$age'"; fi
expect "with the answer" "$(answer "$T/a.bin")" "0 198.18.0.1"
expect "the connection was taken by the resolver" "$(stat_is home doh_handed $((h0 + 1)))" "$((h0 + 1))"
expect "and given by the entrance" "$(stat_is home-proxy doh_handed $((p0 + 1)))" "$((p0 + 1))"
expect "its stream answered by the resolver's own HTTP/2" "$(stat_is home doh_h2_streams $((s0 + 1)))" "$((s0 + 1))"
expect "no question of it crossed the mailbox" "$(num home doh_direct)" "$d0"
expect "and the --doh listener was never connected to" "$(listener_conns)" 0

# ── streams of one connection ───────────────────────────────────────────────
sleep 1.5
h0=$(num home doh_handed); s0=$(num home doh_h2_streams)
query www.example.lab "$T/q2.bin" 4242 >/dev/null
# Options before --next are the GETs'; the POST's come after it, on the same connection.
U="https://doh.home.lab:$GATE/dns-query"
W='%{http_code} %{num_connects}\n'
r=$(via --http2 -w "$W" -o "$T/m1.bin" "$U?dns=$b64" -o "$T/m2.bin" "$U?dns=$b64" -o "$T/m3.bin" "$U?dns=$b64" \
    --next -s --max-time 10 --cacert "$T/ca.pem" --resolve "doh.home.lab:$GATE:127.0.0.1" --http2 -w "$W" \
    -o "$T/m4.bin" -H 'Content-Type: application/dns-message' --data-binary "@$T/q2.bin" "$U" | tr '\n' ' ')
expect "four requests on one connection, each answered" "$r" "200 1 200 0 200 0 200 0 "
expect "the GETs' answers" "$(answer "$T/m1.bin"), $(answer "$T/m2.bin"), $(answer "$T/m3.bin")" \
    "0 198.18.0.1, 0 198.18.0.1, 0 198.18.0.1"
expect "the POST's, its body in a DATA frame after its head" "$(answer "$T/m4.bin")" "0 198.18.0.1"
expect "one connection handed over" "$(stat_is home doh_handed $((h0 + 1)))" "$((h0 + 1))"
expect "four streams on it" "$(stat_is home doh_h2_streams $((s0 + 4)))" "$((s0 + 4))"

# ── HTTP/1.1 ────────────────────────────────────────────────────────────────
sleep 1.5
h0=$(num home doh_handed)
W='%{http_code} %{http_version} %{num_connects}\n'
r=$(via --http1.1 -w "$W" -o "$T/h1.bin" "$U?dns=$b64" \
    --next -s --max-time 10 --cacert "$T/ca.pem" --resolve "doh.home.lab:$GATE:127.0.0.1" --http1.1 -w "$W" \
    -o "$T/h2.bin" -H 'Content-Type: application/dns-message' --data-binary "@$T/q2.bin" "$U" | tr '\n' ' ')
expect "a client that offers no h2 is answered over HTTP/1.1, twice on one connection" "$r" "200 1.1 1 200 1.1 0 "
expect "with the answers" "$(answer "$T/h1.bin"), $(answer "$T/h2.bin")" "0 198.18.0.1, 0 198.18.0.1"
expect "handed over all the same" "$(stat_is home doh_handed $((h0 + 1)))" "$((h0 + 1))"

# ── the client is the connection's own ─────────────────────────────────────
expect "a client from 127.0.0.2, which --recursion local does not admit, is refused 403" \
    "$(via --http2 --interface 127.0.0.2 -o /dev/null -w '%{http_code}' "https://doh.home.lab:$GATE/dns-query?dns=$b64")" 403

# ── kept by the entrance ────────────────────────────────────────────────────
sleep 1.5
h0=$(num home doh_handed); p0=$(num home-proxy doh_handed)
# A CA's validation offers acme-tls/1 alone; the entrance answers it with a certificate of its own or ends it, and
# either way the resolver never sees it.
echo | timeout 5 openssl s_client -connect "127.0.0.1:$GATE" -servername doh.home.lab -alpn acme-tls/1 >/dev/null 2>&1
code=$(curl -s --max-time 10 --cacert "$T/ca.pem" --resolve "other.home.lab:$GATE:127.0.0.1" --http2 -o /dev/null \
    -w '%{http_code}' "https://other.home.lab:$GATE/dns-query?dns=$b64")
# A name the entrance does not route is turned away at its hello (unrecognized_name), which the counts below show
# was not the resolver's doing.
expect "a hello for a name that is not the resolver's is turned away by the entrance" "$code" 000
sleep 1.5
expect "neither handed over" "$(num home doh_handed) $(num home-proxy doh_handed)" "$h0 $p0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
