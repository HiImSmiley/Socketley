#!/usr/bin/env bash
# Integration test: a resolver's --forward, to the targets it names: a forwarder over UDP and TCP, a zone's own
# authoritative server, a router for the home network's reverse names, and encrypted upstreams over DoT and DoH.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   targets    tls:// and https:// without the name the certificate is checked against, a host that is no address,
#              and http:// refused at create
#   do53       a global forwarder is asked with RD and its answer taken; a zone forwarded to ns:// is asked of that
#              server while every other name is resolved from the root; the router's reverse zone (a private block's,
#              which is otherwise answered here) is asked of the router a --forward names
#   dot        tls://addr#name: answers through a socketley resolver's --dot, the certificate checked by name, one
#              connection kept for many questions; a name the certificate is not for gets SERVFAIL, nothing taken
#   doh        https://addr/path#name: answers through a socketley resolver's entrance over HTTP/2, and from a server
#              that speaks only HTTP/1.1, over HTTP/1.1; each counted by the version it went over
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

echo "=== Integration: the resolver's forwarders ==="
for c in dig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
for a in 127.0.0.51 127.0.0.52 127.0.0.53; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_forward
T="$SOCKETLEY_TMPD"
RS="up home-proxy fglobal fzone frouter ftls ftlsbad fh2 fh1 bad"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# ── a CA of the test's: the upstream resolver's certificate and a foreign DoH server's ──
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
leaf() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:%s\n' "$2" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem" >/dev/null 2>&1
}
leaf up doh.home.lab
leaf h1 h1.lab
cd - >/dev/null || exit 2

lab_env
export SOCKETLEY_DNS_UPSTREAM_CA="$T/ca.pem"
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
# Names no runtime of this machine serves, which is what a forwarder is asked for: the machine's own zones are
# asked of their runtimes directly, ahead of any --forward.
remote=""
for i in $(seq 1 20); do remote+=" n$i.remote.example=192.0.2.$i"; done
FAKEDNS_ADDR=127.0.0.53 python3 "$HERE/lib_fake_dns.py" 53 0 normal www.remote.example=192.0.2.80 \
    www.remote.example=2001:db8::80 $remote >/dev/null 2>&1 &
PIDS+=($!)
# The router: the home network's reverse names, as a Fritz!Box answers them.
FAKEDNS_ADDR=127.0.0.52 python3 "$HERE/lib_fake_dns.py" 53 0 normal 1.1.168.192.in-addr.arpa=PTR:router.lan >/dev/null 2>&1 &
PIDS+=($!)
# A DoH server that speaks only HTTP/1.1, answering one name with one address whatever else it is asked.
python3 - "$T/h1.pem" "$T/h1.key" >/dev/null 2>&1 <<'PY' &
import http.server, ssl, struct, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        q = self.rfile.read(int(self.headers["Content-Length"]))
        at = 12
        while q[at]: at += 1 + q[at]
        question = q[12:at + 5]
        a = q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0) + question
        a += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 44])
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(a)))
        self.end_headers()
        self.wfile.write(a)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.51", 8444), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2]); ctx.set_alpn_protocols(["http/1.1"])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
PIDS+=($!)

# ── targets refused ─────────────────────────────────────────────────────────
for t in "tls://127.0.0.2:853" "https://127.0.0.1:8443/dns-query" "tls://resolver.example#resolver.example" \
         "http://127.0.0.1:8053/dns-query"; do
    out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --forward "$t" 2>&1); code=$?
    "$BIN" remove bad >/dev/null 2>&1
    if [ "$code" -ne 0 ] && case "$out" in *--forward*) true ;; *) false ;; esac; then ok "--forward $t is refused"; else
        bad "--forward $t is refused" "rc $code: $out"; fi
done

# ── the upstream: a socketley resolver with DoT and, through its entrance, DoH ──
"$BIN" create proxy home-proxy -p 8443 --tls --cert "$T/up.pem" --key "$T/up.key" -s >/dev/null 2>&1
"$BIN" create dns up -p 53 --bind 127.0.0.2 --zone home.lab --publish 127.0.0.1 --proxy home-proxy --recursion local \
    --forward remote.example=127.0.0.53 --dot 853 --tls --cert "$T/up.pem" --key "$T/up.key" --doh 8053 --domain doh -s \
    >/dev/null 2>&1
lab_wait 127.0.0.2 853 tcp || { echo "  FATAL: the upstream's DoT never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
for _ in $(seq 1 100); do find "$HOME" -name 'routes-*' -exec cat {} + 2>/dev/null | grep -q '^route doh.home.lab ' && break; sleep 0.1; done

mk() { "$BIN" create dns "$1" -p 53 --bind "$2" --recursion local --forward "$3" -s >/dev/null 2>&1
       lab_wait "$2" 53 || { echo "  FATAL: $1 never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }; }
mk fglobal 127.0.0.3 127.0.0.2
mk fzone   127.0.0.4 example.lab=ns://127.0.0.42
mk frouter 127.0.0.5 168.192.in-addr.arpa=127.0.0.52
mk ftls    127.0.0.6 tls://127.0.0.2:853#doh.home.lab
mk ftlsbad 127.0.0.7 tls://127.0.0.2:853#wrong.name
mk fh2     127.0.0.8 https://127.0.0.1:8443/dns-query#doh.home.lab
mk fh1     127.0.0.10 https://127.0.0.51:8444/dns-query#h1.lab

a() { dig +tries=1 +time=6 @"$1" "$2" "${3:-A}" +short 2>&1 | tail -1; }
stat_of() { local v i; for i in $(seq 1 20); do
        v=$("$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k {s+=$2} END {print s+0}')
        [ "${v:-0}" -ge "${3:-1}" ] && break; sleep 0.25; done; echo "${v:-0}"; }

# ── over UDP and TCP ────────────────────────────────────────────────────────
expect "a global forwarder answers" "$(a 127.0.0.3 www.remote.example)" "192.0.2.80"
if [ "$(stat_of up resolver_queries 1)" -ge 1 ]; then ok "and was the one asked"; else bad "and was the one asked" "0"; fi
expect "a zone forwarded to its authoritative server" "$(a 127.0.0.4 mail.example.lab)" "198.18.0.25"
expect "and a name outside it resolved from the root" "$(a 127.0.0.4 www.other.lab)" "198.18.1.7"
expect "the router's reverse names are asked of the router" "$(dig +tries=1 +time=6 @127.0.0.5 -x 192.168.1.1 +short)" \
    "router.lan."
has "and the private reverse names it does not forward are still answered here" \
    "$(dig +tries=1 +time=6 @127.0.0.5 -x 10.1.2.3 2>&1)" "status: NXDOMAIN"

# ── DoT ─────────────────────────────────────────────────────────────────────
expect "over DoT to a socketley resolver" "$(a 127.0.0.6 www.remote.example)" "192.0.2.80"
for i in $(seq 1 10); do a 127.0.0.6 "n$i.remote.example" >/dev/null; done
expect "ten more names, each answered" "$(a 127.0.0.6 n10.remote.example)" "192.0.2.10"
if [ "$(stat_of up dot_queries 11)" -ge 11 ]; then ok "and each went over DoT"; else bad "and each went over DoT" "$(stat_of up dot_queries)"; fi
expect "over one connection, kept" "$(stat_of up dot_conns 1)" 1
has "a certificate not for the name the target gives: SERVFAIL" "$(dig +tries=1 +time=12 @127.0.0.7 www.remote.example 2>&1)" \
    "status: SERVFAIL"
if [ "$(stat_of ftlsbad upstream_tls_failed 1)" -ge 1 ]; then ok "the failed handshake counted"; else
    bad "the failed handshake counted" "$("$BIN" stats ftlsbad | grep upstream_ | tr '\n' ' ')"; fi

# ── DoH ─────────────────────────────────────────────────────────────────────
expect "over DoH through the upstream's entrance" "$(a 127.0.0.8 www.remote.example AAAA)" "2001:db8::80"
if [ "$(stat_of fh2 upstream_h2 1)" -ge 1 ]; then ok "over HTTP/2"; else bad "over HTTP/2" "$("$BIN" stats fh2 | grep upstream_)"; fi
if [ "$(stat_of up doh_post 1)" -ge 1 ]; then ok "and the upstream answered it as DoH"; else bad "and the upstream answered it as DoH" "0"; fi
for i in $(seq 11 16); do a 127.0.0.8 "n$i.remote.example" >/dev/null; done
expect "six more over the one HTTP/2 connection" "$(stat_of fh2 upstream_tls_connects 1)" 1
expect "a server that speaks only HTTP/1.1" "$(a 127.0.0.10 h1test.example)" "192.0.2.44"
if [ "$(stat_of fh1 upstream_h1 1)" -ge 1 ]; then ok "over HTTP/1.1"; else bad "over HTTP/1.1" "$("$BIN" stats fh1 | grep upstream_)"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
