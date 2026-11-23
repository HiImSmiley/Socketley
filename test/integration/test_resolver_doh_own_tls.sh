#!/usr/bin/env bash
# Integration test: DoH on the resolver's own TLS with no entrance in front, DoH's JSON form, DDR (RFC 9462) and the
# one-time Apple profile link.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   own       --doh <port> --tls with no entrance: the resolver listens on its port itself, not on loopback alone;
#             RFC 8484 GET and POST over HTTP/2 and HTTP/1.1 answer; a certificate that does not load refuses the start
#   json      /resolve?name=&type= and /dns-query?name= answer Google's JSON: A, AAAA by number, MX, NXDOMAIN with the
#             SOA in Authority, cd=1 sets CD, a name that is none is 400
#   ddr       _dns.resolver.arpa SVCB and _dns.<domain> SVCB name its DoH, DoT and DoQ with their ports and hints;
#             without --domain, NODATA
#   profile   `profile <device>` gives a link that serves a .mobileconfig once (plistlib reads it), 404 after;
#             --dot names the device's DoT name; a token of the wrong shape is 404
#   idle      an HTTP/2 session left quiet is closed after --idle-timeout, as a DoT connection is, not held for ever;
#             so is a connection that never sends its TLS hello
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

echo "=== Integration: DoH on its own TLS, DoH-JSON, DDR, Apple profiles ==="
for c in dig curl openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_doh_own
T="$SOCKETLEY_TMPD"
RS="home bare badcert quiet"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=dns.home.lab" -keyout rs.key -out rs.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:dns.home.lab,DNS:*.dns.home.lab\n' > rs.ext
openssl x509 -req -in rs.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile rs.ext -out rs.pem >/dev/null 2>&1
cd - >/dev/null || exit 2
ip addr add 10.250.0.53/32 dev lo 2>/dev/null

C=(curl -s -m 8 --cacert "$T/ca.pem" --resolve dns.home.lab:8443:10.250.0.53)
# A query's wire form as RFC 8484's GET carries it: base64url, no padding.
b64q() { python3 -c 'import base64,struct,sys
n=sys.argv[1]; t=int(sys.argv[2])
q=struct.pack(">HHHHHH",0,0x0100,1,0,0,0)+b"".join(bytes([len(l)])+l.encode() for l in n.split("."))+b"\0"+struct.pack(">HH",t,1)
print(base64.urlsafe_b64encode(q).decode().rstrip("="))' "$@"; }
rawq() { python3 -c 'import struct,sys
n=sys.argv[1]; t=int(sys.argv[2])
sys.stdout.buffer.write(struct.pack(">HHHHHH",0,0x0100,1,0,0,0)+b"".join(bytes([len(l)])+l.encode() for l in n.split("."))+b"\0"+struct.pack(">HH",t,1))' "$@"; }
# The A records of a wire answer on stdin, as text.
addrs() { python3 -c 'import sys
m=sys.stdin.buffer.read(); import struct
qd,an=struct.unpack(">HH",m[4:8]); o=12
def skip(o):
    while True:
        l=m[o]
        if l==0: return o+1
        if l>=192: return o+2
        o+=1+l
for _ in range(qd): o=skip(o)+4
out=[]
for _ in range(an):
    o=skip(o); t,c,ttl,ln=struct.unpack(">HHIH",m[o:o+10]); o+=10
    if t==1: out.append(".".join(str(b) for b in m[o:o+4]))
    o+=ln
print(" ".join(out))'; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
printf 'device iphone k7m2q9x4w8r3t6y5u1i0o2p4a6\n' > "$T/p.policy"
"$BIN" create dns home -p 53 --bind 10.250.0.53 --recursion 127.0.0.0/8,10.250.0.0/24 --doh 8443 --dot 853 --doq 8853 --tls \
    --cert "$T/rs.pem" --key "$T/rs.key" --domain dns.home.lab --policy "$T/p.policy" --proxy none -s >/dev/null 2>&1
lab_wait 10.250.0.53 8443 tcp || { echo "  FATAL: DoH never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1

# ── own TLS ─────────────────────────────────────────────────────────────────
expect "listening on its address, not loopback alone" "$(ss -ltn | grep -c '10.250.0.53:8443 ')" "1"
expect "RFC 8484 GET over HTTP/2" \
    "$("${C[@]}" --http2 "https://dns.home.lab:8443/dns-query?dns=$(b64q www.example.lab 1)" | addrs)" "198.18.0.1"
expect "RFC 8484 GET over HTTP/1.1" \
    "$("${C[@]}" --http1.1 "https://dns.home.lab:8443/dns-query?dns=$(b64q www.example.lab 1)" | addrs)" "198.18.0.1"
rawq mail.example.lab 1 > "$T/q.bin"
expect "RFC 8484 POST" "$("${C[@]}" --http2 -H 'content-type: application/dns-message' --data-binary @"$T/q.bin" \
    https://dns.home.lab:8443/dns-query | addrs)" "198.18.0.25"
out=$("$BIN" create dns badcert -p 5399 --bind 127.0.0.1 --recursion local --doh 8444 --tls --cert "$T/none.pem" \
    --key "$T/none.key" --proxy none -s 2>&1)
"$BIN" start badcert >/dev/null 2>&1
has "a certificate that does not load refuses the start" "$out $(tail -20 "$SOCKETLEY_DLOG")" "--doh"

# ── JSON ────────────────────────────────────────────────────────────────────
j=$("${C[@]}" "https://dns.home.lab:8443/resolve?name=www.example.lab&type=A")
has "JSON: Status 0" "$j" '"Status":0'
has "JSON: the answer" "$j" '"data":"198.18.0.1"'
has "JSON: its content type" "$("${C[@]}" -o /dev/null -w '%{content_type}' "https://dns.home.lab:8443/resolve?name=www.example.lab")" \
    "application/dns-json"
has "JSON: AAAA by number" "$("${C[@]}" "https://dns.home.lab:8443/resolve?name=www.example.lab&type=28")" '"data":"2001:db8::1"'
has "JSON: MX" "$("${C[@]}" "https://dns.home.lab:8443/resolve?name=example.lab&type=MX")" '"data":"10 mail.example.lab."'
nx=$("${C[@]}" "https://dns.home.lab:8443/resolve?name=nope.example.lab")
has "JSON: NXDOMAIN is Status 3" "$nx" '"Status":3'
has "JSON: with the SOA in Authority" "$nx" '"Authority":[{"name":"example.lab.","type":6'
has "JSON: cd=1 sets CD" "$("${C[@]}" "https://dns.home.lab:8443/resolve?name=www.example.lab&cd=1")" '"CD":true'
has "JSON: Cloudflare's path" "$("${C[@]}" -H 'accept: application/dns-json' "https://dns.home.lab:8443/dns-query?name=www.example.lab")" \
    '"data":"198.18.0.1"'
expect "JSON: a name that is none is 400" \
    "$("${C[@]}" -o /dev/null -w '%{http_code}' "https://dns.home.lab:8443/resolve?name=bad..name")" "400"

# ── DDR ─────────────────────────────────────────────────────────────────────
ddr=$(dig +tries=1 +time=5 @10.250.0.53 _dns.resolver.arpa SVCB +short 2>/dev/null)
case "$ddr" in
    *'dns.home.lab. alpn="h2" port=8443 ipv4hint=10.250.0.53 dohpath="/dns-query{?dns}"'*|*'dns.home.lab. alpn="h2" port=8443 ipv4hint=10.250.0.53 key7="/dns-query{?dns}"'*)
        ok "DDR names its DoH" ;;
    *) bad "DDR names its DoH" "$ddr" ;;
esac
has "its DoT on 853, no port" "$ddr" 'dns.home.lab. alpn="dot" ipv4hint=10.250.0.53'
has "its DoQ on 8853" "$ddr" 'alpn="doq" port=8853'
expect "_dns.<domain> the same" "$(dig +tries=1 +time=5 @10.250.0.53 _dns.dns.home.lab SVCB +short 2>/dev/null | sort)" \
    "$(sort <<<"$ddr")"
expect "_dns.resolver.arpa A is NODATA" "$(dig +tries=1 +time=5 @10.250.0.53 _dns.resolver.arpa A +short 2>/dev/null)" ""
"$BIN" create dns bare -p 5398 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 5398
expect "without --domain, no DDR" "$(dig +tries=1 +time=5 @127.0.0.1 -p 5398 _dns.resolver.arpa SVCB +short 2>/dev/null)" ""

# ── profile ─────────────────────────────────────────────────────────────────
link=$("$BIN" home profile iphone 2>/dev/null | grep -o 'https://[^ ]*' | head -1)
has "a link for the device" "$link" "https://dns.home.lab:8443/profile/"
"${C[@]}" -D "$T/h1" -o "$T/p1" "$link"
has "served as a configuration profile" "$(cat "$T/h1")" "application/x-apple-aspen-config"
pl=$(python3 -c 'import plistlib,sys
p=plistlib.load(open(sys.argv[1],"rb"))
c=p["PayloadContent"][0]
print(p["PayloadType"], c["PayloadType"], c["DNSSettings"]["DNSProtocol"], c["DNSSettings"]["ServerURL"])' "$T/p1" 2>&1)
has "plistlib reads it: a DoH profile" "$pl" "Configuration com.apple.dnsSettings.managed HTTPS https://dns.home.lab:8443/dns-query/k7m2q9x4w8r3t6y5u1i0o2p4a6"
expect "the link works once" "$("${C[@]}" -o /dev/null -w '%{http_code}' "$link")" "404"
expect "a token of the wrong shape is 404" \
    "$("${C[@]}" -o /dev/null -w '%{http_code}' "https://dns.home.lab:8443/profile/../../etc/passwd")" "404"
pout=$("$BIN" home profile iphone --dot 2>&1)
link=$(grep -o 'https://[^ ]*' <<<"$pout" | head -1)
[ -n "$link" ] || bad "profile --dot gives a link" "$pout"
"${C[@]}" -o "$T/p2" "$link"
pl=$(python3 -c 'import plistlib,sys
c=plistlib.load(open(sys.argv[1],"rb"))["PayloadContent"][0]
print(c["DNSSettings"]["DNSProtocol"], c["DNSSettings"]["ServerName"])' "$T/p2" 2>&1)
expect "--dot: a DoT profile for the device's name" "$pl" "TLS k7m2q9x4w8r3t6y5u1i0o2p4a6.dns.home.lab"
has "no profile for a device the policy has not" "$("$BIN" home profile nobody 2>&1)" "nobody"

# ── idle ────────────────────────────────────────────────────────────────────
"$BIN" create dns quiet -p 5397 --bind 127.0.0.1 --recursion local --doh 8446 --tls --cert "$T/rs.pem" --key "$T/rs.key" \
    --idle-timeout 2s --proxy none -s >/dev/null 2>&1
lab_wait 127.0.0.1 8446 tcp || bad "the quiet resolver's DoH bound" "$(tail -3 "$SOCKETLEY_DLOG")"
# An HTTP/2 session opened (preface and SETTINGS) and then left quiet: the seconds until the resolver closes it.
read -r alpn took <<<"$(python3 -c 'import socket,ssl,sys,time
ctx=ssl.create_default_context(cafile=sys.argv[1]); ctx.set_alpn_protocols(["h2"])
t=ctx.wrap_socket(socket.create_connection(("127.0.0.1",8446),5),server_hostname="dns.home.lab")
t.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"+bytes([0,0,0,4,0,0,0,0,0]))
t.settimeout(20); at=time.time()
try:
    while t.recv(4096): pass
except (socket.timeout,ssl.SSLError,OSError): pass
print(t.selected_alpn_protocol(), int(time.time()-at))' "$T/ca.pem" 2>&1)"
expect "the quiet session spoke HTTP/2" "$alpn" "h2"
if [ "${took:-99}" -ge 2 ] 2>/dev/null && [ "$took" -le 8 ]; then
    ok "a quiet HTTP/2 session is closed after --idle-timeout 2s (${took} s)"; else
    bad "a quiet HTTP/2 session is closed after --idle-timeout 2s" "closed after ${took:-?} s (20 = never)"; fi

# A connection that never says hello: the seconds until it is closed.
took=$(python3 -c 'import socket,time
s=socket.create_connection(("127.0.0.1",8446),5); s.settimeout(20); at=time.time()
try:
    while s.recv(4096): pass
except (socket.timeout,OSError): pass
print(int(time.time()-at))' 2>&1)
if [ "${took:-99}" -ge 2 ] 2>/dev/null && [ "$took" -le 8 ]; then
    ok "a connection that never says hello is closed after --idle-timeout 2s (${took} s)"; else
    bad "a connection that never says hello is closed after --idle-timeout 2s" "closed after ${took:-?} s (20 = never)"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
