#!/usr/bin/env bash
# Integration test: DNS over TLS (RFC 7858) from a resolver's --dot port, as the clients people use see it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   flags      --dot without --tls, --tls without --dot (pointing at --dot), and --dot on the runtime's own port refused
#   clients    kdig +tls and dig +tls get the lab's answers, the certificate checked against the test's CA by name;
#              openssl s_client is given ALPN "dot" and the certificate --cert names, over TLS 1.2 and 1.3 alike
#   order      many questions pipelined on one TLS connection, each answered under its own ID, the cached ones ahead
#              of one a slow forwarder holds, the slow one last and whole
#   options    a padded query is answered padded to a multiple of 468 bytes over DoT and not padded over plain TCP;
#              keepalive is offered as DoT's idle time (30 s) over DoT and TCP's (10 s) over TCP, never over UDP;
#              a client cookie is answered with a 16-byte server cookie (RFC 9018)
#   idle       a DoT connection left quiet is closed after --idle-timeout, not before
#   log        DoT questions are logged as proto=dot, and counted
#   entrance   --tls without --cert takes --proxy's entrance's certificate, DoT waits for it to be written and is
#              served within seconds of it being there
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_clock.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: DNS over TLS ==="
for c in dig kdig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
ip addr add 127.0.0.50/32 dev lo 2>/dev/null
ip addr add 127.0.0.4/32 dev lo 2>/dev/null

daemon_isolate resolver_dot
T="$SOCKETLEY_TMPD"
RS="rs quiet front ent bad"
FAKE=""
cleanup() {
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# ── a CA of the test's, and the resolver's certificate ──────────────────────
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=resolver.lab" -keyout rs.key -out rs.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:resolver.lab\n' > rs.ext
openssl x509 -req -in rs.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile rs.ext -out rs.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 600 normal x.slow.lab=198.18.7.7 &
FAKE=$!

# ── flags ───────────────────────────────────────────────────────────────────
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --dot 5391 2>&1)
has "--dot without --tls is refused" "$out" "--dot requires --tls"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --tls --cert "$T/rs.pem" --key "$T/rs.key" 2>&1)
has "--tls without --dot is refused, pointing at --dot" "$out" "--tls secures --dot"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --dot 5390 --tls --cert "$T/rs.pem" \
    --key "$T/rs.key" 2>&1)
has "--dot on the runtime's own port is refused" "$out" "a port of its own"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create dns bad -p 5390 --bind 127.0.0.9 --recursion local --dot 5391 --tls --proxy none 2>&1)
has "--tls with no certificate and no entrance is refused" "$out" "--cert"
"$BIN" remove bad >/dev/null 2>&1

"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --forward slow.lab=127.0.0.50:5353 --dot 853 --tls \
    --cert "$T/rs.pem" --key "$T/rs.key" -s >/dev/null 2>&1
lab_wait 127.0.0.1 853 tcp || { echo "  FATAL: DoT never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }

# ── clients ─────────────────────────────────────────────────────────────────
expect "kdig +tls, the certificate checked by name against the CA" \
    "$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +time=5 +retry=0 @127.0.0.1 -p 853 www.example.lab A +short)" \
    "198.18.0.1"
expect "dig +tls" "$(dig +tls +tries=1 +time=5 @127.0.0.1 -p 853 www.example.lab AAAA +short)" "2001:db8::1"
expect "a CNAME chain over DoT" \
    "$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +time=5 +retry=0 @127.0.0.1 -p 853 chain1.example.lab A +short | tail -1)" \
    "198.18.0.1"
out=$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=other.name +time=5 +retry=0 @127.0.0.1 -p 853 www.example.lab A 2>&1)
lacks "a client checking for another name refuses the certificate" "$out" "198.18.0.1"
s_client() { echo | timeout 10 openssl s_client -connect 127.0.0.1:853 -CAfile "$T/ca.pem" -verify_hostname resolver.lab \
    -alpn dot "$@" 2>&1; }
out=$(s_client -tls1_3)
has "openssl s_client: ALPN dot negotiated" "$out" "ALPN protocol: dot"
# OpenSSL 3.0 writes "CN = name", 3.5 "CN=name".
has "and the certificate --cert names" "${out// = /=}" "CN=resolver.lab"
has "verified against the CA" "$out" "Verify return code: 0 (ok)"
has "over TLS 1.3" "$out" "TLSv1.3"
has "and over TLS 1.2" "$(s_client -tls1_2)" "TLSv1.2"

# One DoT connection from Python's ssl, and the answers it gets, as id:rcode:flags:padded-length:options lines.
dot_py() { python3 - "$T/ca.pem" "$@" <<'PY'
import socket, ssl, struct, sys, time
ca, mode = sys.argv[1], sys.argv[2]
def query(i, name, qtype=1, opts=b""):
    q = struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 1)
    q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    return q + b"\0" + struct.pack("!HHIH", 41, 1232, 0, len(opts)) + opts
def options(m):
    # The options of the OPT record, the message's last.
    at, found = 12, {}
    while m[at]: at += 1 + m[at]
    at += 5
    for _ in range(sum(struct.unpack("!HHH", m[6:12]))):
        while m[at] and m[at] < 0xC0: at += 1 + m[at]
        at += 2 if m[at] >= 0xC0 else 1
        rtype, rlen = struct.unpack("!H", m[at:at+2])[0], struct.unpack("!H", m[at+8:at+10])[0]
        rd = m[at+10:at+10+rlen]; at += 10 + rlen
        o = 0
        while rtype == 41 and o + 4 <= len(rd):
            code, olen = struct.unpack("!HH", rd[o:o+4]); found[code] = rd[o+4:o+4+olen]; o += 4 + olen
    return found
import os
AT = os.environ.get("DOT_AT", "127.0.0.1")
def connect(tls):
    s = socket.create_connection((AT, 853 if tls else 53), 5)
    if tls:
        ctx = ssl.create_default_context(cafile=ca)
        s = ctx.wrap_socket(s, server_hostname="resolver.lab")
    s.settimeout(5)
    return s
def answers(s, want):
    buf, got = b"", []
    t0 = time.time()
    while len(got) < want:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d: break
        buf += d
        while len(buf) >= 2 and len(buf) >= 2 + struct.unpack("!H", buf[:2])[0]:
            n = struct.unpack("!H", buf[:2])[0]; got.append((buf[2:2+n], time.time() - t0)); buf = buf[2+n:]
    return got
frame = lambda q: struct.pack("!H", len(q)) + q
def first_a(m):
    # The first answer's address: past the question, a compressed owner, ten bytes of type to length.
    at = 12
    while m[at]: at += 1 + m[at]
    at += 5
    at += 2 if m[at] >= 0xC0 else 1
    return socket.inet_ntoa(m[at + 10:at + 14]) if struct.unpack("!H", m[6:8])[0] else "-"
if mode == "order":
    s = connect(True)
    qs = [query(1, "x.slow.lab")] + [query(i, "www.example.lab") for i in range(2, 21)]
    s.sendall(b"".join(frame(q) for q in qs))
    got = answers(s, 20)
    ids = [struct.unpack("!H", m[:2])[0] for m, _ in got]
    fast = [t for m, t in got if m[:2] != b"\x00\x01"]
    slow = [m for m, _ in got if m[:2] == b"\x00\x01"]
    print(len(got), int(sorted(ids) == list(range(1, 21))), ids.index(1) if 1 in ids else -1,
          int(bool(fast) and max(fast) < 0.5), first_a(slow[0]) if slow else "-")
elif mode in ("pad", "pad-tcp"):
    s = connect(mode == "pad")
    s.sendall(frame(query(7, "www.example.lab", 1, struct.pack("!HH", 12, 0))))
    m, _ = answers(s, 1)[0]
    print(len(m), len(m) % 468, int(12 in options(m)))
elif mode in ("keep", "keep-tcp"):
    s = connect(mode == "keep")
    s.sendall(frame(query(8, "www.example.lab", 1, struct.pack("!HH", 11, 0))))
    m, _ = answers(s, 1)[0]
    o = options(m)
    print(struct.unpack("!H", o[11])[0] if 11 in o and len(o[11]) == 2 else -1)
elif mode == "keep-udp":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)
    u.sendto(query(9, "www.example.lab", 1, struct.pack("!HH", 11, 0)), ("127.0.0.1", 53))
    m, _ = u.recvfrom(4096)
    print(int(11 in options(m)))
elif mode == "cookie":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)
    u.sendto(query(10, "www.example.lab", 1, struct.pack("!HH", 10, 8) + b"\x11" * 8), ("127.0.0.1", 53))
    m, _ = u.recvfrom(4096)
    c = options(m).get(10, b"")
    print(len(c), int(c[:8] == b"\x11" * 8), c[8] if len(c) > 8 else -1)
elif mode == "idle":
    s = connect(True)
    s.sendall(frame(query(11, "www.example.lab")))
    answers(s, 1)
    t0 = time.time(); s.settimeout(15)
    try:
        d = s.recv(1)
    except (socket.timeout, ssl.SSLError, ConnectionError):
        d = None
    print(round(time.time() - t0, 1), int(d == b""))
PY
}

# ── order ───────────────────────────────────────────────────────────────────
kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +time=5 +retry=0 @127.0.0.1 -p 853 www.example.lab A >/dev/null 2>&1
read -r n allids slowat fastfirst addr <<<"$(dot_py order)"
expect "twenty questions pipelined on one TLS connection, twenty answers" "$n" 20
expect "each under its own ID, once" "$allids" 1
expect "the slow one comes last" "$slowat" 19
expect "the cached ones go out before it is answered" "$fastfirst" 1
expect "and the slow one is answered whole" "$addr" 198.18.7.7

# ── options ─────────────────────────────────────────────────────────────────
read -r len rem padopt <<<"$(dot_py pad)"
expect "a padded query over DoT: the answer a multiple of 468 bytes ($len)" "$rem $padopt" "0 1"
read -r len rem padopt <<<"$(dot_py pad-tcp)"
expect "over plain TCP not padded" "$padopt" 0
expect "keepalive over DoT: its idle time, 30 s in 100 ms units" "$(dot_py keep)" 300
expect "over TCP: 10 s" "$(dot_py keep-tcp)" 100
expect "never over UDP" "$(dot_py keep-udp)" 0
read -r clen cmine cver <<<"$(dot_py cookie)"
expect "a client cookie is answered with it and a 16-byte server cookie, version 1" "$clen $cmine $cver" "24 1 1"
has "dig +cookie sees it" "$(dig +cookie +tries=1 +time=5 @127.0.0.1 www.example.lab A 2>&1)" "COOKIE:"

# ── idle ────────────────────────────────────────────────────────────────────
"$BIN" create dns quiet -p 53 --bind 127.0.0.2 --recursion local --dot 853 --tls --cert "$T/rs.pem" --key "$T/rs.key" \
    --idle-timeout 2s -s >/dev/null 2>&1
lab_wait 127.0.0.2 853 tcp || { echo "  FATAL: quiet's DoT never bound"; exit 2; }
read -r took closed <<<"$(DOT_AT=127.0.0.2 dot_py idle)"
if [ "$closed" = 1 ] && awk -v t="$took" 'BEGIN{exit !(t >= 1.5 && t <= 4.5)}'; then
    ok "a quiet DoT connection is closed after --idle-timeout 2s (${took} s)"; else
    bad "a quiet DoT connection is closed after --idle-timeout 2s" "closed $closed after $took s"; fi

# ── log and counts ──────────────────────────────────────────────────────────
sleep 1.5
logf=$(find "$HOME" -path '*rs.resolver/queries-0/*' -name '*.log' | head -1)
if [ -n "$logf" ] && grep -aq 'proto=dot q=www.example.lab.' "$logf"; then ok "DoT questions are logged as proto=dot"; else
    bad "DoT questions are logged as proto=dot" "$(grep -ao 'proto=[a-z]*' "$logf" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; fi
dq=0
for _ in $(seq 1 20); do
    dq=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="dot_queries"{print $2}')
    [ "${dq:-0}" -ge 20 ] && break; sleep 0.25
done
if [ "${dq:-0}" -ge 20 ]; then ok "and counted ($dq)"; else bad "and counted" "dot_queries ${dq:-none}"; fi

# ── shards: tickets and devices ─────────────────────────────────────────────
# A session resumed on whichever of four shards the port hands the next connection to, since every shard seals its
# tickets with the keys of the runtime's region; and a device's id, the first label of the name the client asks for.
printf '||ads.example.lab^\n' > "$T/ads.txt"
printf 'group kids block-answer=nxdomain\ndevice tablet k7m2q9x4w8r3t6y5u1i0o2p4a6 group=kids\n' > "$T/dev.policy"
"$BIN" create dns fours -p 53 --bind 127.0.0.4 --recursion 10.99.0.0/16 --dot 853 --tls --cert "$T/rs.pem" --key "$T/rs.key" \
    --shards 4 --blocklist "$T/ads.txt" --policy "$T/dev.policy" -s >/dev/null 2>&1
RS="$RS fours"
lab_wait 127.0.0.4 853 tcp || { echo "  FATAL: fours' DoT never bound"; exit 2; }
sleep 1.5
sess() { sleep 0.6 | timeout 10 openssl s_client -connect 127.0.0.4:853 -CAfile "$T/ca.pem" -alpn dot -tls1_3 "$@" 2>&1; }
sess -sess_out "$T/s.pem" >/dev/null
reused=0
for _ in $(seq 1 12); do sess -sess_in "$T/s.pem" | grep -q '^Reused, TLSv1.3' && reused=$((reused + 1)); done
expect "a session resumed on every connection over four shards" "$reused" 12
sni() { kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab "$@" +time=5 +retry=0 @127.0.0.4 -p 853 ads.example.lab A; }
# This machine is outside --recursion here: a device is answered from wherever it asks, and nobody else.
has "a client naming a device's id in SNI is the device, in its group" \
    "$(sni +tls-sni=k7m2q9x4w8r3t6y5u1i0o2p4a6.resolver.lab)" "NXDOMAIN"
expect "admitted from an address --recursion does not name" \
    "$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +tls-sni=k7m2q9x4w8r3t6y5u1i0o2p4a6.resolver.lab \
        +time=5 +retry=0 @127.0.0.4 -p 853 www.example.lab A +short)" "198.18.0.1"
has "one naming no device is refused" "$(sni +tls-sni=resolver.lab)" "REFUSED"
has "nor one naming another id" "$(sni +tls-sni=k7m2q9x4w8r3t6y5u1i0o2p4a7.resolver.lab)" "REFUSED"

# ── the entrance's certificate ──────────────────────────────────────────────
"$BIN" create proxy front -p 8443 --bind 127.0.0.1 -s >/dev/null 2>&1
"$BIN" create dns ent -p 53 --bind 127.0.0.3 --recursion local --proxy front --dot 853 --tls -s >/dev/null 2>&1
cert=$("$BIN" show ent 2>/dev/null | sed -n 's/.*"cert_path": *"\([^"]*\)".*/\1/p')
key=$("$BIN" show ent 2>/dev/null | sed -n 's/.*"key_path": *"\([^"]*\)".*/\1/p')
has "--tls without --cert takes --proxy's entrance's certificate" "$cert" "entrance-front"
has "while it is not written, DoT waits for it" "$(grep 'ent' "$SOCKETLEY_DLOG")" "waiting for its certificate"
if ss -ltn | grep -q '127.0.0.3:853 '; then bad "and is not served meanwhile" "listening"; else ok "and is not served meanwhile"; fi
mkdir -p "$(dirname "$cert")" && cp "$T/rs.pem" "$cert" && cp "$T/rs.key" "$key"
if lab_wait 127.0.0.3 853 tcp; then ok "once it is there, DoT is served within seconds"; else
    bad "once it is there, DoT is served within seconds" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
expect "and answers" \
    "$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +time=5 +retry=0 @127.0.0.3 -p 853 www.example.lab A +short)" \
    "198.18.0.1"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
