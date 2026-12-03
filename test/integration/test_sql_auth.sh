#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: signing in to the sql runtime (sqldb_P61 6.1, 9.2) with libpq and raw packets -- SCRAM, and
# SCRAM-SHA-256-PLUS over TLS; md5 never offered; ten wrong passwords from one address bar it, the right one included;
# bytes sent behind an SSLRequest end the connection (CVE-2021-23214); GSSENCRequest answered N; an oversized startup
# packet refused; protocol 3.2.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the right SCRAM password refused, or a wrong one taken (28P01 expected)
#   * a runtime that offers md5 or a cleartext password over plain TCP (libpq's require_auth refuses either)
#   * SCRAM-SHA-256-PLUS not offered over TLS, so libpq's channel_binding=require fails, or offered with a binding the
#     client cannot verify
#   * an address that guessed ten times let in with the right password (no bar), or 127.0.0.1 barred (the entrance's
#     every client comes from there)
#   * plaintext queued behind an SSLRequest read as if it came over TLS, the injection of CVE-2021-23214
#   * a GSSENCRequest left unanswered (libpq's gssencmode=prefer then hangs) or answered with anything but N
#   * a startup packet over 10,000 bytes read into memory instead of refused
#   * protocol 3.2 (libpq 18's max_protocol_version=3.2) refused instead of served or negotiated down
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_auth
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1997))
PTLS=$((SL_PORT_BASE + 1998))
# The bar does not count 127.0.0.1, so the barred runtime listens on 127.0.0.2 and the barred client binds 127.0.0.2.
H=127.0.0.2

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: signing in to sql ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" bob bob-pw
chmod 600 "$T/users"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
chmod 600 "$T/key.pem"
daemon_start "$BIN"
"$BIN" create sql pa -p "$P" --bind "$H" --users "$T/users" -s >/dev/null 2>&1
ok "$?" 0 "a runtime on $H starts"
"$BIN" create sql pt -p "$PTLS" --tls --cert "$T/cert.pem" --key "$T/key.pem" --bind 127.0.0.1 --users "$T/users" \
      -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --tls starts"
for _ in $(seq 1 100); do "$(pg_tool pg_isready)" -q -h "$H" -p "$P"; [ $? -le 1 ] && break; sleep 0.1; done
sql_ready "$PTLS" || { echo "  FAIL: the TLS runtime never answered"; exit 1; }

# A statement's answer, "in" when it reached the engine of a signed-in session.
c() { sql_in "$(PGCONNECT_TIMEOUT=5 timeout 20 "$(pg_tool psql)" -XAtq "$1" -c "${2:-SELECT current_user}" 2>&1)"; }

# ── SCRAM ──────────────────────────────────────────────────────────────────
ok "$(PGPASSWORD=app-pw c "host=$H port=$P user=app dbname=postgres sslmode=disable require_auth=scram-sha-256")" "in" \
   "SCRAM-SHA-256 with the right password"
R=$(PGPASSWORD=nope c "host=$H port=$P user=app dbname=postgres sslmode=disable")
case "$R" in *"password authentication failed"*) ok refused refused "a wrong password is refused";;
             *) ok "$R" "password authentication failed" "a wrong password";; esac
R=$(PGPASSWORD=app-pw c "host=$H port=$P user=app dbname=postgres sslmode=disable require_auth=md5")
case "$R" in *"server requested SASL authentication"*|*"authentication method requirement"*) ok scram-only scram-only "md5 is never offered";;
             *) ok "$R" "libpq refuses: the server asked for SASL" "md5 never offered";; esac
R=$(PGPASSWORD=app-pw c "host=$H port=$P user=app dbname=postgres sslmode=disable require_auth=password")
case "$R" in *"server requested SASL authentication"*|*"authentication method requirement"*) ok scram-only scram-only "a cleartext password is never asked for over plain TCP";;
             *) ok "$R" "libpq refuses: the server asked for SASL" "cleartext never asked for";; esac

# ── TLS and channel binding ────────────────────────────────────────────────
ok "$(PGPASSWORD=app-pw c "host=127.0.0.1 port=$PTLS user=app dbname=postgres sslmode=require channel_binding=require" \
      "SELECT 'bound'")" "in" "SCRAM-SHA-256-PLUS over TLS (channel_binding=require)"
ok "$(PGPASSWORD=app-pw c "host=localhost port=$PTLS user=app dbname=postgres sslmode=verify-full sslrootcert=$T/cert.pem" \
      "SELECT 'verified'")" "in" "the certificate verifies with sslmode=verify-full"
if [ "$("$(pg_tool pg_config)" --version 2>/dev/null | grep -oE '[0-9]+' | head -1)" -ge 17 ] 2>/dev/null; then
    ok "$(PGPASSWORD=app-pw c "host=localhost port=$PTLS user=app dbname=postgres sslmode=verify-full sslrootcert=$T/cert.pem sslnegotiation=direct" \
          "SELECT 'direct'")" "in" "direct TLS with ALPN postgresql (sslnegotiation=direct)"
fi

# ── raw packets: SSLRequest with bytes behind it, GSSENCRequest, an oversized startup ──
python3 - "$PTLS" "$P" "$H" <<'PY' > "$T/raw.out" 2>&1
import socket, struct, sys, time
ptls, p, h = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def say(k, v): print(k, v, flush=True)
def startup(user="app", db="app", pad=0):
    body = struct.pack("!I", 196608) + b"user\0" + user.encode() + b"\0database\0" + db.encode() + b"\0"
    if pad: body += b"application_name\0" + b"x" * pad + b"\0"
    body += b"\0"
    return struct.pack("!I", len(body) + 4) + body
def recv_all(s, t=2.0):
    s.settimeout(t); out = b""
    try:
        while True:
            b = s.recv(65536)
            if not b: return out, "closed"
            out += b
    except socket.timeout:
        return out, "open"
    except ConnectionResetError:
        return out, "closed"
# SSLRequest and a plaintext startup in one write
s = socket.create_connection(("127.0.0.1", ptls))
s.sendall(struct.pack("!II", 8, 80877103) + startup())
out, st = recv_all(s)
# an AuthenticationRequest ('R' with length 8 or more) in the answer means the plaintext startup was taken
say("ssl_injection", "closed" if st == "closed" and b"R\x00\x00\x00" not in out else f"{st} {out[:16]!r}")
# GSSENCRequest: N, then the connection goes on
s = socket.create_connection((h, p))
s.sendall(struct.pack("!II", 8, 80877104))
s.settimeout(3)
try:
    say("gssenc", s.recv(1).decode(errors="replace"))
except socket.timeout:
    say("gssenc", "no answer")
# a startup packet over 10,000 bytes
s = socket.create_connection((h, p))
s.sendall(startup(pad=12000))
out, st = recv_all(s)
say("oversized", "refused" if st == "closed" and (out[:1] in (b"", b"E")) else f"{st} {out[:24]!r}")
PY
v() { sed -n "s/^$1 //p" "$T/raw.out" | head -1; }
ok "$(v ssl_injection)" "closed" "plaintext behind an SSLRequest ends the connection, never read as a startup"
ok "$(v gssenc)" "N" "a GSSENCRequest is answered N"
ok "$(v oversized)" "refused" "a startup packet over 10,000 bytes is refused"
grep -q Traceback "$T/raw.out" && tail -4 "$T/raw.out" | sed 's/^/    /'

# ── protocol 3.2 ───────────────────────────────────────────────────────────
if [ "$(python3 -c 'import psycopg; print(psycopg.pq.version())')" -ge 180000 ] 2>/dev/null; then
    ok "$(PGPASSWORD=app-pw c "host=$H port=$P user=app dbname=postgres sslmode=disable max_protocol_version=3.2" "SELECT 'v32'")" \
       "in" "protocol 3.2 (max_protocol_version=3.2) is served"
fi

# ── the bar: ten wrong passwords from 127.0.0.2, then the right one ────────
# psql's connections to 127.0.0.2 leave from 127.0.0.1, so a SCRAM client written out here binds its source.
python3 - "$P" "$H" <<'PY' > "$T/bar.out" 2>&1
import base64, hashlib, hmac, os, socket, struct, sys
port, host = int(sys.argv[1]), sys.argv[2]
def msg(t, body): return t + struct.pack("!I", len(body) + 4) + body
def read(s):
    h = b""
    while len(h) < 5:
        b = s.recv(5 - len(h))
        if not b: raise EOFError
        h += b
    n = struct.unpack("!I", h[1:5])[0] - 4; body = b""
    while len(body) < n:
        b = s.recv(n - len(body))
        if not b: raise EOFError
        body += b
    return h[:1], body
def err(b):
    for part in b.split(b"\0"):
        if part[:1] == b"C": return part[1:].decode()
    return "?"
def signin(src, user, password):
    s = socket.socket(); s.settimeout(10); s.bind((src, 0)); s.connect((host, port))
    body = struct.pack("!I", 196608) + b"user\0" + user.encode() + b"\0database\0postgres\0\0"
    s.sendall(struct.pack("!I", len(body) + 4) + body)
    t, b = read(s)
    if t == b"E": return "refused " + err(b)
    nonce = base64.b64encode(os.urandom(18)).decode()
    bare = f"n=,r={nonce}"; first = ("n,," + bare).encode()
    s.sendall(msg(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first))
    t, b = read(s)
    if t == b"E": return "refused " + err(b)
    sf = b[4:].decode(); f = dict(kv.split("=", 1) for kv in sf.split(","))
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(f["s"]), int(f["i"]))
    ck = hmac.new(salted, b"Client Key", "sha256").digest()
    fb = f"c=biws,r={f['r']}"
    sig = hmac.new(hashlib.sha256(ck).digest(), f"{bare},{sf},{fb}".encode(), "sha256").digest()
    s.sendall(msg(b"p", f"{fb},p={base64.b64encode(bytes(a ^ b for a, b in zip(ck, sig))).decode()}".encode()))
    while True:
        t, b = read(s)
        if t == b"E": return "refused " + err(b)
        if t == b"Z": return "in"
print("wrong", " ".join(sorted({signin(host, "bob", "wrong") for _ in range(10)})), flush=True)
print("barred", signin(host, "bob", "bob-pw"), flush=True)
print("other", signin("127.0.0.1", "bob", "bob-pw"), flush=True)
PY
b() { sed -n "s/^$1 //p" "$T/bar.out" | head -1; }
ok "$(b wrong)" "refused 28P01" "ten wrong passwords from 127.0.0.2 are refused"
ok "$(b barred)" "refused 28000" "after them the address is barred, the right password included"
ok "$(b other)" "in" "127.0.0.1 is not barred by another address's guesses"
grep -q Traceback "$T/bar.out" && tail -4 "$T/bar.out" | sed 's/^/    /'

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
