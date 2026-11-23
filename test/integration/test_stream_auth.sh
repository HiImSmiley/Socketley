#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream with --users signs clients in with SASL before it serves them anything.
#
# What each part would catch:
#   * a request served before the client signed in
#   * a SCRAM exchange whose proof is not checked, or a wrong password taken
#   * a name nobody has answered differently from a known one (the stand-in)
#   * PLAIN offered to a client off this machine, or its scrypt check on the loop answering a wrong password
#   * a client that never signs in kept for ever
#   * mqtt-passwd's line, with its SCRAM fields, not what the stream reads
#   * kcat with SASL_PLAINTEXT and SCRAM-SHA-256 (where installed)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream signs clients in with SASL ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
daemon_isolate streamauth
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1720))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'pencil\n' | "$BIN" mqtt-passwd "$T/users" shop >/dev/null 2>&1 && ok || bad "mqtt-passwd writes a line" ""
grep -q '^shop:\$scrypt\$[^ ]* scram-sha-256=salt=.*,iterations=4096 scram-sha-512=salt=' "$T/users" && ok \
    || bad "the line carries both SCRAM credentials after the hash" "$(cat "$T/users")"
"$BIN" create stream sec -p "$P" --users "$T/users" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream with --users is made and started" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, time, hashlib, hmac, base64, os, struct, socket
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))

def handshake(c, mech):
    r = c.call(17, 1, k.W().string(mech).b)
    e = r.i16()
    return e, r.array(r.string)

def authenticate(c, data):
    r = c.call(36, 1, k.W().bytes_(data).b)
    e = r.i16()
    msg = r.string()
    out = r.bytes_()
    return e, msg, out

def scram(c, user, password, algo="sha256"):
    mech = "SCRAM-SHA-256" if algo == "sha256" else "SCRAM-SHA-512"
    e, mechs = handshake(c, mech)
    if e:
        return ("handshake", e, mechs)
    nonce = base64.b64encode(os.urandom(18)).decode()
    first_bare = "n=%s,r=%s" % (user, nonce)
    e, msg, server_first = authenticate(c, ("n,," + first_bare).encode())
    if e:
        return ("first", e, msg)
    attrs = dict(a.split("=", 1) for a in server_first.decode().split(","))
    if not attrs["r"].startswith(nonce):
        return ("nonce", attrs)
    salted = hashlib.pbkdf2_hmac(algo, password.encode(), base64.b64decode(attrs["s"]), int(attrs["i"]))
    ck = hmac.new(salted, b"Client Key", algo).digest()
    stored = hashlib.new(algo, ck).digest()
    final_wo = "c=biws,r=" + attrs["r"]
    auth = (first_bare + "," + server_first.decode() + "," + final_wo).encode()
    proof = bytes(a ^ b for a, b in zip(ck, hmac.new(stored, auth, algo).digest()))
    e, msg, server_final = authenticate(c, (final_wo + ",p=" + base64.b64encode(proof).decode()).encode())
    if e:
        return ("final", e, msg)
    sk = hmac.new(salted, b"Server Key", algo).digest()
    want = "v=" + base64.b64encode(hmac.new(sk, auth, algo).digest()).decode()
    return ("ok" if server_final.decode() == want else "bad-server-signature", server_final)

# Nothing before signing in.
c = k.Conn(port)
err, keys = k.api_versions(c, 3)
check("ApiVersions is answered before signing in", err == 0 and 36 in keys and keys[17] == (0, 1), keys.get(17))
try:
    k.metadata(c, None, 1)
    check("a Metadata before signing in ends the connection", False, "it was answered")
except Exception:
    check("a Metadata before signing in ends the connection", True)

c = k.Conn(port)
e, mechs = handshake(c, "GSSAPI")
check("an unknown mechanism is UNSUPPORTED_SASL_MECHANISM with the offered ones", e == 33 and
      set(mechs) == {"SCRAM-SHA-256", "SCRAM-SHA-512", "PLAIN"}, (e, mechs))
res = scram(c, "shop", "pencil")
check("SCRAM-SHA-256 with the right password signs in, and the server proves itself", res[0] == "ok", res)
brokers, topics = k.metadata(c, None, 1)
check("and the client is served after it", len(brokers) == 1, brokers)
c.close()

c = k.Conn(port)
res = scram(c, "shop", "pencil", "sha512")
check("SCRAM-SHA-512 signs in too", res[0] == "ok", res)
c.close()

# After SaslHandshake v0 the tokens go bare, each in a frame of its own, as librdkafka's feature check needs offered.
def bare_scram(c, user, password):
    r = c.call(17, 0, k.W().string("SCRAM-SHA-256").b)
    if r.i16():
        return "handshake"
    def token(b):
        c.s.sendall(struct.pack(">i", len(b)) + b)
        return c._exact(struct.unpack(">i", c._exact(4))[0])
    nonce = base64.b64encode(os.urandom(18)).decode()
    first_bare = "n=%s,r=%s" % (user, nonce)
    server_first = token(("n,," + first_bare).encode()).decode()
    attrs = dict(a.split("=", 1) for a in server_first.split(","))
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(attrs["s"]), int(attrs["i"]))
    ck = hmac.new(salted, b"Client Key", "sha256").digest()
    final_wo = "c=biws,r=" + attrs["r"]
    auth = (first_bare + "," + server_first + "," + final_wo).encode()
    proof = bytes(a ^ b for a, b in zip(ck, hmac.new(hashlib.sha256(ck).digest(), auth, "sha256").digest()))
    try:
        server_final = token((final_wo + ",p=" + base64.b64encode(proof).decode()).encode()).decode()
    except Exception:
        return "closed"
    sk = hmac.new(salted, b"Server Key", "sha256").digest()
    return "ok" if server_final == "v=" + base64.b64encode(hmac.new(sk, auth, "sha256").digest()).decode() else server_final
c = k.Conn(port)
res = bare_scram(c, "shop", "pencil")
check("SCRAM after SaslHandshake v0 signs in with bare tokens, and the server proves itself", res == "ok", res)
check("and the client is served after it", len(k.metadata(c, None, 1)[0]) == 1)
c.close()
c = k.Conn(port)
res = bare_scram(c, "shop", "wrong")
check("a wrong password after SaslHandshake v0 ends the connection", res == "closed", res)
c.close()

c = k.Conn(port)
res = scram(c, "shop", "wrong")
check("a wrong password is SASL_AUTHENTICATION_FAILED", res[:2] == ("final", 58), res)
c.close()
c = k.Conn(port)
res = scram(c, "nobody", "pencil")
check("a name nobody has fails at the same step as a wrong password", res[:2] == ("final", 58), res)
c.close()

c = k.Conn(port)
e, mechs = handshake(c, "PLAIN")
check("PLAIN is offered to a client on this machine", e == 0, e)
e, msg, _ = authenticate(c, b"\0shop\0wrong")
check("PLAIN with a wrong password fails", e == 58, (e, msg))
e, mechs = handshake(c, "PLAIN")
e, msg, _ = authenticate(c, b"\0shop\0pencil")
check("PLAIN with the password signs in", e == 0, (e, msg))
check("and serves", len(k.metadata(c, None, 1)[0]) == 1)
c.close()

# A client that never signs in is let go after ten seconds.
c = k.Conn(port, timeout=20)
k.api_versions(c, 3)
t0 = time.monotonic()
closed = False
try:
    while time.monotonic() - t0 < 16:
        if not c.s.recv(1):
            closed = True
            break
except Exception:
    closed = True
waited = time.monotonic() - t0
check("a client that does not sign in is let go after about ten seconds", closed and 8 < waited < 15, waited)
print("done")
print("end")
PY
)

if command -v kcat >/dev/null 2>&1; then
    "$BIN" create stream sec2 -p $((P + 1)) --users "$T/users" --dir "$T/data2" --auto-create -s >/dev/null 2>&1
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$((P + 1)) " && break; sleep 0.1; done
    X=(-b "127.0.0.1:$((P + 1))" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-256
       -X sasl.username=shop -X sasl.password=pencil)
    printf 'a\nb\n' | timeout 20 kcat "${X[@]}" -t auth -P -p 0 2>"$T/kc.err" && ok || bad "kcat produces over SCRAM" "$(cat "$T/kc.err")"
    got=$(timeout 20 kcat "${X[@]}" -t auth -C -p 0 -o beginning -e -q 2>"$T/kc.err")
    [ "$got" = $'a\nb' ] && ok || bad "kcat consumes over SCRAM" "$got $(cat "$T/kc.err")"
    got=$(timeout 15 kcat -b "127.0.0.1:$((P + 1))" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-256 \
          -X sasl.username=shop -X sasl.password=nope -L 2>&1)
    grep -qi 'authentication' <<<"$got" && ok || bad "kcat with a wrong password is told authentication failed" "$got"
else
    echo "  SKIP: kcat is not installed; the librdkafka arm did not run"
fi


# An address that keeps failing is refused for a while, whatever it then sends.
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
last = None
for i in range(12):
    c = k.Conn(port)
    c.call(17, 1, k.W().string("PLAIN").b)
    r = c.call(36, 1, k.W().bytes_(b"\0shop\0wrong%d" % i).b)
    last = (r.i16(), r.string())
    c.close()
c = k.Conn(port)
c.call(17, 1, k.W().string("PLAIN").b)
r = c.call(36, 1, k.W().bytes_(b"\0shop\0pencil").b)
e, msg = r.i16(), r.string()
check("after ten failures the right password is refused too, saying why", e == 58 and "too many" in (msg or ""), (e, msg))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
