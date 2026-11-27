#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream with --tls speaks TLS on its ports; with --ca a client's verified certificate is who it is, and the ACL
# judges it by its common name.
#
# What each part would catch:
#   * a record sent in the clear on a --tls port, or a fetch over TLS that sends file bytes unencrypted
#   * a client without a certificate let in when --ca asks for one
#   * the principal taken from an unverified certificate, or not taken at all
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream speaks TLS, and knows a client by its certificate ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required to make the certificates"; exit 0; }
daemon_isolate streamtls
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1880))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

(
    cd "$T"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=test ca" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=localhost" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > srv.ext
    openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile srv.ext 2>/dev/null
    for who in shop evil; do
        openssl req -newkey rsa:2048 -nodes -keyout $who.key -out $who.csr -subj "/CN=$who" 2>/dev/null
        openssl x509 -req -in $who.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $who.pem -days 2 2>/dev/null
    done
)
[ -s "$T/shop.pem" ] && ok || bad "the certificates are made" "$(ls "$T")"
printf 'allow User:shop all topic:*\nallow User:shop all cluster\n' > "$T/acl"
"$BIN" create stream tl -p "$P" --tls --cert "$T/srv.pem" --key "$T/srv.key" --ca "$T/ca.pem" --acl "$T/acl" \
    --dir "$T/data" -s >/dev/null 2>&1 && ok || bad "a stream with --tls and --ca is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys, ssl, socket
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); T = sys.argv[3]
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def ctx(who=None):
    c = ssl.create_default_context(cafile=T + "/ca.pem")
    if who:
        c.load_cert_chain(T + "/%s.pem" % who, T + "/%s.key" % who)
    return c
shop = k.Conn(port, tls=ctx("shop"))
res = k.create_topics(shop, "secret", 1)
check("a client with the shop certificate is User:shop and may create", res and res[0][1] == 0, res)
_, e, base = k.produce(shop, "secret", 0, k.batch([(b"k", b"over tls " * 500, [])]))
check("and produce", e == 0 and base == 0, (e, base))
err, p = k.fetch(shop, "secret", 0, 0)
vals = [r[2] for b in k.read_batches(p[4]) for r in b[2]]
check("a fetch over TLS brings the record back whole", vals == [b"over tls " * 500], len(vals))
evil = k.Conn(port, tls=ctx("evil"))
_, e, _ = k.produce(evil, "secret", 0, k.batch([(b"k", b"x", [])]))
check("another certificate of the same CA is another principal, which the ACL refuses", e == 29, e)
try:
    nocert = k.Conn(port, tls=ctx(None))
    k.metadata(nocert, None, 1)
    check("a client without a certificate does not get through", False, "it was answered")
except Exception:
    check("a client without a certificate does not get through", True)
plain = socket.create_connection(("127.0.0.1", port), timeout=5)
plain.sendall(b"\x00\x00\x00\x0d\x00\x12\x00\x00\x00\x00\x00\x01\x00\x03abc")
try:
    got = plain.recv(64)
except Exception:
    got = b""
check("a client speaking Kafka in the clear is answered no Kafka", not got.startswith(b"\x00\x00\x00"), got[:16])
print("end")
PY
)

# ─── the stream's script has the last word on a certificate's sign-in too ───
P2=$((SL_PORT_BASE + 1883))
cat > "$T/auth.lua" <<'LUA'
function on_auth(principal, mechanism, peer)
    return not (mechanism == "SSL" and principal == "User:evil")
end
LUA
"$BIN" create stream tl2 -p "$P2" --tls --cert "$T/srv.pem" --key "$T/srv.key" --ca "$T/ca.pem" --lua "$T/auth.lua" \
    --dir "$T/data2" -s >/dev/null 2>&1 && ok || bad "a stream with --ca and a script is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P2 " && break; sleep 0.1; done
tally_to_end < <(timeout 60 python3 -u - "$P2" "$HERE" "$T" 2>&1 <<'PY'
import sys, ssl
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); T = sys.argv[3]
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def ctx(who):
    c = ssl.create_default_context(cafile=T + "/ca.pem")
    c.load_cert_chain(T + "/%s.pem" % who, T + "/%s.key" % who)
    return c
try:
    served = bool(k.metadata(k.Conn(port, tls=ctx("shop")), None, 1))
except Exception as e:
    served = repr(e)
check("a certificate on_auth lets in is served", served is True, served)
try:
    k.metadata(k.Conn(port, tls=ctx("evil")), None, 1)
    check("a certificate on_auth(principal, \"SSL\", peer) refuses is not served", False, "it was answered")
except Exception:
    check("a certificate on_auth(principal, \"SSL\", peer) refuses is not served", True)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
