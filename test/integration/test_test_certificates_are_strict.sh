#!/usr/bin/env bash
# Integration test: the certificates the tests mint are ones a strict verifier takes (lib_certs.sh).
#
# Python 3.13 and later verify with VERIFY_X509_STRICT by default, which OpenSSL's -x509_strict is, and refused the
# tests' CA ("CA cert does not include key usage extension"): test_resolver_dot.sh lost ten checks on a machine with
# Python 3.14. Each shape the tests make is made here as they make it -- a CA and a leaf it signs (RSA and EC, the
# leaf's extfile with a SAN alone or with a keyUsage of its own), an intermediate CA, a self-signed server certificate
# -- and verified two ways: `openssl verify -x509_strict`, and a TLS handshake through Python's ssl with
# VERIFY_X509_STRICT set, whatever this machine's Python sets by default.
# suite: isolated
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_certs.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: test certificates a strict verifier takes ==="
command -v openssl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 || {
    echo "  SKIP: openssl and python3 are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 2

# A TLS handshake to a server of `cert`/`key`, trusting `ca`, checking `name`, VERIFY_X509_STRICT on.
handshake() { python3 - "$@" <<'PY'
import socket, ssl, sys, threading
cert, key, ca, name = sys.argv[1:5]
srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
srv.load_cert_chain(cert, key)
ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
def serve():
    c, _ = ls.accept()
    try:
        s = srv.wrap_socket(c, server_side=True); s.recv(1); s.close()
    except Exception:
        c.close()
threading.Thread(target=serve, daemon=True).start()
cli = ssl.create_default_context(cafile=ca)
cli.verify_flags |= ssl.VERIFY_X509_STRICT
try:
    s = cli.wrap_socket(socket.create_connection(ls.getsockname(), 5), server_hostname=name)
    s.send(b"x"); s.close(); print("ok")
except ssl.SSLError as e:
    print("refused:", e.verify_message if hasattr(e, "verify_message") else e)
PY
}
strict() { openssl verify -x509_strict -purpose sslserver "$@" 2>&1 | tail -1; }

# A CA and a leaf it signs, as test_resolver_dot.sh makes them.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=resolver.lab" -keyout ec.key -out ec.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:resolver.lab\n' > ec.ext
openssl x509 -req -in ec.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ec.ext -out ec.pem >/dev/null 2>&1
expect "a CA and an EC leaf: openssl -x509_strict" "$(strict -CAfile ca.pem ec.pem)" "ec.pem: OK"
expect "and a strict Python handshake" "$(handshake ec.pem ec.key ca.pem resolver.lab)" "ok"
expect "the CA has keyUsage keyCertSign" "$(openssl x509 -in ca.pem -noout -ext keyUsage | grep -c 'Certificate Sign')" 1
expect "the leaf has extendedKeyUsage serverAuth" \
    "$(openssl x509 -in ec.pem -noout -ext extendedKeyUsage | grep -c 'TLS Web Server Authentication')" 1
expect "and is no CA" "$(openssl x509 -in ec.pem -noout -ext basicConstraints | grep -c 'CA:FALSE')" 1

# An RSA leaf with no extfile at all, as some tests sign one.
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout r.key -out r.csr >/dev/null 2>&1
openssl x509 -req -in r.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -out r.pem >/dev/null 2>&1
expect "an RSA leaf signed with no extfile: strict" "$(strict -CAfile ca.pem r.pem)" "r.pem: OK"

# A leaf whose extfile says its keyUsage itself: kept as it said.
printf 'subjectAltName=DNS:own.lab\nkeyUsage=critical,digitalSignature,keyAgreement\n' > own.ext
openssl x509 -req -in ec.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile own.ext -out own.pem >/dev/null 2>&1
expect "a leaf's own keyUsage kept" "$(openssl x509 -in own.pem -noout -ext keyUsage | grep -c 'Key Agreement')" 1

# An intermediate CA, its extfile making it one, and a leaf under it.
openssl req -newkey rsa:2048 -nodes -subj "/CN=intermediate" -keyout i.key -out i.csr >/dev/null 2>&1
printf 'basicConstraints=critical,CA:true\n' > i.ext
openssl x509 -req -in i.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile i.ext -out i.pem >/dev/null 2>&1
openssl x509 -req -in ec.csr -CA i.pem -CAkey i.key -CAcreateserial -days 2 -extfile ec.ext -out il.pem >/dev/null 2>&1
cat il.pem i.pem > chain.pem
expect "an intermediate CA: keyCertSign, no serverAuth" \
    "$(openssl x509 -in i.pem -noout -ext keyUsage,extendedKeyUsage | grep -c 'Certificate Sign\|Server Auth')" 1
expect "a leaf under it, the chain strict" "$(strict -CAfile ca.pem -untrusted i.pem il.pem)" "il.pem: OK"
expect "and a strict Python handshake through it" "$(handshake chain.pem ec.key ca.pem resolver.lab)" "ok"

# A self-signed server certificate, trusted as itself, as most HTTPS tests make one.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout s.key -out s.pem >/dev/null 2>&1
expect "a self-signed server certificate: a strict Python handshake" "$(handshake s.pem s.key s.pem localhost)" "ok"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=localhost" -keyout sr.key -out sr.pem >/dev/null 2>&1
expect "an RSA one with no SAN, its CN the name: strict openssl" "$(strict -partial_chain -CAfile sr.pem sr.pem)" "sr.pem: OK"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
