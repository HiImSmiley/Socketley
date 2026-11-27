#!/usr/bin/env bash
# Integration test: a storage's --sftp takes an SSH certificate its --idp runtime signed for a person, whose key the
# credentials do not name, and refuses it once the idp revoked it (its KRL, read by the storage once a minute).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the idp's authority not trusted: a signed-in person's certificate refused
#   * a certificate taken for another principal: ben signing in with alice's certificate
#   * the KRL not read, or not asked: a revoked certificate still let in
#   * a certificate taken out of its time, without the user as a principal, of the host kind, from an address its
#     source-address does not hold, with a critical option nothing here keeps, or signed by a stranger's authority
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, idp certificates and their revocation ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH is needed"; exit 0; }
daemon_isolate drsftpcert
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1938)); PF=$((SL_PORT_BASE + 1939)); P1=$((SL_PORT_BASE + 1931)); U="http://127.0.0.1:$P1"
I="http://127.0.0.1:$PI"
printf 'cli - device ssh\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "$I" --ssh-ca 8 -s >/dev/null 2>&1 ||
    { echo "  FAIL [idp]: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$I/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
# The storage's users of the accounts' names; neither names a key.
printf '[alice]\n%s:%s\n[ben]\n%s:%s\n' "$KA" "$SA" "$KB" "$SB" > "$T/creds"
"$BIN" create storage drsftpcert -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$KA:$SA" -o /dev/null -X PUT "$U/fotos"

# alice signs in from the command line, allowing the code as a browser would (as test_idp_ssh_ca.sh does).
: > "$T/login.out"
XDG_CONFIG_HOME="$T/alice" "$BIN" login "$I" --client cli >> "$T/login.out" 2>&1 &
lp=$!
for _ in $(seq 1 50); do grep -q "allow the code" "$T/login.out" && break; sleep 0.1; done
python3 - "$PI" "$(sed -n 's/^and allow the code //p' "$T/login.out")" alice alicepassword1 <<'PY' >/dev/null 2>&1
import sys, urllib.request, urllib.parse, urllib.error
I = "http://127.0.0.1:%s" % sys.argv[1]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
def post(path, form, cookie=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie: h["Cookie"] = cookie
    r = urllib.request.Request(I + path, data=urllib.parse.urlencode(form).encode(), method="POST", headers=h)
    try:
        with op.open(r) as resp: return resp.headers
    except urllib.error.HTTPError as e: return e.headers
cookie = (post("/login", {"username": sys.argv[3], "password": sys.argv[4]}).get("Set-Cookie") or "").split(";")[0]
post("/device", {"user_code": sys.argv[2], "action": "allow", "password": sys.argv[4]}, cookie)
PY
for _ in $(seq 1 150); do kill -0 "$lp" 2>/dev/null || break; sleep 0.1; done
ssh-keygen -q -t ed25519 -N '' -f "$T/alice_key"
XDG_CONFIG_HOME="$T/alice" "$BIN" ssh-cert "$I" --key "$T/alice_key.pub" >/dev/null 2>&1
check "the idp signs alice's key" "$([ -s "$T/alice_key-cert.pub" ] && echo yes)" yes

SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o IdentitiesOnly=yes)
printf 'ls /\n' > "$T/ls"
as() { sftp -q -P "$PF" -i "$T/alice_key" -o CertificateFile="$T/alice_key-cert.pub" "${SSHO[@]}" -b "$T/ls" "$1@127.0.0.1" 2>&1; }
for _ in $(seq 1 30); do as alice | grep -q fotos && break; sleep 0.3; done
check "alice signs in with the certificate alone" "$(as alice | grep -c fotos)" 1
check "and ben is not alice by her certificate" "$(as ben | grep -c fotos)" 0

# Certificates the idp's authority key signs by hand (ssh-keygen -s), each wrong in one way; the same key signed
# rightly is taken, so a refusal is the certificate's and not the signing's.
CAK=$(find "$T" -name auth.ssh-ca 2>/dev/null | head -1)
cp "$CAK" "$T/ca_key" 2>/dev/null; chmod 600 "$T/ca_key" 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$T/other_ca"
# signed NAME CA-KEY ssh-keygen-options...: a key pair NAME and its certificate; with USER "in" or "refused".
signed() { local n=$1 ca=$2; shift 2; ssh-keygen -q -t ed25519 -N '' -f "$T/$n"; ssh-keygen -q -s "$ca" -I "$n" "$@" "$T/$n.pub" 2>/dev/null; }
with() { sftp -q -P "$PF" -i "$T/$1" -o CertificateFile="$T/$1-cert.pub" "${SSHO[@]}" -b "$T/ls" "$2@127.0.0.1" 2>&1 | grep -q fotos && echo in || echo refused; }
if signed good "$T/ca_key" -n alice -V -5m:+1h && [ -s "$T/good-cert.pub" ]; then
    check "a certificate signed by hand with the authority's key is taken" "$(with good alice)" in
    signed expired "$T/ca_key" -n alice -V -2d:-1d
    check "an expired certificate is refused" "$(with expired alice)" refused
    signed early "$T/ca_key" -n alice -V +1d:+2d
    check "one not yet valid is refused" "$(with early alice)" refused
    signed forben "$T/ca_key" -n ben -V -5m:+1h
    check "a certificate for ben does not sign alice in" "$(with forben alice)" refused
    signed nobody "$T/ca_key" -V -5m:+1h
    check "one that names no principal is no one's" "$(with nobody alice)" refused
    signed hostkind "$T/ca_key" -h -n alice -V -5m:+1h
    check "a host certificate is not a user's" "$(with hostkind alice)" refused
    signed elsewhere "$T/ca_key" -n alice -V -5m:+1h -O source-address=10.9.8.0/24
    check "source-address elsewhere is refused" "$(with elsewhere alice)" refused
    signed here "$T/ca_key" -n alice -V -5m:+1h -O source-address=127.0.0.0/8
    check "and here taken" "$(with here alice)" in
    signed forced "$T/ca_key" -n alice -V -5m:+1h -O force-command=/bin/true
    check "a critical option the drive does not keep (force-command) is refused" "$(with forced alice)" refused
    signed stranger "$T/other_ca" -n alice -V -5m:+1h
    check "a certificate of an authority the idp is not is refused" "$(with stranger alice)" refused
else
    echo "  NOTE: this ssh-keygen does not sign with the authority's PEM key; the hand-signed certificates are not checked"
fi

# Disabling her account revokes her certificates; the storage reads the KRL again within a minute.
"$BIN" idp-user auth disable alice >/dev/null 2>&1
for _ in $(seq 1 150); do as alice | grep -q fotos || break; sleep 0.5; done
check "a revoked certificate is refused" "$(as alice | grep -c fotos)" 0
drive_done
