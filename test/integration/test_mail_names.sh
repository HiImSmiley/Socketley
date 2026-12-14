#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a mail runtime's ports that speak TLS from the first byte (IMAPS, POP3S, submissions, JMAP and
# MTA-STS) answer a client that names the runtime's host or a name under its domains, and no other; port 25 and
# STARTTLS answer all.
#
# What each part would catch:
#   * a scanner that knows the address shown the certificate, and the domain in it, on 993, 995 or 465, on the JMAP
#     port or on the MTA-STS port
#   * a JMAP client naming the host, or a sender fetching mta-sts.<domain>'s policy (RFC 8461), turned away
#   * a mail program that names the host, or another name under the mail domain, turned away
#   * a sender on 25 or a client upgrading by STARTTLS on 587, 143 or 110 turned away for naming no server
#   * --no-name-check not answering every client again
#   * a hello turned away counted as a failed handshake rather than as unknown_name
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a mail runtime's TLS ports answer the names its programs ask for ==="
for c in openssl curl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
daemon_isolate mailnames
unset SOCKETLEY_CONFIG
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
B=$SL_PORT_BASE
P=$((B + 1)); PI=$((B + 2)); PS=$((B + 3)); IMS=$((B + 4)); POS=$((B + 5)); SUBS=$((B + 6)); IM=$((B + 7))
PO=$((B + 8)); SUB=$((B + 9)); P2=$((B + 10)); SUBS2=$((B + 11)); JM=$((B + 12)); STS=$((B + 13))
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=mail.example.test" \
    -addext "subjectAltName=DNS:mail.example.test,DNS:*.example.test" -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
printf 'spa - http://localhost:5173/cb\n' >"$T/clients"
TLS=(--tls --cert "$T/c.pem" --key "$T/k.pem")

"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/st" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imaps "$IMS" --pop3s "$POS" \
    --submissions "$SUBS" --imap "$IM" --pop3 "$PO" --submission "$SUB" --jmap "$JM" --mta-sts enforce \
    --mta-sts-port "$STS" "${TLS[@]}" -s >/dev/null 2>&1
# The same with --no-name-check.
"$BIN" create mail off -p "$P2" --mail-domain other.test --submissions "$SUBS2" --no-name-check "${TLS[@]}" \
    -s >/dev/null 2>&1
for p in "$P" "$IMS" "$POS" "$SUBS" "$IM" "$PO" "$SUB" "$SUBS2" "$JM" "$STS"; do
    ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -3 "$SOCKETLEY_DLOG")"
done

# What a hello with server name `sn` (- for none) is answered with: cert, alert (unrecognized_name), or other.
hello() {
    local p=$1 sn=$2 starttls=${3:-} args=(-noservername) out
    [ "$sn" != - ] && args=(-servername "$sn")
    [ -n "$starttls" ] && args+=(-starttls "$starttls")
    out=$(timeout 6 openssl s_client -connect "127.0.0.1:$p" "${args[@]}" </dev/null 2>&1)
    if grep -q "BEGIN CERTIFICATE" <<<"$out"; then echo cert
    elif grep -qiE "unrecognized name|alert number 112" <<<"$out"; then echo alert
    else echo "other: $(grep -m1 -iE 'error|alert' <<<"$out")"; fi
}

for port in "imaps $IMS" "pop3s $POS" "submissions $SUBS" "jmap $JM" "mta-sts $STS"; do
    set -- $port
    check "$1: no server name gets no certificate" "$(hello "$2" -)" alert
    check "$1: the address as the name gets none" "$(hello "$2" 127.0.0.1)" alert
    check "$1: another name gets none" "$(hello "$2" mail.other.test)" alert
    check "$1: the host gets the certificate" "$(hello "$2" mail.example.test)" cert
    check "$1: a name under the mail domain gets it" "$(hello "$2" imap.example.test)" cert
    check "$1: the mail domain itself gets it" "$(hello "$2" example.test)" cert
done
for port in "smtp $P smtp" "submission $SUB smtp" "imap $IM imap" "pop3 $PO pop3"; do
    set -- $port
    check "$1: STARTTLS with no server name gets the certificate" "$(hello "$2" - "$3")" cert
    check "$1: STARTTLS with another name gets it" "$(hello "$2" mail.other.test "$3")" cert
done
check "--no-name-check answers a hello with no server name" "$(hello "$SUBS2" -)" cert

# Over HTTP: a JMAP client naming the host is answered, and a sender fetching the policy at mta-sts.<domain> gets it.
code() { curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$@"; }
check "mta-sts: the name gets the certificate" "$(hello "$STS" mta-sts.example.test)" cert
pol=$(curl -sk --max-time 5 --resolve "mta-sts.example.test:$STS:127.0.0.1" \
    "https://mta-sts.example.test:$STS/.well-known/mta-sts.txt" | tr -d '\r' | head -1)
check "mta-sts: a sender naming mta-sts.<domain> gets the policy" "$pol" "version: STSv1"
check "mta-sts: by address alone it gets no answer" "$(code "https://127.0.0.1:$STS/.well-known/mta-sts.txt")" 000
jm=$(code --resolve "mail.example.test:$JM:127.0.0.1" "https://mail.example.test:$JM/.well-known/jmap")
[ "$jm" != 000 ] && ok || bad "jmap: a client naming the host is answered over HTTPS" "got $jm"
check "jmap: by address alone it gets no answer" "$(code "https://127.0.0.1:$JM/.well-known/jmap")" 000

# A mail program as people use one: IMAP over TLS, naming the host.
r=$(python3 -I - "$IMS" <<'PY' 2>&1
import imaplib, ssl, sys
port = int(sys.argv[1])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
class Named(imaplib.IMAP4_SSL):
    # Connected by address, as the test has no resolver, and naming the host as a mail program would.
    def _create_socket(self, timeout):
        return self.ssl_context.wrap_socket(imaplib.IMAP4._create_socket(self, timeout),
                                            server_hostname="mail.example.test")
M = Named("127.0.0.1", port, ssl_context=ctx)
print("login", M.login("alice", "alicepassword1")[0])
print("select", M.select("INBOX")[0])
M.logout()
try:
    imaplib.IMAP4_SSL("127.0.0.1", port, ssl_context=ctx)
    print("unnamed answered")
except ssl.SSLError as e:
    print("unnamed", "UNRECOGNIZED_NAME" in str(e).upper().replace(" ", "_"))
PY
)
check "imaplib naming the host signs in" "$(sed -n 's/^login //p' <<<"$r")" OK
check "and opens its inbox" "$(sed -n 's/^select //p' <<<"$r")" OK
check "imaplib by address alone is told unrecognized_name" "$(sed -n 's/^unnamed //p' <<<"$r")" True

n=$("$BIN" stats m 2>/dev/null | sed -n 's/^unknown_name://p')
[ "${n:-0}" -ge 10 ] && ok || bad "the hellos turned away are counted" "unknown_name=${n:-none}"
f=$("$BIN" stats m 2>/dev/null | sed -n 's/^tls_failures://p')
check "and none of them as a failed handshake" "${f:-0}" 0

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
