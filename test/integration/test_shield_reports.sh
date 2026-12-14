#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: failed sign-ins from real clients reach the shield and ban the address at every runtime it guards.
# Wrong passwords by curl at an idp's sign-in form, by OpenSSH's sftp at a storage, by Python's smtplib at a mail
# runtime's submission port after STARTTLS; each from its own address of a second network namespace.
#
# What each check would catch:
#   * a runtime's own failure counter that crosses its limit without telling the shield (idp, storage, mail)
#   * a report the shield does not turn into a ban, or bans for the wrong reason or source
#   * a ban enforced at the runtime that reported it only, and not on the other runtimes' ports
#   * an address banned before its runtime's own limit, which would ban a user for one typo
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: failed sign-ins ban at every runtime of a shield ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: failed sign-ins ban at every runtime of a shield ==="
ip link set lo up
daemon_isolate shieldrep
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 1950)); PS=$((SL_PORT_BASE + 1951)); PF=$((SL_PORT_BASE + 1952))
PM=$((SL_PORT_BASE + 1953)); SUB=$((SL_PORT_BASE + 1954))
H=10.78.0.1; IDP_C=10.78.0.2; SFTP_C=10.78.0.3; MAIL_C=10.78.0.4

unshare -n sleep 100000 &
NSB=$!
cleanup() { kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add sr0 type veth peer name sr1 netns "/proc/$NSB/ns/net"
ip addr add "$H/24" dev sr0
ip link set sr0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
for a in $IDP_C $SFTP_C $MAIL_C; do inb ip addr add "$a/24" dev sr1; done
inb ip link set sr1 up

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=mail.example.test" \
    -keyout "$T/key.pem" -out "$T/cert.pem" >/dev/null 2>&1
printf 'alicepass1\n' | "$BIN" mqtt-passwd "$T/users" alice >/dev/null 2>&1
printf '[ann]\nadmin = true\n%s:%s\n' "$KA" "$SA" > "$T/creds"
daemon_start "$BIN"
"$BIN" create shield sh -s >/dev/null 2>&1 || bad "a shield is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create idp auth -p "$PI" --bind "$H" --issuer "http://127.0.0.1:$PI" --shield sh -s >/dev/null 2>&1 \
    || bad "an idp with --shield is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create storage drv -p "$PS" --bind "$H" --dir "$T/d" --credentials "$T/creds" --sftp "$H:$PF" --shield sh -s \
    >/dev/null 2>&1 || bad "a storage with --shield is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create mail m -p "$PM" --bind "$H" --mail-domain example.test --submission "$SUB" --users "$T/users" --tls \
    --cert "$T/cert.pem" --key "$T/key.pem" --shield sh -s >/dev/null 2>&1 \
    || bad "a mail runtime with --shield is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in $PI $PS $PF $PM $SUB; do
    for _ in $(seq 1 100); do ss -ltn "sport = :$p" | grep -q LISTEN && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1

# reach FROM PORT: "open" when a TCP connection from FROM is accepted and kept a moment, "closed" when it is ended.
reach() {
    inb python3 -I - "$1" "$H" "$2" <<'EOF'
import socket, sys
s = socket.socket(); s.settimeout(2); s.bind((sys.argv[1], 0))
try:
    s.connect((sys.argv[2], int(sys.argv[3])))
    s.settimeout(0.4)
    try:
        print("closed" if s.recv(1) == b"" else "open")
    except socket.timeout:
        print("open")
except OSError:
    print("closed")
EOF
}
# banned_at FROM PORT: waits up to 3 s for FROM to be refused at PORT.
banned_at() { local r; for _ in $(seq 1 30); do r=$(reach "$1" "$2"); [ "$r" = closed ] && break; sleep 0.1; done; echo "$r"; }

# ── idp: a sign-in form posted with a wrong password, five times ────────────
login() {
    inb curl -s -m 3 --interface "$IDP_C" -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' \
        --data-urlencode username=alice --data-urlencode "password=$1" "http://$H:$PI/login"
}
check "the right password signs in at the idp" "$(login alicepassword1 | cut -c1-2)" 30
codes=""; for i in 1 2 3 4; do codes="$codes$(login wrongpassword$i) "; done
check "four wrong passwords are refused and ban nothing" "$codes$(reach $IDP_C $PS)" "401 401 401 401 open"
login wrongpassword5 >/dev/null
check "the fifth bars the address at the idp and bans it at the storage's port" "$(banned_at $IDP_C $PS)" closed
check "and at the mail's" "$(banned_at $IDP_C $PM)" closed
check "and at the idp's own" "$(banned_at $IDP_C $PI)" closed
has "why says it was the idp" "$("$BIN" sh why $IDP_C 2>&1)" "banned as $IDP_C, auth from auth"
check "another address of the client is still served" "$(reach $SFTP_C $PI)" open

# ── storage: OpenSSH's sftp with a wrong secret, ten times ──────────────────
if command -v sftp >/dev/null 2>&1; then
    printf '#!/bin/sh\necho wrongsecret\n' > "$T/askpass"; chmod +x "$T/askpass"
    sign() {
        echo pwd | inb env SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
            sftp -q -P "$PF" -o BindAddress="$SFTP_C" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
            -o PreferredAuthentications=password "$KA@$H" >/dev/null 2>&1
    }
    for i in $(seq 1 9); do sign; done
    check "nine wrong secrets over sftp ban nothing" "$(reach $SFTP_C $PI)" open
    sign
    check "the tenth bans the address at the idp's port" "$(banned_at $SFTP_C $PI)" closed
    check "and at the storage's ssh port" "$(banned_at $SFTP_C $PF)" closed
    has "why says it was the storage" "$("$BIN" sh why $SFTP_C 2>&1)" "auth from drv"
else
    echo "  SKIP storage: OpenSSH's sftp is not installed"
fi

# ── mail: AUTH after STARTTLS with wrong passwords for ten names ───────────
# Five at one account lock the account, not the address; ten at many (a spray) lock the address.
inb python3 -I - "$MAIL_C" "$H" "$SUB" <<'EOF' >"$T/smtp.out" 2>&1
import base64, smtplib, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
# One AUTH PLAIN a connection: smtplib's login() tries every mechanism offered, and each counts as a failure.
for i in range(11):
    try:
        s = smtplib.SMTP(sys.argv[2], int(sys.argv[3]), source_address=(sys.argv[1], 0), timeout=10)
        s.starttls(context=ctx)
        s.ehlo()
        code, _ = s.docmd("AUTH", "PLAIN " + base64.b64encode(b"\0user%d\0wrongpass%d" % (i, i)).decode())
        print("refused", code)
        s.close()
    except (smtplib.SMTPException, OSError):
        print("closed")
EOF
check "ten wrong passwords for ten names at the submission port are refused, and the eleventh connection closed" \
    "$(grep -c '^refused 535' "$T/smtp.out") $(tail -1 "$T/smtp.out")" "10 closed"
check "and the tenth bans the address at the idp's port" "$(banned_at $MAIL_C $PI)" closed
has "why says it was the mail runtime" "$("$BIN" sh why $MAIL_C 2>&1)" "auth from m"
has "the shield counts three auth bans" "$("$BIN" stats sh 2>&1)" "banned_auth:3"

[ "$FAIL" -gt 0 ] && tail -12 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
