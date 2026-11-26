#!/usr/bin/env bash
# Integration test: a drive sign-in the storage's user table does not take is nobody's, on every protocol. An idp
# account that is no user of the storage has a drive password the idp vouches for: SMB, FTP and SFTP refuse the
# sign-in, where it was once judged as a request without credentials, which a storage without policies lets do
# everything. A user of the credentials file who signs in to FTP by key and secret is that user, not nobody: it sees
# its own buckets and no other's. A user taken out of the credentials file loses its open SMB session.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refused sign-in judged as anonymous: mallory listing and reading alice's bucket over SMB, FTP or SFTP
#   * the refusal taking everyone: alice's own drive password refused
#   * FTP naming its user by an id the key lookup does not find: bob listing and reading alice's bucket
#   * a session outliving its user: bob's open SMB session reading on after his section is gone
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a sign-in the user table refuses ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate refused
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1941)); P1=$((SL_PORT_BASE + 1942)); PS=$((SL_PORT_BASE + 1943))
PF=$((SL_PORT_BASE + 1944)); PX=$((SL_PORT_BASE + 1945)); U="https://localhost:$P1"
# FTP gives a share's files only over TLS, so the storage has a certificate, which s3 trusts (DRIVE_CA).
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
DRIVE_CA="$T/cert.pem"
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
BK=AKIADRIVEBOB00000000; BS=drivebobsecretdrivebobsecretdrivebob000
printf '[alice]\n%s:%s\n[bob]\n%s:%s\n' "$AK" "$AS" "$BK" "$BS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" --smb "127.0.0.1:$PS" --ftp "127.0.0.1:$PF" --sftp "127.0.0.1:$PX" -s >"$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(curl -s --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for p in "$PS" "$PF" "$PX"; do
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
"$BIN" idp-user auth add mallory --password mallorypassword1 >/dev/null 2>&1
s3 "$AK:$AS" -o /dev/null -X PUT "$U/staff"
s3 "$AK:$AS" -o /dev/null -X PUT --data-binary 'what alice earns' "$U/staff/gehalt.txt"
s3 "$BK:$BS" -o /dev/null -X PUT "$U/bobs"
s3 "$BK:$BS" -o /dev/null -X PUT --data-binary 'from bob' "$U/bobs/b.txt"
PWA=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
PWM=$("$BIN" idp-user auth drive-password mallory add laptop 2>&1)
check "both accounts have a drive password" \
    "$(printf '%s\n%s\n' "$PWA" "$PWM" | grep -cE '^[a-z2-7]{4}(-[a-z2-7]{4}){5}$')" 2

# ── SMB: the idp vouches for mallory's password, the storage has no such user ──
smbl() { smbclient -L //127.0.0.1 -p "$PS" -U "$1" -m SMB3_11 2>&1; }
smbc() { smbclient "//127.0.0.1/$2" -p "$PS" -U "$1" -m SMB3_11 -c "$3" 2>&1; }
for _ in $(seq 1 30); do [ "$(smbc "alice%$PWA" staff ls | grep -c ' gehalt.txt ')" = 1 ] && break; sleep 0.2; done
check "alice signs in by her drive password and sees her bucket" "$(smbc "alice%$PWA" staff ls | grep -c ' gehalt.txt ')" 1
out=$(smbl "mallory%$PWM")
check "SMB refuses the sign-in of an idp account that is no user here" "$(echo "$out" | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "and offers it no share" "$(echo "$out" | grep -cE '^\s+(staff|bobs)\s+Disk')" 0
(cd "$T" && rm -f gehalt.txt && smbc "mallory%$PWM" staff 'get gehalt.txt' >/dev/null)
check "nor a file of alice's bucket" "$([ -s "$T/gehalt.txt" ] && cat "$T/gehalt.txt" || echo none)" none
smbc "mallory%$PWM" staff 'del gehalt.txt' >/dev/null
check "which is still there" "$(s3 "$AK:$AS" "$U/staff/gehalt.txt")" "what alice earns"

# ── FTP: the same password, and a user of the credentials file as itself ──
ftp() { local who=$1; shift; curl -s -m 30 --ssl-reqd --cacert "$T/cert.pem" -u "$who" "$@"; }
ftp "mallory:$PWM" "ftp://localhost:$PF/" > "$T/ftp.m" 2>&1; rc=$?
check "FTP refuses mallory's sign-in (curl: 67, access denied)" "$rc" 67
check "and lists her nothing" "$(grep -cE 'staff|bobs' "$T/ftp.m")" 0
check "alice's key and secret sign in to FTP and read her file" "$(ftp "$AK:$AS" "ftp://localhost:$PF/staff/gehalt.txt")" "what alice earns"
check "bob's read his own" "$(ftp "$BK:$BS" "ftp://localhost:$PF/bobs/b.txt")" "from bob"
check "bob is offered his bucket and not alice's" \
    "$(ftp "$BK:$BS" -l "ftp://localhost:$PF/" | tr -d '\r' | sort | tr '\n' ' ')" "bobs "
check "and reads nothing of hers" "$(ftp "$BK:$BS" "ftp://localhost:$PF/staff/gehalt.txt" | grep -c 'what alice earns')" 0

# ── SFTP by password: the idp is asked, the storage says whether the account is a user ──
if command -v sftp >/dev/null 2>&1 && command -v setsid >/dev/null 2>&1; then
    cat > "$T/askpass" <<'ASK'
#!/bin/sh
case "$1" in *assword*) cat "$SFTP_PW_FILE" ;; *) echo ;; esac
ASK
    chmod 700 "$T/askpass"
    sf() {
        printf '%s\n' "$2" > "$T/pw"
        echo 'ls /' | SFTP_PW_FILE="$T/pw" SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
            setsid -w sftp -q -P "$PX" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o LogLevel=ERROR \
            -o BatchMode=no -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 -b - "$1@127.0.0.1" 2>&1
    }
    check "SFTP signs alice in by her drive password" "$(sf alice "$PWA" | grep -c '/staff')" 1
    out=$(sf mallory "$PWM")
    check "and offers mallory nothing" "$(echo "$out" | grep -cE '/staff|/bobs')" 0
    check "her sign-in refused" "$(echo "$out" | grep -ciE 'denied|closed|refused')" 1
else
    echo "  SKIP: no sftp or setsid, the SFTP sign-in not driven"
fi

# ── a user taken out of the credentials file: the open session ends ──
export PS BK BS T
"$PY" - > "$T/held.out" 2>&1 <<'PYTHON' &
import os, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, ImpersonationLevel
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["BK"], os.environ["BS"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\bobs")
t.connect()
open(os.environ["T"] + "/held", "w").close()
start = None
for _ in range(900):
    if start is None and os.path.exists(os.environ["T"] + "/removed"):
        start = time.monotonic()
    try:
        o = Open(t, "b.txt")
        o.create(ImpersonationLevel.Impersonation, 0x120089, 0x80, 7, CreateDisposition.FILE_OPEN,
                 CreateOptions.FILE_NON_DIRECTORY_FILE)
        o.close()
    except Exception as e:
        print("ended %s after %.1f s: %s" % ("removed" if start else "early", time.monotonic() - (start or 0),
              type(e).__name__), flush=True)
        break
    time.sleep(0.1)
else:
    print("never ended", flush=True)
PYTHON
py=$!
for _ in $(seq 1 100); do [ -f "$T/held" ] && break; sleep 0.1; done
check "bob holds an SMB session" "$([ -f "$T/held" ] && echo yes)" yes
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds.new" && mv "$T/creds.new" "$T/creds"
touch "$T/removed"
wait $py
sed 's/^/  /' "$T/held.out" | head -3
check "a removed user's open session ends within the minute" \
    "$(awk '/^ended removed/ && $4 + 0 <= 60 {print "yes"}' "$T/held.out")" yes
check "and his key signs in no more" "$(smbc "$BK%$BS" bobs ls | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "alice's goes on" "$(smbc "$AK%$AS" staff ls | grep -c ' gehalt.txt ')" 1
drive_done
