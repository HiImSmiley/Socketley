#!/usr/bin/env bash
# Integration test: drive passwords of an idp runtime sign a storage's SMB clients in. `idp-user ... drive-password add`
# prints a password once and keeps only its NT hash, which never leaves the idp: the storage (--idp) sends the NTLMv2
# proof to the idp's `ntlm` action, which answers with the session key. The client is the storage user of the
# account's name. `show` says how many devices, never a hash. Revoking a device ends its open SMB session within the
# minute the plan allows, and its password signs in no more.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the storage not asking the idp: a drive password refused (only the
#     credentials file's secrets signed in before)
#   * the idp taking any proof: a wrong password signed in
#   * the hash shown: `show` printing the field
#   * a revocation that ends nothing: the open session going on reading
#   * a revoked password still taken
#   * logout, passwd or disable that leave a device password standing: the
#     device of whoever the account was secured against signing in again
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, drive passwords of an idp runtime ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbidp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1961)); P1=$((SL_PORT_BASE + 1962)); PS=$((SL_PORT_BASE + 1963)); U="http://127.0.0.1:$P1"
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --smb "127.0.0.1:$PS" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for p in "$PI/jwks" "$P1/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
s3 "$AK:$AS" -o /dev/null -X PUT "$U/fotos"
s3 "$AK:$AS" -o /dev/null -X PUT --data-binary 'from alice' "$U/fotos/a.txt"

PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
check "a drive password is made and printed once, 24 letters in groups of four" \
    "$(echo "$PW" | grep -cE '^[a-z2-7]{4}(-[a-z2-7]{4}){5}$')" 1
check "the account shows how many devices, never a hash" "$("$BIN" idp-user auth show alice | grep '^drive_keys')" \
    "drive_keys: 1 device(s)"
check "and the list names the device" "$("$BIN" idp-user auth drive-password alice list | cut -f1)" "laptop"
# The NT hash is the idp's alone: in its state on disk, never in the runtime's show, the setup an export writes, or
# the daemon's log (an `export --full` keeps the accounts whole, for a restore that signs the devices in again).
NT=$(grep -rhoaP "laptop\t[^\t]+\t\K[0-9a-f]{32}" "$T" 2>/dev/null | head -1)
check "the device's NT hash is in the idp's state" "$([ ${#NT} = 32 ] && echo yes)" yes
"$BIN" export "$T/exp" > "$T/export.out" 2>&1
leak() { { grep -rlaF -e "${NT:-none}" -e "$PW" "$@" 2>/dev/null || true; } | wc -l; }
check "neither the hash nor the password in show" "$("$BIN" show auth 2>&1 | grep -caF -e "${NT:-none}" -e "$PW")" 0
check "nor in the setup export writes" "$([ -d "$T/exp" ] && leak "$T/exp" || echo 'no export')" 0
check "nor in the daemon's log" "$(leak "${SOCKETLEY_DLOG:-$T/daemon.log}")" 0
smbls() { smbclient //127.0.0.1/fotos -p "$PS" -U "alice%$1" -m SMB3_11 -c ls 2>&1; }
check "SMB signs alice in by the drive password, as the storage user alice" "$(smbls "$PW" | grep -c ' a.txt ')" 1
check "and refuses a wrong one" "$(smbls "abcd-efgh-ijkl-mnop-qrst-uvwx" | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "and alice's own idp password, which is no drive password" "$(smbls alicepassword1 | grep -c NT_STATUS_LOGON_FAILURE)" 1

# An open session, then the device revoked: its next requests fail within the minute.
export PS PW T
"$PY" - > "$T/held.out" 2>&1 <<'PYTHON' &
import os, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, ImpersonationLevel
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, "alice", os.environ["PW"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
open(os.environ["T"] + "/held", "w").close()
start = None
for _ in range(900):
    if start is None and os.path.exists(os.environ["T"] + "/revoked"):
        start = time.monotonic()
    try:
        o = Open(t, "a.txt")
        o.create(ImpersonationLevel.Impersonation, 0x120089, 0x80, 7, CreateDisposition.FILE_OPEN,
                 CreateOptions.FILE_NON_DIRECTORY_FILE)
        o.close()
    except Exception as e:
        if start is None and os.path.exists(os.environ["T"] + "/revoked"):
            start = time.monotonic()
        print("ended %s after %.1f s: %s" % ("revoked" if start else "early", time.monotonic() - (start or 0),
              type(e).__name__), flush=True)
        break
    time.sleep(0.1)
else:
    print("never ended", flush=True)
PYTHON
py=$!
for _ in $(seq 1 100); do [ -f "$T/held" ] && break; sleep 0.1; done
# Marked before the revoke is sent: a session it ends before the command returns ended revoked, not early.
touch "$T/revoked"
"$BIN" idp-user auth drive-password alice revoke laptop >/dev/null 2>&1
wait $py
sed 's/^/  /' "$T/held.out" | head -3
check "a revoked device's open session ends within the minute" \
    "$(awk '/^ended revoked/ && $4 + 0 <= 60 {print "yes"}' "$T/held.out")" yes
check "and its password signs in no more" "$(smbls "$PW" | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "the device is gone from the list" "$("$BIN" idp-user auth drive-password alice list | wc -l)" 0

# The same on the account page: made on the password again, shown once, revoked.
export PI
cat > "$T/page.py" <<'PYTHON'
import http.client, os, re, sys, urllib.parse
def post(path, form, cookie=None):
    c = http.client.HTTPConnection("127.0.0.1", int(os.environ["PI"]))
    h = {"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "198.51.100.7"}
    if cookie:
        h["Cookie"] = cookie
    c.request("POST", path, urllib.parse.urlencode(form), h)
    r = c.getresponse()
    return r.status, r.read().decode(), r.getheader("Set-Cookie") or ""
T = os.environ["T"]
if sys.argv[1] == "make":
    st, _, ck = post("/login", dict(rd="/account", username="alice", password="alicepassword1"))
    ck = ck.split(";")[0]
    open(T + "/cookie", "w").write(ck)
    st, body, _ = post("/account/drive-password", dict(do="add", label="Phone"), ck)
    print("without the password %d" % st)
    st, body, _ = post("/account/drive-password", dict(do="add", label="Phone", password="alicepassword1"), ck)
    m = re.search(r"shown this once: ([a-z2-7-]+)", body)
    print("made %d" % st)
    print("listed %s" % ('name="label" value="Phone"' in body and "Revoke" in body))
    print("pw " + (m.group(1) if m else "-"))
else:
    st, body, _ = post("/account/drive-password", dict(do="revoke", label="Phone"), open(T + "/cookie").read())
    print("revoked %d %s" % (st, 'name="label" value="Phone"' not in body))
PYTHON
made=$("$PY" "$T/page.py" make 2>&1)
WPW=$(echo "$made" | sed -n 's/^pw //p')
check "the account page makes no device password on a session alone" "$(echo "$made" | sed -n 's/^without the password //p')" 401
check "it makes one on the password, shows it once and lists the device" \
    "$(echo "$made" | grep -E '^(made|listed)' | tr '\n' ' ')" "made 200 listed True "
check "and SMB signs alice in by it" "$(smbls "$WPW" | grep -c ' a.txt ')" 1
check "the account page revokes it" "$("$PY" "$T/page.py" revoke 2>&1)" "revoked 200 True"
check "and it signs in no more" "$(smbls "$WPW" | grep -c NT_STATUS_LOGON_FAILURE)" 1

# Signing out everywhere, a new password and disabling the account each clear the drive passwords, as they do the
# app passwords: the devices of whoever it was done against are out, and enable brings none back.
for how in logout passwd disable; do
    p=$("$BIN" idp-user auth drive-password alice add "$how" 2>&1)
    for _ in $(seq 1 30); do [ "$(smbls "$p" | grep -c ' a.txt ')" = 1 ] && break; sleep 0.2; done
    case $how in
        logout)  "$BIN" idp-user auth logout alice >/dev/null 2>&1 ;;
        passwd)  "$BIN" idp-user auth passwd alice --password alicepassword2 >/dev/null 2>&1 ;;
        disable) "$BIN" idp-user auth disable alice >/dev/null 2>&1; "$BIN" idp-user auth enable alice >/dev/null 2>&1 ;;
    esac
    check "$how clears alice's drive passwords" "$("$BIN" idp-user auth drive-password alice list | wc -l)" 0
    check "and the one made before signs in no more" "$(smbls "$p" | grep -c NT_STATUS_LOGON_FAILURE)" 1
done
drive_done
