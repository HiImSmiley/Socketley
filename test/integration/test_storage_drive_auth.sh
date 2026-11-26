#!/usr/bin/env bash
# Integration test: who may sign in to a storage's SMB drive (share_P76 6.3). A device password of the --idp runtime
# signs its account in and, revoked, ends the device's open session within the minute and signs in no more; a
# credentials secret shorter than 20 characters is no SMB password (S3 takes it all the same); ten failed sign-ins
# from one address bar that address, not another; a client with no name is a guest only on a runtime with
# --anonymous; and a client from an address on the Internet is closed before it negotiates, which the log says.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the storage not asking the idp, or the idp taking a revoked device: a device password refused, or one still taken
#   * a revocation that ends nothing: the open session reading on past the minute
#   * a short secret taken as a password an offline guess of a recorded NTLM sign-in could find
#   * failures counted for no one, or for everyone: the right password still taken from the barred address, or
#     refused from another
#   * a nameless client let in without --anonymous, or refused with it
#   * SMB served to the Internet: a session from 223.255.254.2, no line in the log
# suite: host
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, who may sign in ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: a Python with smbprotocol is needed (SMB_PYTHON)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: a public address needs a network namespace, and sudo -n asks for a password"; exit 0; }
NS_PUB="skla-pub-$$"; NS_PRIV="skla-priv-$$"
cleanup() {
    sudo -n ip netns del "$NS_PUB" 2>/dev/null
    sudo -n ip netns del "$NS_PRIV" 2>/dev/null
    sudo -n ip link del "vap$$" 2>/dev/null
    sudo -n ip link del "vaq$$" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
# A global address (a /30 at the end of APNIC's space, routed to the veth alone while the test runs; TEST-NET is
# reserved, not the Internet, and SMB serves it) and a private one, each a namespace's end of a veth pair.
net() {
    local ns=$1 host=$2 peer=$3 hif=$4 bits=$5
    sudo -n ip netns add "$ns" &&
    sudo -n ip link add "$hif" type veth peer name eth0 netns "$ns" &&
    sudo -n ip addr add "$host/$bits" dev "$hif" && sudo -n ip link set "$hif" up &&
    sudo -n ip netns exec "$ns" ip addr add "$peer/$bits" dev eth0 &&
    sudo -n ip netns exec "$ns" ip link set eth0 up && sudo -n ip netns exec "$ns" ip link set lo up
}
net "$NS_PUB" 223.255.254.1 223.255.254.2 "vap$$" 30 || { echo "  SKIP: no veth pair could be made"; exit 0; }
net "$NS_PRIV" 10.233.9.1 10.233.9.2 "vaq$$" 24 || { echo "  SKIP: no veth pair could be made"; exit 0; }
daemon_isolate drauth
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1991)); P1=$((SL_PORT_BASE + 1992)); PS=$((SL_PORT_BASE + 1993))
P2=$((SL_PORT_BASE + 1994)); PS2=$((SL_PORT_BASE + 1995))
U="http://127.0.0.1:$P1"
# alice's secret is long enough; bob's 19 characters are a fine S3 secret and no SMB password.
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0; ALICE="$AK:$AS"
KBOB=AKIADRIVEBOB0000000X; SBOB=bobsecretnineteen19
printf '[alice]\n%s:%s\n[bob]\n%s:%s\n' "$AK" "$AS" "$KBOB" "$SBOB" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s > /dev/null 2>&1
"$BIN" idp-user auth add alice --password alicepassword1 > /dev/null 2>&1
"$BIN" create storage drauth -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --smb "0.0.0.0:$PS" -s \
    > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
# alice's bucket, which her device signs her in to as the storage user of her account's name.
s3 "$ALICE" -o /dev/null -X PUT "$U/fotos"
s3 "$ALICE" -o /dev/null -X PUT --data-binary hello "$U/fotos/a.txt"
ls_as() { local host=$1 user=$2 pass=$3; smbclient "//$host/fotos" -p "$PS" -U "$user%$pass" -m SMB3_11 -c ls 2>&1; }
# The same from the private namespace: another address than this machine's.
ls_priv() { sudo -n ip netns exec "$NS_PRIV" smbclient "//10.233.9.1/fotos" -p "$PS" -U "$1%$2" -m SMB3_11 -c ls 2>&1; }
status_of() { grep -oE 'NT_STATUS_[A-Z_]+' | head -1; }

# ── a device password of the idp ──
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
check "a device password of the idp signs its account in" "$(ls_as 127.0.0.1 alice "$PW" | grep -c ' a.txt ')" 1
cat > "$T/held.py" <<'PY'
import os, sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"])); c.connect()
s = Session(c, "alice", os.environ["PW"]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
open(os.environ["T"] + "/held.up", "w").close()
start = time.time()
while time.time() - start < 75:
    try:
        o = Open(t, "a.txt")
        o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA, 0x80, 7,
                 CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
        o.read(0, 5); o.close()
    except Exception as e:
        print("ended %d" % int(time.time() - start))
        sys.exit(0)
    time.sleep(1)
print("went on")
PY
export PS PW T
"$PY" "$T/held.py" > "$T/held.out" 2>&1 &
held=$!
for _ in $(seq 1 100); do [ -e "$T/held.up" ] && break; sleep 0.1; done
"$BIN" idp-user auth drive-password alice revoke laptop > /dev/null 2>&1
wait "$held"
check "its revocation ends the device's open session within the minute" \
    "$(awk '$1 == "ended" && $2 <= 60 {print "yes"}' "$T/held.out")" yes
check "and its password signs in no more" "$(ls_as 127.0.0.1 alice "$PW" | status_of)" NT_STATUS_LOGON_FAILURE

# ── a secret too short to be a password ──
check "a 19-character secret is no SMB password" "$(ls_as 127.0.0.1 "$KBOB" "$SBOB" | status_of)" NT_STATUS_LOGON_FAILURE
check "though S3 takes it" "$(s3 "$KBOB:$SBOB" -o /dev/null -w '%{http_code}' -X PUT "$U/bobs")" 200

# ── failures counted per address: 10.233.9.2 barred, this machine not ──
check "a private address signs in" "$(ls_priv "$AK" "$AS" | grep -c ' a.txt ')" 1
for _ in $(seq 1 10); do ls_priv "$AK" wrongwrongwrongwrongwrong > /dev/null; done
check "after ten failures from it its right password is refused too" \
    "$(ls_priv "$AK" "$AS" | status_of)" NT_STATUS_ACCOUNT_LOCKED_OUT
check "while another address signs in" "$(ls_as 127.0.0.1 "$AK" "$AS" | grep -c ' a.txt ')" 1

# ── a guest only with --anonymous ──
check "a client with no name is refused without --anonymous" \
    "$(smbclient //127.0.0.1/fotos -p "$PS" -N -m SMB3_11 -c ls 2>&1 | grep -c ' a.txt ')" 0
printf '[pub]\nbucket = fotos\nguest\n' > "$T/shares"
"$BIN" create storage drauth2 -p "$P2" --dir "$T/d2" --credentials "$T/creds" --anonymous --shares "$T/shares" \
    --smb "127.0.0.1:$PS2" -s > "$T/create2.out" 2>&1 || { echo "  FAIL [create2]: $(cat "$T/create2.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS2") 2>/dev/null && break; sleep 0.1; done
s3 "$ALICE" -o /dev/null -X PUT "http://127.0.0.1:$P2/fotos"
s3 "$ALICE" -o /dev/null -X PUT --data-binary hello "http://127.0.0.1:$P2/fotos/a.txt"
check "and with it is a guest of the guest share" \
    "$(smbclient //127.0.0.1/pub -p "$PS2" -N -m SMB3_11 -c ls 2>&1 | grep -c ' a.txt ')" 1

# ── an address on the Internet ──
pub=$(sudo -n ip netns exec "$NS_PUB" smbclient //223.255.254.1/fotos -p "$PS" -U "$AK%$AS" -m SMB3_11 -c ls 2>&1)
check "from a public address the right password reaches nothing" "$(grep -c ' a.txt ' <<<"$pub")" 0
check "the connection closed before it negotiates" "$(grep -cE 'NT_STATUS_(CONNECTION_(RESET|DISCONNECTED|REFUSED)|IO_TIMEOUT|END_OF_FILE)|failed' <<<"$pub")" 1
sleep 1
check "and the log says so" "$(grep -ci 'internet\|public address' "$SOCKETLEY_DLOG" 2>/dev/null | awk '{print ($1 > 0) ? "yes" : "no"}')" yes
drive_done
