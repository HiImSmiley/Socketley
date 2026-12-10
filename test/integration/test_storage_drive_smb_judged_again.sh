#!/usr/bin/env bash
# Integration test: an SMB session whose user the credentials file gives a policy that denies writes is refused at its
# next write's open, though the same session, share and address were let in a moment before; another user is let in on.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the verdict of an earlier open kept for the session's later ones past a reload of the credentials (the backing's
#     judged stand-ins reused without the credentials' generation in their key)
#   * a reload that refuses everyone, the user without a new policy too
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a session judged again once its user's policy changed ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: python with smbprotocol is not installed"; exit 0; }
daemon_isolate smbjudge
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbjudge
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$BEN" -o /dev/null -X PUT "$U/bens"
export HERE PS KA SA KB SB T
OUT=$("$PY" - <<'PY'
import os, sys, time
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.open import CreateDisposition
ann = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
ben = Drive(os.environ["PS"], os.environ["KB"], os.environ["SB"], "bens")
make = dict(access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
print("before", ann.status_of_open("a.txt", **make) == OK, ben.status_of_open("b.txt", **make) == OK)
creds = os.path.join(os.environ["T"], "creds")
with open(creds) as f:
    text = f.read()
deny = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::bens/*"}]}'
with open(creds, "w") as f:
    f.write(text.replace(os.environ["KB"] + ":" + os.environ["SB"] + "\n",
                         os.environ["KB"] + ":" + os.environ["SB"] + "\npolicy = " + deny + "\n"))
# The credentials file is looked at again once a second.
time.sleep(2.2)
print("after", ann.status_of_open("a2.txt", **make) == OK, ben.status_of_open("b2.txt", **make) == OK)
print("ben reads", ben.status_of_open("b.txt") == OK)
PY
)
check "both keys open files before the reload" "$(echo "$OUT" | grep '^before')" "before True True"
check "the denied user's session writes nothing after the reload, the other user's still does" \
    "$(echo "$OUT" | grep '^after')" "after True False"
check "and the denied user still reads" "$(echo "$OUT" | grep '^ben reads')" "ben reads True"
drive_done
