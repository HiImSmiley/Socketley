#!/usr/bin/env bash
# Integration test: a file saved over and over by a client that overwrites it (smbclient put: CREATE OVERWRITE_IF, the
# file emptied at the CREATE and committed so at once, then written and closed) -- in a bucket without versions and in
# one with them -- holds the last save, and no conflict copy is made of the client's own empty commit; an S3 PUT that
# came between does make one.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a save that leaves the file as it was and goes beside it as "name (conflict ...)" (the staging's own empty
#     commit taken for another client's change)
#   * a versioned bucket keeping the first save as the latest version
#   * an S3 PUT between the client's CREATE and its close that is overwritten without a conflict copy
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file saved again and again ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbover
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbover
for b in fotos vers; do s3 "$ANN" -o /dev/null -X PUT "$U/$b"; done
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/vers?versioning"
for b in fotos vers; do
    for i in 1 2 3; do
        echo "save $i" > "$T/s"
        smb "$ANN" "$b" SMB3 "put $T/s saved.txt" >/dev/null
    done
    check "$b: three overwrites by smbclient leave the last save" "$(s3 "$ANN" "$U/$b/saved.txt")" "save 3"
    check "$b: and no conflict copy" "$(s3 "$ANN" "$U/$b?list-type=2" | grep -c conflict)" 0
done
# The same over cifs-like long opens: an S3 PUT between the CREATE and the close is kept, the client's beside it.
PY=$(drive_python)
if [ -n "$PY" ]; then
    export HERE PS KA SA U
    "$PY" - <<'PY'
import os, sys, subprocess
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.open import CreateDisposition
d = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
o, _ = d.open("saved.txt", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
subprocess.run(["curl", "-s", "-o", "/dev/null", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u",
                os.environ["KA"] + ":" + os.environ["SA"], "-X", "PUT", "--data-binary", "from s3",
                os.environ["U"] + "/fotos/saved.txt"])
o.write(b"from smb", 0)
o.close()
PY
    check "an S3 PUT between the overwrite's CREATE and its close keeps the name" "$(s3 "$ANN" "$U/fotos/saved.txt")" "from s3"
    check "and the client's save is the conflict copy" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -c 'saved (conflict ')" 1
fi
drive_done
