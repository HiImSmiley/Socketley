#!/usr/bin/env bash
# Integration test: a file one open has written and not closed, renamed onto another through a second open, as Linux's
# cifs does it (cp, then mv while the copy's close is still deferred; xfstests generic/001 under load). The renamed
# file holds what was written, the old name is gone and stays gone once the writer closes, and what the writer writes
# after the rename lands under the new name.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the move taking the object as its CREATE made it, empty, while the writer's bytes stay in its staging
#   * the writer's commit at its close landing under the old name, which comes back ("already present")
#   * a write after the rename going to the old name, or lost
#   * the same with a rename right away and after the one-second commit of a quiet file (connection::tick)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file renamed while another open still writes it ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbrenw
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbrenw
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export PS KA SA HERE U ANN

out=$("$PY" - <<'PYTHON'
import os, struct, subprocess, sys, time
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
U, ANN = os.environ["U"], os.environ["ANN"]
def s3(path, *extra):
    return subprocess.run(["curl", "-s", "-m", "30", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN] + list(extra) +
                          [U + "/fotos/" + path], capture_output=True, text=True).stdout
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
for tag, wait in (("now", 0.0), ("after_tick", 1.5)):
    s3("sub/%s.last" % tag, "-X", "PUT", "--data-binary", "the old last")
    w, _ = d.open("sub\\%s.2" % tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
    w.write(b"sixteen bytes!!!", 0)
    time.sleep(wait)
    # A second open with DELETE renames it over the existing .last (ReplaceIfExists), as cifs's rename does.
    r, _ = d.open("sub\\%s.2" % tag, access=ops.DELETE)
    name = ("sub\\%s.last" % tag).encode("utf-16-le")
    d.set_info(r, 1, 10, struct.pack("<B7xQI", 1, 0, len(name)) + name)
    r.close()
    # The writer goes on writing, then closes.
    w.write(b" and more", 16)
    w.close()
    time.sleep(0.3)
    print("%s_last=%s" % (tag, s3("sub/%s.last" % tag)))
    print("%s_old=%s" % (tag, s3("sub/%s.2" % tag, "-o", "/dev/null", "-w", "%{http_code}")))
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a file renamed while its writer has it open holds what was written, and what came after" "$(v now_last)" "sixteen bytes!!! and more"
check "and its old name is gone after the writer closes" "$(v now_old)" 404
check "the same once the quiet file was committed before the rename" "$(v after_tick_last)" "sixteen bytes!!! and more"
check "and its old name is gone too" "$(v after_tick_old)" 404
drive_done
