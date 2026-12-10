#!/usr/bin/env bash
# Integration test: an SMB open that renamed its file and stays open reads the file it renamed, after another client
# made and wrote a new file under the old name; and the new file is that client's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the renamed open still told about commits of its old name (its pin and unpin sinks left under that name): the new
#     file's commit lets go of the renamed file's descriptor or pins the open to another version
#   * the new file under the old name taking the renamed file's bytes, or the other way round
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, an open that renamed its file reads it after the old name is written ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: python with smbprotocol is not installed"; exit 0; }
daemon_isolate smbrenopen
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbrenopen
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c 300000 /dev/urandom > "$T/first"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/first" "$U/fotos/x.bin"
export HERE PS KA SA T
OUT=$("$PY" - <<'PY'
import hashlib, os, sys
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.open import CreateDisposition
from smbprotocol.file_info import FileRenameInformation
first = open(os.path.join(os.environ["T"], "first"), "rb").read()
a = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
b = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
o, _ = a.open("x.bin", access=READ | DELETE)
info = FileRenameInformation()
info["replace_if_exists"] = False
info["file_name"] = "y.bin"
st = a.set_info(o, info.INFO_TYPE, info.INFO_CLASS, info)
print("renamed", st == OK)
for i in range(3):
    n, _ = b.open("x.bin", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
    n.write(b"new x %d" % i * 1000, 0)
    n.close()
got = b"".join(o.read(off, min(65536, len(first) - off)) for off in range(0, len(first), 65536))
print("reads", hashlib.sha256(got).hexdigest() == hashlib.sha256(first).hexdigest())
o.close()
PY
)
check "the open renames its file" "$(echo "$OUT" | grep '^renamed')" "renamed True"
check "and reads the file it renamed after the old name was written three times" "$(echo "$OUT" | grep '^reads')" "reads True"
check "the renamed file is the first one" "$(s3 "$ANN" "$U/fotos/y.bin" | sha256sum | cut -d' ' -f1)" \
    "$(sha256sum "$T/first" | cut -d' ' -f1)"
check "the old name is the other client's last write" "$(s3 "$ANN" "$U/fotos/x.bin" | head -c 7)" "new x 2"
drive_done
