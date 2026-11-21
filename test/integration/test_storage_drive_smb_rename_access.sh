#!/usr/bin/env bash
# Integration test: a rename and what it leaves behind (audit S5, S7). A rename through an open that was not granted
# DELETE is ACCESS_DENIED, through one that was it is made; and a file once renamed, as an editor's save leaves every
# file it saves, has a 4 KiB change committed in place like any other, not by writing the whole file anew.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no access check on rename: the read-only open renames the file (before
#     the fix)
#   * the check refusing every rename: the open with DELETE refused too
#   * a renamed file's commit refused in place for good (its slot's
#     moved_from): 64 MiB written for a 4 KiB change (before the fix)
#   * the bytes wrong after either commit
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a rename's access and a renamed file's commit ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbrenacc
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbrenacc --fsync interval
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'note' "$U/fotos/r.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'note' "$U/fotos/d.txt"
head -c 67108864 /dev/urandom > "$T/big.bin"
smb "$ANN" fotos SMB3_11 "put $T/big.bin big.bin" >/dev/null
smb "$ANN" fotos SMB3_11 "rename big.bin moved.bin" >/dev/null
WORKER=$(ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
export KA SA PS U ANN
out=$("$PY" - "$T/big.bin" "/proc/$WORKER/io" <<'PYTHON'
import os, struct, sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
from smbprotocol.file_info import FileRenameInformation
from smbprotocol.open import SMB2SetInfoRequest
from smbprotocol.exceptions import SMBResponseException
model, io = sys.argv[1], sys.argv[2]
def wrote():
    for line in open(io):
        if line.startswith("write_bytes:"):
            return int(line.split()[1])
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
def rename_through(name, access, to):
    o = Open(t, name)
    o.create(ImpersonationLevel.Impersonation, access, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    info = FileRenameInformation()
    info["replace_if_exists"] = False
    info["file_name"] = to
    req = SMB2SetInfoRequest()
    req["info_type"] = info.INFO_TYPE
    req["file_info_class"] = info.INFO_CLASS
    req["file_id"] = o.file_id
    req["buffer"] = info
    try:
        c.receive(c.send(req, sid=s.session_id, tid=t.tree_connect_id))
        st = "0x0"
    except SMBResponseException as e:
        st = "%#x" % e.status
    o.close()
    return st
print("readonly " + rename_through("r.txt", FilePipePrinterAccessMask.FILE_READ_DATA, "r2.txt"))
print("delete " + rename_through("d.txt", FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.DELETE,
                                 "d2.txt"))
# Three 4 KiB changes to the renamed 64 MiB file, each committed by its close.
md = os.open(model, os.O_RDWR)
most = 0
for r, off in enumerate((4096 * 7, 1 << 24, (1 << 26) - 4096)):
    data = os.urandom(4096)
    os.pwrite(md, data, off)
    o = Open(t, "moved.bin")
    o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
             FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    before = wrote()
    o.write(data, off)
    o.close()
    time.sleep(0.3)
    most = max(most, wrote() - before)
print("most %d" % most)
os.close(md)
PYTHON
)
echo "$out" | sed 's/^/  /'
v() { echo "$out" | sed -n "s/^$1 //p"; }
check "a rename through an open without DELETE is ACCESS_DENIED" "$(v readonly)" 0xc0000022
check "and the file keeps its name" "$(s3 "$ANN" "$U/fotos/r.txt")" note
check "a rename through an open with DELETE is made" "$(v delete) $(s3 "$ANN" "$U/fotos/d2.txt")" "0x0 note"
check "a renamed file's 4 KiB change writes under 8 MiB, committed in place" \
    "$([ -n "$(v most)" ] && [ "$(v most)" -lt 8388608 ] && echo yes)" yes
check "and its bytes are the model's" "$(s3 "$ANN" "$U/fotos/moved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
drive_done
