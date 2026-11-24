#!/usr/bin/env bash
# Integration test: a WRITE or a file size past the largest object the store keeps (5 TiB) is refused with
# STATUS_FILE_TOO_LARGE, and one past INT64_MAX that would wrap past 2^64 with its length with INVALID_PARAMETER, as
# Windows answers (audit R12-H2), and the file it was sent on commits as it was, its worker alive; a write well within the bound is kept.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an offset near 2^64 taken in: the commit's part count wraps to 0 and the
#     staging writes past an empty vector (the worker killed by SIGSEGV), or an
#     object of that size stored and counted
#   * a write or a size past 5 TiB taken, or one that crosses the bound
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, offsets and sizes past the largest object ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbfar
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbfar
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
WORKER=$(ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
export PS KA SA

# A server that takes such a write may never answer what follows it, so the client has a bound of its own.
out=$(timeout 120 "$PY" - <<'PYTHON'
import os, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.file_info import FileEndOfFileInformation
from smbprotocol.open import (Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel,
                              SMB2SetInfoRequest)
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
def opened(name):
    o = Open(t, name)
    o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
             FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OVERWRITE_IF,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    return o
def status(f):
    try:
        f()
        return "0x0"
    except SMBResponseException as e:
        return "%#x" % e.status
def eof(o, size):
    info = FileEndOfFileInformation()
    info["end_of_file"] = size
    req = SMB2SetInfoRequest()
    req["info_type"] = info.INFO_TYPE
    req["file_info_class"] = info.INFO_CLASS
    req["file_id"] = o.file_id
    req["buffer"] = info
    o.connection.receive(o.connection.send(req, s.session_id, t.tree_connect_id))
tib5 = 5 << 40
o = opened("far.bin")
print("write wrap %s" % status(lambda: o.write(b"Q", (1 << 64) - 2)))
print("write past %s" % status(lambda: o.write(b"Q", tib5 + 1)))
print("write across %s" % status(lambda: o.write(b"QQ", tib5 - 1)))
print("eof wrap %s" % status(lambda: eof(o, (1 << 64) - 2)))
print("eof past %s" % status(lambda: eof(o, tib5 + 1)))
print("write near %s" % status(lambda: o.write(b"Q", 1 << 20)))
print("close %s" % status(lambda: o.close()))
PYTHON
)
echo "$out" | sed 's/^/  /'
got() { echo "$out" | sed -n "s/^$1 //p"; }
# An offset past INT64_MAX is no range at all, INVALID_PARAMETER as Windows answers (smbtorture smb2.rw.invalid).
check "a WRITE at 2^64-2 is refused, no offset" "$(got 'write wrap')" 0xc000000d
check "and one past 5 TiB" "$(got 'write past')" 0xc0000904
check "and one that crosses 5 TiB" "$(got 'write across')" 0xc0000904
check "a size of 2^64-2 is refused, too large" "$(got 'eof wrap')" 0xc0000904
check "and one past 5 TiB" "$(got 'eof past')" 0xc0000904
check "a write at 1 MiB is kept" "$(got 'write near')" 0x0
check "and the file's CLOSE commits it" "$(got close)" 0x0
check "the worker that took them lives" "$([ -n "$WORKER" ] && [ -d "/proc/$WORKER" ] && echo yes)" yes
check "and S3 reads the file at its size" \
    "$(s3 "$ANN" -I "$U/fotos/far.bin" | tr -d '\r' | sed -n 's/^[Cc]ontent-[Ll]ength: //p')" 1048577

drive_done
