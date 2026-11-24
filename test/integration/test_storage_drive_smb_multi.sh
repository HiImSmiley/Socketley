#!/usr/bin/env bash
# Integration test: two SMB clients on one file, each its own connection and session (smbprotocol, which sets share
# modes and access as Windows does), and what each sees of the other.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * share modes not kept: a writer let in beside a reader that shares only
#     reading, a reader let in beside an open that shares nothing, a delete
#     let in beside an open that does not share deleting
#   * share modes kept too long: an open refused after the one in its way
#     closed, or a reader refused beside a reader that shares reading
#   * a file deleted while another client has it open that this client can no
#     longer read, and one still listed or fetched by name after the delete
#   * a write and close by one client that the other, open on the same file,
#     does not read
#   * a rename by one client that the other's open handle does not survive
#   * two opens of one file on one connection, as a program and Explorer have
#     it: a write through one that the other does not read before either
#     closes, or the size it does not see; an overwrite that leaves the first's
#     bytes to the other
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, two clients on one file ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbmulti
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbmulti ${DRIVE_SHARDS:+--shards "$DRIVE_SHARDS"}
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the first version' "$U/fotos/shared.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'to be deleted under a reader' "$U/fotos/doomed.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'to be renamed under a reader' "$U/fotos/moving.txt"

# Each line the script prints is "name=value"; the checks below read them back.
PS=$PS KA=$KA SA=$SA "$PY" - > "$T/py.out" 2>&1 <<'PYTHON'
import os, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import (Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ShareAccess,
                              ImpersonationLevel, FileInformationClass)
from smbprotocol.exceptions import SMBResponseException

def client():
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos")
    t.connect()
    return t

R = FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES
W = FilePipePrinterAccessMask.FILE_WRITE_DATA | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES
D = FilePipePrinterAccessMask.DELETE | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES

def opened(tree, name, access, share, disposition=CreateDisposition.FILE_OPEN, options=0):
    o = Open(tree, name)
    try:
        o.create(ImpersonationLevel.Impersonation, access, 0x80, share, disposition,
                 CreateOptions.FILE_NON_DIRECTORY_FILE | options)
        return o, "ok"
    except SMBResponseException as e:
        return None, "%08x" % e.status

def say(k, v):
    print("%s=%s" % (k, v), flush=True)

a, b = client(), client()
RD, WR, DL = ShareAccess.FILE_SHARE_READ, ShareAccess.FILE_SHARE_WRITE, ShareAccess.FILE_SHARE_DELETE

# A reader that shares reading only.
oa, st = opened(a, "shared.txt", R, RD)
say("a_reader", st)
ob, st = opened(b, "shared.txt", R, RD | WR | DL)
say("b_reader_beside", st)
if ob: ob.close()
say("b_writer_refused", opened(b, "shared.txt", W, RD | WR | DL)[1])
say("b_delete_refused", opened(b, "shared.txt", D, RD | WR | DL)[1])
say("b_exclusive_refused", opened(b, "shared.txt", R, 0)[1])
oa.close()
ob, st = opened(b, "shared.txt", W, RD | WR | DL)
say("b_writer_after_close", st)
if ob: ob.close()

# One client's write, closed, is what the other, open all along, reads.
oa, st = opened(a, "shared.txt", R, RD | WR | DL)
say("a_reader_open", st)
say("a_before", bytes(oa.read(0, 100)).decode())
ob, st = opened(b, "shared.txt", W | R, RD | WR | DL, CreateDisposition.FILE_OVERWRITE_IF)
ob.write(b"the second version, written by b", 0)
ob.close()
say("a_after", bytes(oa.read(0, 100)).decode())
oa.close()

# A file deleted while a reader has it: the reader reads on, the name is delete-pending, then gone.
oa, st = opened(a, "doomed.txt", R, RD | WR | DL)
say("a_doomed_open", st)
od, st = opened(b, "doomed.txt", D, RD | WR | DL, options=CreateOptions.FILE_DELETE_ON_CLOSE)
say("b_delete_open", st)
if od: od.close()
say("b_reopen_after_delete", opened(b, "doomed.txt", R, RD | WR | DL)[1])
say("a_reads_deleted", bytes(oa.read(0, 100)).decode())
oa.close()

# A file renamed by one client under another's open handle.
oa, st = opened(a, "moving.txt", R, RD | WR | DL)
import smbclient
smbclient.register_session("127.0.0.1", port=int(os.environ["PS"]), username=os.environ["KA"],
                           password=os.environ["SA"], encrypt=False)
try:
    smbclient.rename(r"\\127.0.0.1\fotos\moving.txt", r"\\127.0.0.1\fotos\moved.txt", port=int(os.environ["PS"]))
    say("b_rename_open", "ok")
except Exception as e:
    say("b_rename_open", repr(e))
say("a_reads_renamed", bytes(oa.read(0, 100)).decode())
oa.close()

# Two opens of one file on one connection: each reads what the other wrote, neither closed.
o1, st = opened(a, "together.txt", W | R, RD | WR | DL, CreateDisposition.FILE_OVERWRITE_IF)
o2, st2 = opened(a, "together.txt", W | R, RD | WR | DL)
say("together_open", st + "," + st2)
o1.write(b"written through the first", 0)
say("together_second_reads", bytes(o2.read(0, 100)).decode())
o2.write(b"SECOND", 16)
say("together_first_reads", bytes(o1.read(0, 100)).decode())
o3, st = opened(a, "together.txt", W | R, RD | WR | DL, CreateDisposition.FILE_OVERWRITE)
try:
    o1.read(0, 10)
    say("together_after_overwrite", "data")
except SMBResponseException as e:
    say("together_after_overwrite", "%08x" % e.status)
o3.write(b"third", 0)
for o in (o1, o2, o3):
    o.close()
PYTHON
v() { sed -n "s/^$1=//p" "$T/py.out" | head -1; }
grep -q '^a_reader=' "$T/py.out" || { echo "  FAIL [client]: the script did not get far: $(tail -5 "$T/py.out")"; exit 1; }

SV=c0000043
check "a reader beside a reader that shares reading is let in" "$(v b_reader_beside)" ok
check "a writer beside a reader that shares only reading is a sharing violation" "$(v b_writer_refused)" $SV
check "so is a delete" "$(v b_delete_refused)" $SV
check "and an open that would share nothing beside a reader" "$(v b_exclusive_refused)" $SV
check "the writer is let in once the reader closed" "$(v b_writer_after_close)" ok
check "a reader reads the first version" "$(v a_before)" "the first version"
check "and, still open, what another client wrote and closed" "$(v a_after)" "the second version, written by b"
check "S3 has the second version" "$(s3 "$ANN" "$U/fotos/shared.txt")" "the second version, written by b"
check "a delete beside a reader that shares deleting is let in" "$(v b_delete_open)" ok
# Delete-pending while the reader has it, as on Windows (MS-FSA 2.1.5.4): no new open until the last one closes.
check "the deleted name is no new open's while the reader has it" "$(v b_reopen_after_delete)" c0000056
check "the reader that had it open reads it on" "$(v a_reads_deleted)" "to be deleted under a reader"
check "S3 has it no more" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/doomed.txt")" 404
check "a rename under another client's open is let in" "$(v b_rename_open)" ok
check "the other client's handle reads on" "$(v a_reads_renamed)" "to be renamed under a reader"
check "S3 has the new name" "$(s3 "$ANN" "$U/fotos/moved.txt")" "to be renamed under a reader"
check "two opens of one file on one connection" "$(v together_open)" "ok,ok"
check "the second reads what the first wrote, neither closed" "$(v together_second_reads)" "written through the first"
check "and the first what the second wrote over it" "$(v together_first_reads)" "written through SECONDrst"
check "an overwrite by a third empties the file for the first" "$(v together_after_overwrite)" c0000011
check "and S3 has the third's bytes once all close" "$(s3 "$ANN" "$U/fotos/together.txt")" third

[ "$FAIL" -eq 0 ] || { echo "  the client said:"; sed 's/^/    /' "$T/py.out" | tail -20; }
drive_done
