#!/usr/bin/env bash
# Integration test: a file cut short and grown again around FLUSHes reads zeros where it was cut, as Linux's cifs
# makes the sequence (a FLUSH before every SET_INFO EndOfFile; xfstests generic/091's fsx). A truncation that waited for
# a commit renewed the staging at the cut size, so the object's file still held the bytes past it, and a write past
# the end then committed in place made them the file's hole.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the bytes cut off coming back in a hole after a FLUSH, a shrink and a write past the end, while the file is open
#   * the same in the object the close commits (S3 reads them)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file cut short and grown again around FLUSHes ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbshrink
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbshrink
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export PS KA SA HERE

out=$("$PY" - <<'PYTHON'
import os, struct, sys
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
o, _ = d.open("junk", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
def eof(n):
    o.flush()
    d.set_info(o, 1, 20, struct.pack("<Q", n))
eof(0x73000)
o.write(b"W" * 0xd000, 0x49000)
eof(0x4f000)
eof(0x1f000)
o.write(b"N" * 0xe000, 0x56000)
eof(0x4b000)
got = o.read(0x45000, 0x5000)
print("open_read=%s" % ("zeros" if got == b"\0" * 0x5000 else "stale at 0x%x" % (0x45000 + next(i for i, c in enumerate(got) if c))))
o.close()
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a hole after a FLUSH, a cut and a write past the end reads zeros while the file is open" "$(v open_read)" zeros
s3 "$ANN" -r 299008-307199 "$U/fotos/junk" -o "$T/hole.bin"
check "and in the object its close committed" "$(tr -d '\0' < "$T/hole.bin" | wc -c) $(stat -c %s "$T/hole.bin")" "0 8192"
drive_done
