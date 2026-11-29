#!/usr/bin/env bash
# Integration test: where a file's data lies (FSCTL_QUERY_ALLOCATED_RANGES) after a hole is punched in it
# (FSCTL_SET_ZERO_DATA), as Linux's cifs asks it for fiemap (xfstests generic/255 and 316): the hole is no range, in a
# file being written, in one whose staging lies over its object after a FLUSH committed it, and asked through another
# open of the file than the one that punched it (cifs keeps the first open past its close and opens anew). And a hole
# a sparse file keeps when a commit takes its bytes from the object below (generic/255's "unwritten -> data" over the
# cifs of Linux 7.0) or a server-side copy takes them from another file.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a staging over an object answered as all allocated (the hole after a FLUSH read as data)
#   * another open answered from the object, which had no hole before the punch's commit
#   * the hole lost at the close's commit
#   * a commit over the object, or a COPYCHUNK, writing the source's hole as zeros (copy_file_range on ext4 and tmpfs):
#     the file allocated over all of it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, allocated ranges after a punched hole ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbpunch
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbpunch
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export PS KA SA HERE

out=$("$PY" - <<'PYTHON'
import os, struct, sys, time
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
K = 1024
def ranges(o):
    st, b = d.ioctl(o, 0x940cf, struct.pack("<QQ", 0, 1 << 30), 4096)
    if st != ops.OK:
        return "0x%08x" % st
    return " ".join("%d+%d" % (struct.unpack_from("<QQ", b, i)[0] // K, struct.unpack_from("<QQ", b, i)[1] // K)
                    for i in range(0, len(b), 16))
def punch(o, a, n):
    d.ioctl(o, 0x900c4, b"\1")                                  # FSCTL_SET_SPARSE
    return d.ioctl(o, 0x980c8, struct.pack("<QQ", a, a + n))[0]  # FSCTL_SET_ZERO_DATA
for tag in ("open", "flushed", "other"):
    o, _ = d.open(tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
    o.write(b"A" * 320 * K, 0)
    if tag != "open":
        o.flush()
    if tag == "flushed":
        time.sleep(1.5)
    print("%s_punch=%s" % (tag, punch(o, 64 * K, 128 * K)))
    q, _ = d.open(tag) if tag == "other" else (o, None)
    print("%s_ranges=%s" % (tag, ranges(q)))
    if q is not o:
        q.close()
    o.close()
    r, _ = d.open(tag)
    print("%s_closed=%s" % (tag, ranges(r)))
    r.close()
# A sparse file of 320 KiB, all hole, committed; then its first 256 KiB written over that object and committed.
o, _ = d.open("kept", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
d.ioctl(o, 0x900c4, b"\1")
d.set_info(o, 1, 20, struct.pack("<Q", 320 * K))                # FileEndOfFileInformation
o.close()
o, _ = d.open("kept", access=ops.READ | ops.WRITE)
o.write(b"B" * 256 * K, 0)
o.flush()
o.close()
r, _ = d.open("kept")
print("kept_ranges=%s" % ranges(r))
print("kept_tail=%s" % ("zeros" if r.read(256 * K, 64 * K) == b"\0" * 64 * K else "bytes"))
# The same file copied on the server (FSCTL_SRV_REQUEST_RESUME_KEY, FSCTL_SRV_COPYCHUNK_WRITE) into a sparse file.
st, key = d.ioctl(r, 0x140078, b"", 32)
c, _ = d.open("copied", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
d.ioctl(c, 0x900c4, b"\1")
st2, _ = d.ioctl(c, 0x1480f2, key[:24] + struct.pack("<II", 1, 0) + struct.pack("<QQII", 0, 0, 320 * K, 0), 4096)
print("copied_status=%s" % st2)
print("copied_ranges=%s" % ranges(c))
c.close()
r.close()
r, _ = d.open("copied")
print("copied_closed=%s" % ranges(r))
print("copied_bytes=%s" % ("same" if r.read(0, 320 * K) == b"B" * 256 * K + b"\0" * 64 * K else "differ"))
r.close()
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
for t in open flushed other; do check "the punch in the $t case is taken" "$(v ${t}_punch)" 0; done
check "a hole punched in a file being written is no allocated range" "$(v open_ranges)" "0+64 192+128"
check "nor once it is closed" "$(v open_closed)" "0+64 192+128"
check "a hole punched after a FLUSH committed the file is none either" "$(v flushed_ranges)" "0+64 192+128"
check "nor once that file is closed" "$(v flushed_closed)" "0+64 192+128"
check "another open of the file is told the hole too" "$(v other_ranges)" "0+64 192+128"
check "and so is one after the close" "$(v other_closed)" "0+64 192+128"
check "a sparse file's hole the commit over its object did not write is no allocated range" "$(v kept_ranges)" "0+256"
check "and reads as zeros" "$(v kept_tail)" zeros
check "the server-side copy of that file is taken" "$(v copied_status)" 0
check "and keeps its hole" "$(v copied_ranges)" "0+256"
check "once it is committed too" "$(v copied_closed)" "0+256"
check "with the bytes of the file it copies" "$(v copied_bytes)" same
drive_done
