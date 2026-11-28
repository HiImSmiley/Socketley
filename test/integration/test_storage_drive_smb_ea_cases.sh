#!/usr/bin/env bash
# Integration test: extended attributes over SMB as Linux's cifs sets and lists them (xfstests generic/020, 337, 417).
# An EA set through a second open of a file its maker has not written yet lands on the file, and a name keeps its
# case; a value with a NUL in it, which S3 metadata cannot hold, is refused as not supported, not as a missing file.
# (generic/020's hundred-and-second EA is past S3's 2 KiB of user metadata, which every protocol keeps.)
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an EA on a file made but not written answered as a missing file (generic/417's multi_open_unlink)
#   * an EA's name listed lowercased (generic/337)
#   * the modify time rclone writes (x-amz-meta-mtime) listed as an EA of the file's (generic/020, 337, 377)
#   * a value of zeros refused as a bad name, which cifs reads as ENOENT (generic/417's multi_open_unlink)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, extended attributes as cifs sets them ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbea
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbea
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT -H "x-amz-meta-mtime: 1700000000.5" -H "x-amz-meta-colour: blue" --data-binary x "$U/fotos/timed"
export PS KA SA HERE

out=$("$PY" - <<'PYTHON'
import os, struct, sys
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
def ea(name, value):
    n = name.encode()
    return struct.pack("<IBBH", 0, 0, len(n), len(value)) + n + b"\0" + value
def set_ea(path, name, value):
    o, _ = d.open(path, access=ops.READ | ops.WRITE)
    st = d.set_info(o, 1, 15, ea(name, value))
    o.close()
    return "ok" if st == ops.OK else "0x%08x" % st
def names(path):
    o, _ = d.open(path)
    _, b = d.query_info(o, 1, 15, 65536)
    o.close()
    out, i = [], 0
    while i < len(b):
        nxt, _, nl, vl = struct.unpack_from("<IBBH", b, i)
        out.append(b[i + 8:i + 8 + nl].decode())
        if not nxt:
            break
        i += nxt
    return out
m, _ = d.open("fresh", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
print("fresh=%s" % set_ea("fresh", "name.0", b"x" * 512))
m.close()
print("fresh_names=%s" % ",".join(names("fresh")))
w, _ = d.open("cased", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
w.write(b"data", 0)
w.close()
print("cased=%s" % set_ea("cased", "J3__T_Km", b"hello"))
print("cased_names=%s" % ",".join(names("cased")))
print("timed_names=%s" % ",".join(names("timed")))
print("zeros=%s" % set_ea("cased", "zeros", b"\0" * 512))
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "an EA set through another open of a file made but not written lands" "$(v fresh)" ok
check "and is the file's once its maker closes" "$(v fresh_names)" name.0
check "an EA's name keeps its case" "$(v cased_names)" J3__T_Km
check "the modify time rclone writes is no EA of the file's" "$(v timed_names)" colour
check "a value of zeros is refused as not supported (STATUS_NOT_SUPPORTED)" "$(v zeros)" 0xc00000bb
drive_done
