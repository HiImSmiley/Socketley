#!/usr/bin/env bash
# Integration test: extended attributes over SMB as Linux's cifs sets and lists them (xfstests generic/020, 337, 417).
# An EA set through a second open of a file its maker has not written yet lands on the file, and a name keeps its
# case. A value a header cannot carry (zeros) is kept base64 behind a marker in its x-amz-meta-*, and EAs past S3's
# 2 KB of user metadata in the file's own stream, which goes with the file when it is renamed or copied and not to a
# file made again under its name.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an EA on a file made but not written answered as a missing file (generic/417's multi_open_unlink)
#   * an EA's name listed lowercased (generic/337)
#   * the modify time rclone writes (x-amz-meta-mtime) listed as an EA of the file's (generic/020, 337, 377)
#   * a value of zeros refused (generic/417's multi_open_unlink), or read back otherwise than it was set
#   * the hundred-and-second short EA refused (generic/020's "lots of attributes"), or one of them lost
#   * the EAs past the header's room left behind by a rename or an S3 copy, or found on a file made again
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
def eas(path):
    o, _ = d.open(path)
    _, b = d.query_info(o, 1, 15, 65536)
    o.close()
    out, i = {}, 0
    while i < len(b):
        nxt, _, nl, vl = struct.unpack_from("<IBBH", b, i)
        out[b[i + 8:i + 8 + nl].decode()] = b[i + 9 + nl:i + 9 + nl + vl]
        if not nxt:
            break
        i += nxt
    return out
def names(path):
    return list(eas(path))
def rename(path, to):
    r, _ = d.open(path, access=ops.DELETE)
    n = to.encode("utf-16-le")
    st = d.set_info(r, 1, 10, struct.pack("<B7xQI", 1, 0, len(n)) + n)
    r.close()
    return st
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
print("zeros_back=%s" % (eas("cased").get("zeros") == b"\0" * 512))
w, _ = d.open("many", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
w.write(b"data", 0)
w.close()
want = {"attribute_%d" % i: b"value_%d" % i for i in range(160)}
got = [set_ea("many", n, v) for n, v in want.items()]
print("many=%s" % ("all" if all(g == "ok" for g in got) else "first refused at %d (%s)" % (
    next(i for i, g in enumerate(got) if g != "ok"), next(g for g in got if g != "ok"))))
print("many_back=%s" % (eas("many") == want))
print("renamed=%s" % rename("many", "moved"))
print("moved_back=%s" % (eas("moved") == want))
PYTHON
)
s3 "$ANN" -o /dev/null -X PUT -H "x-amz-copy-source: /fotos/moved" "$U/fotos/copied"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/moved"
s3 "$ANN" -o /dev/null -X PUT --data-binary again "$U/fotos/moved"
zeros_s3=$(s3 "$ANN" -I "$U/fotos/cased" | tr -d '\r' | sed -n 's/^x-amz-meta-zeros: //Ip' | cut -c1-6)
out2=$("$PY" - <<'PYTHON'
import os, struct, sys
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
o, _ = d.open("copied")
_, b = d.query_info(o, 1, 15, 65536)
o.close()
print("copied_count=%d" % b.count(b"attribute_"))
o, _ = d.open("moved")
st, b = d.query_info(o, 1, 15, 65536)
o.close()
print("again_count=%d" % b.count(b"attribute_"))
PYTHON
)
out="$out
$out2"
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "an EA set through another open of a file made but not written lands" "$(v fresh)" ok
check "and is the file's once its maker closes" "$(v fresh_names)" name.0
check "an EA's name keeps its case" "$(v cased_names)" J3__T_Km
check "the modify time rclone writes is no EA of the file's" "$(v timed_names)" colour
check "a value of zeros is taken" "$(v zeros)" ok
check "and read back as it was set" "$(v zeros_back)" True
check "and kept base64 behind its marker in the object's header" "$zeros_s3" "=?b64?"
check "a file takes 160 short EAs, past S3's 2 KB" "$(v many)" all
check "and gives each back as it was set" "$(v many_back)" True
check "a file renamed keeps them" "$(v renamed) $(v moved_back)" "0 True"
check "an S3 copy of it has them" "$(v copied_count)" 160
check "a file made again under the name has none of them" "$(v again_count)" 0
drive_done
