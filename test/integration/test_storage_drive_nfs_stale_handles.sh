#!/usr/bin/env bash
# Integration test: an NFS filehandle names one file and never another (share_P76 8.2.1, fs_index generation). The
# kernel's NFS client holds handles as a descriptor it keeps open and as name_to_handle_at gives them; a file deleted
# and made again under its name -- over S3, whose object has its name's id, or over NFS -- is another file, which the
# old handle does not reach (ESTALE), and a file renamed is still its handle's under the new name when another is made
# under the old one. A file written over NFS stays its handles' through the commit, and an S3 PUT over it overwrites
# that file, as another client's overwrite does: its handle reads the new bytes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a handle made of the file's id alone, the id its name's hash: the old handle reads the new file put over S3
#   * a file the file layer makes given its name's id: the same over NFS (rm, then the name written again)
#   * the same id for the renamed file and the one made under its old name: the old handle opens the new file
#   * the generation not carried through a commit: the writer's own descriptor stale after its write
#   * an S3 PUT over a file the drive wrote taking a new id or generation: its handle stale, where the file is the
#     same and an SMB client holding it under a lease reads the S3 bytes (test_storage_drive_smb_leases.sh)
#   * a client writing a file stale once S3 puts it again: its writes lost instead of kept as a conflict copy
#   * an S3 PUT that does not wait for a write delegation's recall: the client keeps the pages it cached
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, an NFS handle of a file deleted and made again is stale ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfsstale
MN=""; HP=""
cleanup() {
    [ -n "$HP" ] && sudo -n kill "$HP" 2>/dev/null
    [ -n "$MN" ] && { sudo -n umount -f -l "$MN" 2>/dev/null; rmdir "$MN" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1961))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfsstale --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the first a' "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'put over S3' "$U/fotos/e.txt"
MN=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
# actimeo=0: every stat and open asks the server, which is what decides about a handle.
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MN" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; rmdir "$MN"; MN=""; exit 1; }

# The client side, as root (open_by_handle_at): it does each step when the test says so, and writes what it saw.
sudo -n python3 - "$MN" "$T" <<'PY' &
import ctypes, errno, os, sys, time
mnt, out = sys.argv[1:3]
libc = ctypes.CDLL(None, use_errno=True)
class fh(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint), ("type", ctypes.c_int), ("f", ctypes.c_ubyte * 128)]
def handle(path):
    h = fh(); h.bytes = 128; mid = ctypes.c_int()
    if libc.name_to_handle_at(-100, path.encode(), ctypes.byref(h), ctypes.byref(mid), 0) != 0:
        raise OSError(ctypes.get_errno(), "name_to_handle_at")
    return h
root = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
def by_handle(h):
    fd = libc.open_by_handle_at(root, ctypes.byref(h), os.O_RDONLY)
    if fd < 0:
        return "error " + errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
    try:
        return "read " + os.pread(fd, 100, 0).decode()
    except OSError as e:
        return "error " + errno.errorcode.get(e.errno, str(e.errno))
    finally:
        os.close(fd)
def said(name, what):
    with open(os.path.join(out, name), "w") as f:
        f.write(what)
def wait(name):
    while not os.path.exists(os.path.join(out, name)):
        time.sleep(0.05)
def p(n):
    return os.path.join(mnt, n)
def write(n, data):
    with open(p(n), "w") as f:
        f.write(data)

# a.txt, put over S3: held open, and by its handle.
fa = os.open(p("a.txt"), os.O_RDONLY)
first = os.pread(fa, 100, 0).decode()
ha = handle(p("a.txt"))
# b.txt and c.txt, made over NFS; e.txt, put over S3, written over NFS.
write("b.txt", "the first b"); hb = handle(p("b.txt"))
write("c.txt", "c, renamed later"); hc = handle(p("c.txt"))
he = handle(p("e.txt"))
fe = os.open(p("e.txt"), os.O_RDWR)
said("held", first)
wait("replaced")
try:
    os.fstat(fa)
    try:
        held = "read " + os.pread(fa, 100, 0).decode()
    except OSError as e:
        held = "error " + errno.errorcode.get(e.errno, str(e.errno))
except OSError as e:
    held = "error " + errno.errorcode.get(e.errno, str(e.errno))
said("a.held", held)
said("a.handle", by_handle(ha))
with open(p("a.txt")) as f:
    said("a.path", f.read())
os.unlink(p("b.txt")); write("b.txt", "the second b")
said("b.handle", by_handle(hb))
os.rename(p("c.txt"), p("d.txt")); write("c.txt", "another c")
said("c.handle", by_handle(hc))
os.pwrite(fe, b"written over NFS", 0); os.fsync(fe)
try:
    said("e.held", "read " + os.pread(fe, 100, 0).decode() + " | " + str(os.fstat(fe).st_size))
except OSError as e:
    said("e.held", "error " + errno.errorcode.get(e.errno, str(e.errno)))
os.close(fe)
said("e.handle", by_handle(he))
said("written", "")
# e.txt, which the drive wrote, put over by S3: overwritten, the same file to the handle.
wait("e.replaced")
# What the client cached of it (its delegation, recalled for the PUT) gives way within 2 s, as an SMB lease does.
for _ in range(20):
    seen = by_handle(he)
    if seen != "read written over NFS":
        break
    time.sleep(0.1)
said("e.after", seen)
# w.txt written over NFS while S3 puts it again: the writer's handle holds, and its commit goes beside as a copy.
fw = os.open(p("w.txt"), os.O_RDWR | os.O_CREAT, 0o644)
os.pwrite(fw, b"mine first", 0); os.fsync(fw)
said("w.first", "")
wait("w.replaced")
try:
    os.pwrite(fw, b" and more", 10); os.fsync(fw); os.close(fw)
    said("w.done", "ok")
except OSError as e:
    said("w.done", "error " + errno.errorcode.get(e.errno, str(e.errno)))
said("done", "")
PY
HP=$!
for _ in $(seq 1 1200); do [ -e "$T/held" ] && break; sleep 0.1; done
check "the NFS client holds a.txt open, as S3 put it" "$(cat "$T/held" 2>/dev/null)" "the first a"
# a.txt deleted and put again over S3: another file, the same name and, without the file layer, the same id.
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'another a' "$U/fotos/a.txt"
touch "$T/replaced"
for _ in $(seq 1 600); do [ -e "$T/written" ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'replaced over S3' "$U/fotos/e.txt"
touch "$T/e.replaced"
for _ in $(seq 1 300); do [ -e "$T/w.first" ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'theirs, over S3' "$U/fotos/w.txt"
touch "$T/w.replaced"
for _ in $(seq 1 300); do [ -e "$T/done" ] && break; sleep 0.1; done
check "a descriptor of a.txt deleted and put again over S3 is stale, not the new file" "$(cat "$T/a.held" 2>/dev/null)" "error ESTALE"
check "and so is its handle" "$(cat "$T/a.handle" 2>/dev/null)" "error ESTALE"
check "while its name opens the new a.txt" "$(cat "$T/a.path" 2>/dev/null)" "another a"
check "the handle of b.txt removed and written again over NFS is stale" "$(cat "$T/b.handle" 2>/dev/null)" "error ESTALE"
check "the handle of c.txt renamed to d.txt is still that file's, with another c.txt made" \
    "$(cat "$T/c.handle" 2>/dev/null)" "read c, renamed later"
check "a descriptor of e.txt (put over S3) that wrote it over NFS reads what it wrote" \
    "$(cat "$T/e.held" 2>/dev/null)" "read written over NFS | 16"
check "and its handle still opens it" "$(cat "$T/e.handle" 2>/dev/null)" "read written over NFS"
check "an S3 PUT over e.txt, which the drive wrote, overwrites it: its handle is not stale" \
    "$(sed 's/^read .*/read/' "$T/e.after" 2>/dev/null)" "read"
# The client held a write delegation: the PUT waits for its recall (recall_writes). A PUT that changed the file first
# had the new change attribute reach the client in its DELEGRETURN's GETATTR, still delegated, and it kept its pages.
check "and reads the new bytes" "$(cat "$T/e.after" 2>/dev/null)" "read replaced over S3"
check "a client writing w.txt while S3 puts it again keeps writing it" "$(cat "$T/w.done" 2>/dev/null)" ok
wcopy=$(s3 "$ANN" "$U/fotos?list-type=2&prefix=w" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' | grep -v '^w.txt$' | head -1)
check "the S3 PUT is w.txt, and what the client wrote is beside it as a conflict copy" \
    "$(s3 "$ANN" "$U/fotos/w.txt") | $(s3 "$ANN" "$U/fotos/$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$wcopy")")" \
    "theirs, over S3 | mine first and more"
drive_done
