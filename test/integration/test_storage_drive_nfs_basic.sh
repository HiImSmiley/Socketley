#!/usr/bin/env bash
# Integration test: a share mounted by the Linux kernel's NFS client (mount -t nfs4, 4.1 and 4.2), used as a folder
# is, the files the same ones S3 and SMB see.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a mount the kernel's client cannot make: no pseudo root with the share, a session it cannot open
#   * a share offered over NFS without its `from` and `squash` (any address, any AUTH_SYS uid as anyone)
#   * cp in and out that is not byte for byte, a file S3 does not see, or sees only before the client's close
#   * mv that S3 does not see under the new name, or that gives the file another inode (file id) for the client
#   * mkdir, rm, rmdir, rm -r that leave a key behind or remove one too many
#   * a symbolic link NFS cannot make or read back
#   * a byte-range lock the client cannot take, or one a second process takes beside it
#   * NFSv4.2: a user.* xattr not kept as the object's x-amz-meta-*, a punched hole not reading back as zeros, a
#     copy_file_range done by the client reading and writing every byte (COPY/CLONE not had)
#   * a file a SMB client holds without sharing writes that NFS opens for writing anyway
#   * an NFS client's read delegation a SMB open to write does not recall, so the client reads what it cached
#   * a share that ignores case (the default, fa_case_insensitive) that does not find a name in another case as SMB
#     does, or whose write to it makes a second key beside the file
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive, mounted by the kernel ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfsmnt
MNT=""
MNT2=""
cleanup() {
    for m in "$MNT" "$MNT2"; do
        [ -n "$m" ] && { sudo -n umount -f -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }
    done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1933))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA

[elsewhere]
bucket    = fotos
protocols = nfs
from      = 10.99.0.0/24
squash    = $KA

[smbonly]
bucket = fotos
SHARES
drive_start nfsmnt --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'put over S3' "$U/fotos/early.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary '' "$U/fotos/album/"

mount_nfs() {
    local m
    m=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
    sudo -n mount -t nfs4 "127.0.0.1:/$1" "$m" -o "vers=$2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
        >"$T/mount.out" 2>&1 || { rmdir "$m"; echo "  FAIL [mount $1 vers=$2]: $(cat "$T/mount.out")" >&2; return 1; }
    echo "$m"
}
MNT=$(mount_nfs fotos 4.2) || exit 1
# The pseudo root lists the shares this address is offered: fotos, not elsewhere (another `from`) nor smbonly.
ROOT=$(mount_nfs "" 4.2) && MNT2=$ROOT
check "the pseudo root offers the share whose from holds this address, and only it" "$(ls "$ROOT" | tr '\n' ' ')" "fotos "
sudo -n umount "$ROOT"; rmdir "$ROOT"; MNT2=""
check "a file put over S3 is read through the mount" "$(cat "$MNT/early.txt")" "put over S3"
check "a folder marker is a folder" "$([ -d "$MNT/album" ] && echo dir)" dir

# The server shows the caller's AUTH_SYS uid as each file's owner; root writes, the share's squash user is who.
head -c $((3 << 20)) /dev/urandom > "$T/big.bin"
sudo -n cp "$T/big.bin" "$MNT/big.bin"
check "cp in is byte for byte over S3 once the client closed it" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
check "and read back through the mount" "$(sha "$MNT/big.bin")" "$(sha "$T/big.bin")"
ino=$(stat -c %i "$MNT/big.bin")
sudo -n mv "$MNT/big.bin" "$MNT/album/moved.bin"
check "mv: S3 sees the new name" "$(s3 "$ANN" "$U/fotos/album/moved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
check "mv: and not the old one" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/big.bin")" 404
check "mv keeps the file's inode (its file id)" "$(stat -c %i "$MNT/album/moved.bin")" "$ino"

sudo -n mkdir -p "$MNT/tree/a/b"
echo one | sudo -n tee "$MNT/tree/a/b/one.txt" >/dev/null
echo two | sudo -n tee "$MNT/tree/a/two.txt" >/dev/null
check "a file in a new tree is S3's" "$(s3 "$ANN" "$U/fotos/tree/a/b/one.txt")" one
sudo -n rm "$MNT/tree/a/two.txt"
check "rm removes the key" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/tree/a/two.txt")" 404
sudo -n rm -r "$MNT/tree"
check "rm -r leaves no key of the tree" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=tree/" | grep -c '<Key>')" 0
check "and the rest is there" "$(cat "$MNT/early.txt")" "put over S3"

sudo -n chmod 0640 "$MNT/early.txt"
check "chmod 0640 is kept (SETATTR mode)" "$(stat -c %a "$MNT/early.txt")" 640
sudo -n chmod 0644 "$MNT/early.txt"
sudo -n ln -s early.txt "$MNT/link.txt"
check "a symbolic link reads back its target" "$(readlink "$MNT/link.txt")" "early.txt"
check "and is followed by the client" "$(cat "$MNT/link.txt")" "put over S3"
sudo -n rm "$MNT/link.txt"

# Two processes: the second cannot take the lock the first holds.
echo lockme | sudo -n tee "$MNT/lock.txt" >/dev/null
# The first says it holds the lock (a marker beside the mount) and holds it 3 s more: a fixed wait read "taken" when
# its OPEN and LOCK took longer than the wait on a loaded box.
rm -f "$T/locked"
sudo -n flock -x "$MNT/lock.txt" sh -c "touch '$T/locked'; sleep 3" &
LP=$!
for _ in $(seq 1 100); do [ -e "$T/locked" ] && break; sleep 0.1; done
got=$(sudo -n flock -x -n "$MNT/lock.txt" echo taken 2>/dev/null || echo refused)
check "a lock one process holds is refused to another" "$got" refused
wait "$LP"
check "and taken once it is let go" "$(sudo -n flock -x -n "$MNT/lock.txt" echo taken 2>/dev/null)" taken

if command -v setfattr >/dev/null 2>&1; then
    sudo -n setfattr -n user.colour -v blue "$MNT/early.txt"
    check "a user xattr reads back" "$(getfattr --only-values -n user.colour "$MNT/early.txt" 2>/dev/null)" blue
    check "and is the object's x-amz-meta-*" "$(s3 "$ANN" -I "$U/fotos/early.txt" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-meta-colour" {print $2}')" blue
    sudo -n setfattr -x user.colour "$MNT/early.txt"
    check "and is removed" "$(getfattr -d "$MNT/early.txt" 2>/dev/null | grep -c colour)" 0
fi

head -c $((1 << 20)) /dev/urandom > "$T/hole.bin"
sudo -n cp "$T/hole.bin" "$MNT/hole.bin"
sudo -n fallocate -p -o 65536 -l 131072 "$MNT/hole.bin"
python3 - "$T/hole.bin" > "$T/hole.want" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[65536:65536 + 131072] = bytes(131072)
sys.stdout.buffer.write(b)
PY
check "a punched hole reads as zeros, the size kept" "$(sha "$MNT/hole.bin") $(stat -c %s "$MNT/hole.bin")" "$(sha "$T/hole.want") $((1 << 20))"
sudo -n sync
for _ in $(seq 1 30); do [ "$(s3 "$ANN" "$U/fotos/hole.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/hole.want")" ] && break; sleep 0.2; done
check "and so over S3" "$(s3 "$ANN" "$U/fotos/hole.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/hole.want")"

# A copy within the server: copy_file_range sends COPY (or CLONE), and the bytes stay in the server.
head -c $((8 << 20)) /dev/urandom > "$T/src.bin"
sudo -n cp "$T/src.bin" "$MNT/src.bin"
if command -v tcpdump >/dev/null 2>&1; then
    sudo -n tcpdump -i lo -nn -U -s 96 -w "$T/copy.pcap" "tcp port $PN" >/dev/null 2>&1 &
    TD=$!
    sleep 1
fi
sudo -n python3 - "$MNT/src.bin" "$MNT/copy.bin" <<'PY'
import os, sys
s = os.open(sys.argv[1], os.O_RDONLY)
d = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
left = os.fstat(s).st_size
while left:
    n = os.copy_file_range(s, d, left)
    if n <= 0:
        break
    left -= n
os.close(s); os.close(d)
PY
if [ -n "${TD:-}" ]; then
    sleep 0.5
    sudo -n kill -INT "$TD"; wait "$TD" 2>/dev/null
    wire=$(sudo -n tcpdump -nn -r "$T/copy.pcap" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "length") n += $(i + 1)} END {print n + 0}')
    echo "  bytes on the wire for an 8 MiB copy: $wire"
    check "an 8 MiB copy_file_range crosses the wire as requests, under 1 MiB" "$([ "$wire" -lt 1048576 ] && echo yes || echo "no ($wire)")" yes
fi
check "the copy is the source byte for byte" "$(sha "$MNT/copy.bin")" "$(sha "$T/src.bin")"

# A SMB client holding a file without sharing writes: NFS cannot open it for writing.
PY=$(drive_python)
if [ -n "$PY" ]; then
    "$PY" - "$PS" "$KA" "$SA" <<'PY' &
import sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "early.txt")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ, FileAttributes.FILE_ATTRIBUTE_NORMAL,
         ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
print("held", flush=True)
time.sleep(4)
o.close()
PY
    HP=$!
    sleep 2
    out=$(echo more | sudo -n tee -a "$MNT/early.txt" 2>&1 >/dev/null)
    check "a file a SMB client holds without sharing writes is not opened for writing over NFS" \
        "$([ -n "$out" ] && echo refused || echo written)" refused
    wait "$HP"
fi

# An NFS client holding a file open to read has a read delegation of it, which a SMB client's open to write recalls:
# the NFS client returns it (a DELEGRETURN in its mountstats) and reads what SMB wrote, not what it cached.
if [ -n "$PY" ]; then
    s3 "$ANN" -o /dev/null -X PUT --data-binary 'before' "$U/fotos/deleg.txt"
    delegreturns() {
        awk -v m="$MNT" '$0 ~ ("mounted on " m " ") {f = 1; next} f && /^device / {f = 0} f && $1 == "DELEGRETURN:" {n = $2} END {print n + 0}' \
            /proc/self/mountstats
    }
    sudo -n bash -c "exec 3<'$MNT/deleg.txt'; cat <&3 >/dev/null; sleep 8" &
    HN=$!
    sleep 1
    before=$(delegreturns)
    "$PY" - "$PS" "$KA" "$SA" <<'PY'
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "deleg.txt")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE,
         FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"after smb!", 0)
o.close()
PY
    for _ in $(seq 1 50); do [ "$(delegreturns)" -gt "$before" ] && break; sleep 0.1; done
    check "a SMB open to write recalls an NFS client's read delegation (DELEGRETURN)" \
        "$([ "$(delegreturns)" -gt "$before" ] && echo returned || echo "not returned ($before, $(delegreturns))")" returned
    check "and the NFS client reads what SMB wrote" "$(cat "$MNT/deleg.txt" 2>&1)" "after smb!"
    sudo -n kill "$HN" 2>/dev/null; wait "$HN" 2>/dev/null
fi

# NFSv4.1 mounts and reads the same files.
sudo -n umount "$MNT"; rmdir "$MNT"
MNT=$(mount_nfs fotos 4.1) || exit 1
check "a 4.1 mount reads what 4.2 wrote" "$(sha "$MNT/copy.bin")" "$(sha "$T/src.bin")"

# A share that ignores case finds a name in another case, as SMB's CREATE does (LOOKUP and OPEN).
s3 "$ANN" -o /dev/null -X PUT --data-binary 'read me' "$U/fotos/Readme.TXT"
check "a name in another case finds the file over NFS" "$(cat "$MNT/readme.txt" 2>/dev/null)" "read me"
echo written | sudo -n tee "$MNT/README.txt" >/dev/null 2>&1
check "and a write through it is the file's, no second key" \
    "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=" | grep -oiE '<Key>readme\.txt</Key>' | wc -l) $(s3 "$ANN" "$U/fotos/Readme.TXT")" "1 written"
drive_done
