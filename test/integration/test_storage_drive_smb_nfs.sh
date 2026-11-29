#!/usr/bin/env bash
# Integration test: one share mounted by the kernel's SMB client (cache=strict, which caches a file's bytes under a
# read lease) and its NFSv4.2 client (which caches under a read delegation) at once, over a drive of four shards, and
# each one's write read by the other within 2 s: the write breaks the other's cache -- a SMB write recalls the NFS
# delegation, an NFS write breaks the SMB lease -- so the reader asks again instead of reading what it holds. Each
# writer syncs, so what is checked is the break, not when a client's own cache sends its writes; and each case has a
# file of its own, so its reader's cache is granted afresh.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a SMB write, in place or an overwrite, that recalls no NFS delegation: no DELEGRETURN from the NFS client, and
#     it reads the bytes it cached
#   * an NFS write, in place or an overwrite, that breaks no SMB lease: the SMB mount reads the bytes it cached
#   * a lease not granted to the SMB mount, so the checks after it prove nothing (its open_files says)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, SMB and NFS kernel mounts of one share, each reading the other's writes ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbnfs
MS=""; MN=""; HN=""
cleanup() {
    [ -n "$HN" ] && sudo -n kill "$HN" 2>/dev/null
    for m in "$MS" "$MN"; do [ -n "$m" ] && { sudo -n umount -f -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }; done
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
SHARES
drive_start smbnfs --shards 4 --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
# One file a case, so each begins with the reader's cache granted afresh: a lease broken to none is not given back
# while the other client holds the file open (an upgrade is had whole), and a reader without one keeps attributes.
for i in $(seq 1 8); do s3 "$ANN" -o /dev/null -X PUT --data-binary "to_nfs holds this" "$U/fotos/s3made$i.txt"; done
for f in to_nfs to_nfs2 to_smb to_smb2; do
    s3 "$ANN" -o /dev/null -X PUT --data-binary "${f%2} holds this" "$U/fotos/$f.txt"
done

MS=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
# actimeo=30: the SMB mount keeps attributes 30 s, so nothing but a break has it read again within the 2 s a check
# waits.
if ! sudo -n mount -t cifs "//127.0.0.1/fotos" "$MS" \
        -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),actimeo=30" >"$T/mount.out" 2>&1; then
    grep -qi 'no such device\|unknown filesystem' "$T/mount.out" && { echo "  SKIP: the kernel has no cifs"; exit 0; }
    echo "  FAIL [mount cifs]: $(cat "$T/mount.out")"; rmdir "$MS"; MS=""; exit 1
fi
MN=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
# No actimeo=0: a client with a delegation trusts its cache, and one without keeps attributes for a while too; either
# way only a recall or the change attribute sends it to the server again.
if ! sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MN" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=50" >"$T/mount.out" 2>&1; then
    echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; rmdir "$MN"; MN=""; exit 1
fi
delegreturns() {
    awk -v m="$MN" '$0 ~ ("mounted on " m " ") {f = 1; next} f && /^device / {f = 0} f && $1 == "DELEGRETURN:" {n = $2} END {print n + 0}' \
        /proc/self/mountstats
}
# `fresh FILE WANT`: what FILE reads, once it reads WANT or after 2 s.
fresh() { local _; for _ in $(seq 1 20); do [ "$(cat "$1" 2>/dev/null)" = "$2" ] && break; sleep 0.1; done; cat "$1" 2>/dev/null; }

# SMB writes, NFS reads: the NFS client holds the file open to read, under a read delegation. The SMB writer syncs
# (conv=fsync, a SMB FLUSH), so what it wrote is committed when the NFS client asks the file's attributes again.
nfs_holds() {   # file
    sudo -n bash -c "exec 3<'$MN/$1'; cat <&3 >/dev/null; sleep 30" &
    HN=$!
    sleep 1
}
nfs_lets_go() { sudo -n kill "$HN" 2>/dev/null; wait "$HN" 2>/dev/null; HN=""; }
nfs_holds to_nfs.txt
check "the NFS mount reads the file" "$(cat "$MN/to_nfs.txt")" "to_nfs holds this"
before=$(delegreturns)
printf 'SMB' | dd of="$MS/to_nfs.txt" conv=notrunc,fsync status=none
check "a SMB write in place is what the NFS mount reads next" "$(fresh "$MN/to_nfs.txt" 'SMBnfs holds this')" "SMBnfs holds this"
check "the NFS client gave its delegation back (DELEGRETURN)" \
    "$([ "$(delegreturns)" -gt "$before" ] && echo returned || echo "not returned ($before, $(delegreturns))")" returned
nfs_lets_go
nfs_holds to_nfs2.txt
check "the NFS mount reads the second file" "$(cat "$MN/to_nfs2.txt")" "to_nfs holds this"
printf 'an overwrite from SMB' | dd of="$MS/to_nfs2.txt" conv=fsync status=none
check "and a SMB overwrite of it is what the NFS mount reads next" "$(fresh "$MN/to_nfs2.txt" 'an overwrite from SMB')" \
    "an overwrite from SMB"
nfs_lets_go

# Fresh SMB and NFS mounts each round, so the two land on whichever shards they do: an SMB write in place is what the
# NFS mount reads next, every time. The write recalls the NFS client's read delegation; the client's next OPEN came a
# few ms later and was given a new one, under which it read the pages it cached before the write on, for good (no
# READ, no GETATTR on the wire; 2 of 8 rounds before, 10 of 25 in a longer run; knfsd, which gives no delegation of a
# file for a while after a recall of it, 12 of 12 fresh).
CIFSOPT="port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),actimeo=30"
stale=0
for i in $(seq 1 8); do
    sudo -n umount "$MS" && sudo -n mount -t cifs "//127.0.0.1/fotos" "$MS" -o "$CIFSOPT" || { stale=$((stale + 100)); break; }
    sudo -n umount "$MN" && sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MN" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=50" \
        || { stale=$((stale + 100)); break; }
    nfs_holds "s3made$i.txt"
    cat "$MN/s3made$i.txt" > /dev/null
    printf 'SMB' | dd of="$MS/s3made$i.txt" conv=notrunc,fsync status=none
    [ "$(fresh "$MN/s3made$i.txt" 'SMBnfs holds this')" = "SMBnfs holds this" ] || stale=$((stale + 1))
    nfs_lets_go
done
check "a SMB write in place of a file S3 made is what the NFS mount reads next, on any shards (8 rounds)" "$stale" 0

# NFS writes, SMB reads: the SMB mount holds the file open under its read lease.
smb_holds() {   # file
    exec 7< "$MS/$1"
    check "the SMB mount reads $1" "$(cat "$MS/$1")" "${1%%[2.]*} holds this"
    held=$(sudo -n cat /proc/fs/cifs/open_files 2>/dev/null | awk -v f="$1" '$8 == f && $9 ~ /R/ {n++} END {print n+0}')
    check "and the kernel holds $1 open, under the read lease it was granted" "$([ "$held" -ge 1 ] && echo yes)" yes
}
smb_holds to_smb.txt
printf 'NFS' | sudo -n dd of="$MN/to_smb.txt" conv=notrunc,fsync status=none
check "an NFS write in place is what the SMB mount reads next" "$(fresh "$MS/to_smb.txt" 'NFSsmb holds this')" "NFSsmb holds this"
exec 7<&-
smb_holds to_smb2.txt
# The overwrite is of the file's length: the kernel's cifs client drops the bytes it cached when its lease is broken,
# and keeps the file's size for actimeo (30 s here) all the same, so a longer one would be read cut at the old length.
printf 'NFS overwrote all' | sudo -n dd of="$MN/to_smb2.txt" conv=fsync status=none
check "and an NFS overwrite is what the SMB mount reads next" "$(fresh "$MS/to_smb2.txt" 'NFS overwrote all')" \
    "NFS overwrote all"
exec 7<&-

drive_done
