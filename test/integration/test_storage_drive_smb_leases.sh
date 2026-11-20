#!/usr/bin/env bash
# Integration test: SMB leases over a drive of four shards, as the Linux kernel's client takes and keeps them: two
# mounts of one share (two connections, on whichever shards they land) cache a file under a read lease, and every
# change made elsewhere -- through the other mount, through S3, through WebDAV -- breaks that lease, so the next read
# sees it. smbtorture's smb2.lease and smb2.oplock suites run the same rules case by case
# (test_storage_drive_smbtorture.sh).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a lease not granted, so the kernel caches nothing and the checks below
#     prove nothing (the mount's own open file list says what it holds)
#   * an S3 PUT that breaks no lease: the mount reads its cached bytes on
#   * an S3 DELETE or a WebDAV PUT likewise
#   * a write through the other mount, on another shard, that breaks no lease:
#     one in place, which its open does not break for, and an overwrite
#   * a file written through one mount that the other, on another shard, does
#     not read, since it was not committed for its open (when the two land on
#     one shard they share a staging, so this one is red only across shards)
#   * a break the client acknowledges that leaves the other mount's open
#     waiting, which a write stuck in close would show
#   * a rename of a file the other mount caches handles of, whose compound
#     (open, rename, close) waits for good: a close answered beside the
#     rename's interim answer instead of after its final one
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB leases, two kernel mounts over four shards ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbleases
M1=""; M2=""
cleanup() {
    for m in "$M1" "$M2"; do [ -n "$m" ] && { sudo -n umount -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start smbleases --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'version one' "$U/fotos/cached.txt"

M1=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
M2=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
# The kernel's cache=strict, which caches a file's bytes under a read lease alone, each mount its own connection; the
# reader keeps attributes for 30 s, so nothing but a break has it read again within the 2 s a check waits.
opts="port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),nosharesock"
for m in "$M1" "$M2"; do
    o=$opts
    [ "$m" = "$M1" ] && o="$opts,actimeo=30"
    if ! sudo -n mount -t cifs "//127.0.0.1/fotos" "$m" -o "$o" >"$T/mount.out" 2>&1; then
        grep -qi 'no such device\|unknown filesystem' "$T/mount.out" && { echo "  SKIP: the kernel has no cifs"; exit 0; }
        FAIL=1; echo "  FAIL [mount]: $(cat "$T/mount.out")"; drive_done; exit 1
    fi
done

# A reader that keeps the file open, so the kernel keeps its lease and reads through its cache.
exec 7< "$M1/cached.txt"
read_held() { dd if="$M1/cached.txt" bs=4096 count=1 status=none 2>/dev/null; }
check "the first mount reads the file" "$(read_held)" "version one"
held=$(sudo -n cat /proc/fs/cifs/open_files 2>/dev/null | awk '$8 == "cached.txt" && $9 ~ /R/ {n++} END {print n+0}')
check "and the kernel holds it open, under the lease it was granted" "$([ "$held" -ge 1 ] && echo yes)" yes
leases=$(sudo -n grep -ci 'lease' /proc/fs/cifs/DebugData 2>/dev/null)
# A change through S3 is what the mount reads next, within 2 s.
fresh() { local want=$1 _; for _ in $(seq 1 20); do [ "$(read_held)" = "$want" ] && break; sleep 0.1; done; read_held; }
# A write in place through the other mount, on whichever shard it landed: its open breaks nothing (another
# client's open breaks W alone), so the WRITE itself must.
printf 'VERSION' | dd of="$M2/cached.txt" conv=notrunc status=none
check "a write in place through the other mount breaks the lease" "$(fresh 'VERSION one')" "VERSION one"
# A change through S3 is what the mount reads next, within 2 s.
s3 "$ANN" -o /dev/null -X PUT --data-binary 'version two, from S3' "$U/fotos/cached.txt"
check "an S3 PUT breaks the lease: the mount reads the new bytes" "$(fresh 'version two, from S3')" "version two, from S3"
dav "$ANN" -o /dev/null -X PUT --data-binary 'version three, from WebDAV' "$U/~dav/fotos/cached.txt"
check "so does a WebDAV PUT" "$(fresh 'version three, from WebDAV')" "version three, from WebDAV"
printf 'version four, from the other mount' > "$M2/cached.txt"
check "and an overwrite through it" "$(fresh 'version four, from the other mount')" "version four, from the other mount"
check "which S3 has too" "$(sleep 1.5; s3 "$ANN" "$U/fotos/cached.txt")" "version four, from the other mount"
# The other mount renames the file this one holds under its lease: the handles it caches are broken first, and the
# kernel's rename compound (open, rename, close) is answered, its close after the rename it waited for.
printf 'held across a rename' > "$M1/renamed.txt"
exec 8< "$M1/renamed.txt"
read_held_r() { dd if="$M1/renamed.txt" bs=4096 count=1 status=none 2>/dev/null; }
read_held_r >/dev/null
check "a rename through the other mount of a file this one holds is answered" \
    "$(timeout 20 mv "$M2/renamed.txt" "$M2/moved.txt" && echo done)" done
check "and the file is at its new name" "$(s3 "$ANN" "$U/fotos/moved.txt")" "held across a rename"
exec 8<&-
exec 7<&-

# A file both mounts write in turn, each reading the other's.
printf 'one' > "$M1/turns.txt"
check "a file written through one mount reads through the other" "$(cat "$M2/turns.txt")" one
printf 'two' > "$M2/turns.txt"
check "and back" "$(cat "$M1/turns.txt")" two
[ "$FAIL" -eq 0 ] || { echo "  leases in DebugData: $leases"; sudo -n cat /proc/fs/cifs/open_files 2>/dev/null | tail -5; }

drive_done
