#!/usr/bin/env bash
# Integration test: stable writes over NFS (the kernel's client, O_DIRECT: every 1 MiB WRITE is FILE_SYNC, so each is
# a commit of the file) -- 40 MiB written in order arrive byte for byte, and the storage's processes read each byte
# once for its digest: the last part of the file, which every commit hashes, is read on from where the commit before
# stopped and not again whole from its start.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a stable write that loses or reorders bytes across its commits
#   * the short last part hashed whole at every commit: for 1 MiB writes about four times the file read back (a part
#     is 8 MiB), with smaller ones more
#   * a part's kept digests used after a write fell inside them (the second file's bytes, its ETag, would be wrong)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive, stable writes read back no more than once ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfsstable
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1933))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfsstable --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=100,retrans=2,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; rmdir "$MNT"; MNT=""; exit 1; }

# What the processes of this daemon read, summed (the hash threads' preads among it).
rchar() {
    local d p s=0 r
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        { tr '\0' '\n' <"$d/environ"; } 2>/dev/null | grep -qx "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" || continue
        r=$(sudo -n awk '$1 == "rchar:" {print $2}' "$d/io" 2>/dev/null) && s=$((s + ${r:-0}))
    done
    echo "$s"
}
MB=40
head -c $((MB << 20)) /dev/urandom > "$T/w.bin"
before=$(rchar)
dd if="$T/w.bin" of="$MNT/w.bin" bs=1M oflag=direct status=none
after=$(rchar)
check "40 MiB of stable 1 MiB writes arrive byte for byte" "$(s3 "$ANN" "$U/fotos/w.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/w.bin")"
check "with the drive's ETag of its 8 MiB parts" "$(s3 "$ANN" -I "$U/fotos/w.bin" | tr -d '\r"' | awk -F': ' 'tolower($1) == "etag" {print $2}')" \
    "$(drive_etag "$T/w.bin")"
read_x=$(awk -v r="$((after - before))" -v w="$((MB << 20))" 'BEGIN {printf "%.1f", r / w}')
# Each commit reads the new bytes for their digests, then twice for the journal it writes them through (journal,
# file): about 4 bytes a byte. The last part hashed again whole at every commit made it 7 and more.
check "the storage read back under 5.5 bytes a byte written (read ${read_x}x)" \
    "$(awk -v x="$read_x" 'BEGIN {print (x < 5.5) ? "yes" : "no"}')" yes

# Writes in place inside what a commit kept the digests of: the digests are of the bytes as they are now.
head -c $((3 << 20)) /dev/urandom > "$T/p.bin"
dd if="$T/p.bin" of="$MNT/p.bin" bs=1M oflag=direct status=none
head -c 4096 /dev/urandom > "$T/patch"
dd if="$T/patch" of="$MNT/p.bin" bs=4096 seek=$(((1 << 20) / 4096 + 3)) conv=notrunc oflag=direct status=none
dd if="$T/patch" of="$T/p.bin" bs=4096 seek=$(((1 << 20) / 4096 + 3)) conv=notrunc status=none
head -c 1000 /dev/urandom >> "$T/p.bin"; tail -c 1000 "$T/p.bin" > "$T/tail"
dd if="$T/tail" of="$MNT/p.bin" bs=1000 seek=$((3 << 20)) oflag=seek_bytes,sync conv=notrunc status=none
check "a write inside the hashed start, then one at the end: the bytes" "$(s3 "$ANN" "$U/fotos/p.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/p.bin")"
check "and the ETag" "$(s3 "$ANN" -I "$U/fotos/p.bin" | tr -d '\r"' | awk -F': ' 'tolower($1) == "etag" {print $2}')" \
    "$(drive_etag "$T/p.bin")"
drive_done
