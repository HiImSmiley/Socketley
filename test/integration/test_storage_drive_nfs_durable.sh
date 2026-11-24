#!/usr/bin/env bash
# Integration test: an NFS COMMIT makes bytes durable without a version (a durable journal, one sync, no digest), and
# every other reader of the key reads them all the same: a file written and fsync'd over NFS and kept open is read
# over S3 (GET and HEAD) and over SMB at once with its new bytes and the drive's ETag of them -- the store makes the
# version first and serves then; the CLOSE leaves the version and no journal. Then the same once more with the power
# lost after the COMMIT, before the CLOSE -- the store on LazyFS with LAZYFS_DIR, else on a dm-flakey device that drops
# every write from the cut on (lib_power_cut.sh) -- and after the restart the answered bytes are there, under their
# ETag.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a COMMIT that still makes a version (hashes the touched part, writes it): no durable journal appended
#   * a reader served the version before the durable journal (S3 GET, HEAD, SMB): the old bytes or the old ETag
#   * a version made of the journal whose digest is not the bytes' (S3's ETag against the drive's of the bytes)
#   * a CLOSE that leaves the journal, or no version
#   * a start that loses bytes a COMMIT answered for (the durable journal not synced before the answer), or makes
#     them a version under another ETag
#
# Needs mount.nfs4 and sudo -n for the mount, smbclient; LazyFS or dm-flakey for the crash half. One shard: the store holds the
# readers of a key only where every read of it comes through it, and commits on COMMIT otherwise.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
. "$HERE/lib_power_cut.sh"
exec 2>&1

echo "=== Integration: storage NFS drive, a COMMIT made durable and read by every other protocol at once ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
LZ="${LAZYFS_DIR:-}"

daemon_isolate nfsdur
T="$SOCKETLEY_TMPD"
MNT=""; LZPID=""; PC=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    local p
    for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done
    [ -n "$LZPID" ] && { fusermount3 -uz "$T/lzmnt" 2>/dev/null; kill "$LZPID" 2>/dev/null; }
    [ -n "$PC" ] && pc_cleanup
    daemon_stop
}
trap cleanup EXIT

# With LAZYFS_DIR the store's files are on LazyFS, which drops what was not synced when told (the crash half).
if [ -n "$LZ" ] && [ -x "$LZ/build/lazyfs" ]; then
    mkdir -p "$T/lzroot" "$T/lzmnt"
    printf '[faults]\nfifo_path="%s"\nfifo_path_completed="%s"\n[cache]\napply_eviction=false\n[cache.simple]\ncustom_size="512mb"\nblocks_per_page=1\n[filesystem]\nlog_all_operations=false\nlogfile=""\n' \
        "$T/faults.fifo" "$T/faults.done" > "$T/lazyfs.toml"
    # From inside $T with the config named alone (LazyFS takes a path holding "-o" for an option).
    (cd "$T" && exec env -u SOCKETLEY_SOCKET "$LZ/build/lazyfs" "$T/lzmnt" --config-path lazyfs.toml -o modules=subdir \
        -o subdir="$T/lzroot" -f) > "$T/lazyfs.log" 2>&1 &
    LZPID=$!
    for _ in $(seq 1 100); do grep -q " $T/lzmnt fuse" /proc/mounts && [ -p "$T/faults.fifo" ] && break; sleep 0.1; done
    grep -q " $T/lzmnt fuse" /proc/mounts || { echo "  FAIL [LazyFS mounts]: $(tail -3 "$T/lazyfs.log")"; exit 1; }
    mkdir -p "$T/lzmnt/d"; ln -s "$T/lzmnt/d" "$T/d"
    export SOCKETLEY_STORAGE_APPLY_NO_LEASE=1
# Without it, on ext4 over dm-flakey, which drops every write from the cut on, and what was only in the page cache
# goes with the unmount after.
elif pc_need >/dev/null; then
    pc_make store "$T/pcmnt" || { echo "  FAIL [power-cut device]: not made"; exit 1; }
    PC=1
    mkdir -p "$T/pcmnt/d"; ln -s "$T/pcmnt/d" "$T/d"
fi

daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1934))
cat > "$T/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs, smb
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfsdur --nfs "127.0.0.1:$PN" --shares "$T/shares" --shards 1 --fsync always
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
mount_nfs() {
    MNT=$(mktemp -d "$T/nfsXXXXXX")
    sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=100,retrans=2,actimeo=0" \
        >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; rmdir "$MNT"; MNT=""; exit 1; }
}
mount_nfs
stat_sum() { "$BIN" stats nfsdur 2>&1 | awk -F: -v k="$1" '$1 == k {n += $2} END {print n + 0}'; }
# A worker publishes its stats every 250 ms (worker_proto::stats_interval_ms): a counter is waited for, up to 5 s.
stat_past() {   # stat_past KEY N: yes once KEY's sum passes N
    for _ in $(seq 1 50); do [ "$(stat_sum "$1")" -gt "$2" ] && { echo yes; return; }; sleep 0.1; done
}
etag_of() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r"' | awk -F': ' 'tolower($1) == "etag" {print $2}'; }

# Writes and an fsync (the client's COMMIT) of a file held open by a process that waits for `go` to close it.
hold_written() {   # hold_written NAME: T/NAME.want is what the file holds once the fsync is answered
    rm -f "$T/ready" "$T/go"
    python3 - "$MNT/$1" "$T/$1.want" "$T/ready" "$T/go" <<'PY' &
import os, sys, time
path, want, ready, go = sys.argv[1:5]
data = bytearray(open(want, "rb").read())
fd = os.open(path, os.O_RDWR)
for k in range(3):
    chunk = os.urandom(4096)
    at = 65536 + k * 262144
    os.pwrite(fd, chunk, at)
    data[at:at + 4096] = chunk
os.fsync(fd)
open(want, "wb").write(bytes(data))
open(ready, "w").write("ready")
while not os.path.exists(go):
    time.sleep(0.05)
os.close(fd)
PY
    HOLDER=$!
    for _ in $(seq 1 300); do [ -e "$T/ready" ] && break; sleep 0.1; done
}

# ── one: read by S3 and SMB while the NFS client holds it open ──
head -c $((1 << 20)) /dev/urandom > "$T/a.bin.want"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/a.bin.want" "$U/fotos/a.bin"
j0=$(stat_sum share_durable_journaled); h0=$(stat_sum share_durable_held)
hold_written a.bin
# The client's fsync is a COMMIT, or its small writes FILE_SYNC each: one append or more, no version.
check "the COMMIT made the bytes durable in a journal, no version" "$(stat_past share_durable_journaled "$j0")" yes
check "S3 reads the new bytes while the file is open" "$(s3 "$ANN" "$U/fotos/a.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/a.bin.want")"
check "having waited for their version" "$(stat_past share_durable_held "$h0")" yes
check "and HEAD gives the drive's ETag of them" "$(etag_of a.bin)" "$(drive_etag "$T/a.bin.want")"
smb "$ANN" fotos SMB3 "get a.bin $T/a.smb" >/dev/null
check "SMB reads them too" "$(sha "$T/a.smb")" "$(sha "$T/a.bin.want")"
touch "$T/go"; wait "$HOLDER" 2>/dev/null
check "after the CLOSE the object is them" "$(s3 "$ANN" "$U/fotos/a.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/a.bin.want")"
check "and no durable journal is left" "$(ls "$T/d/fotos/tmp" 2>/dev/null | grep -c '\.durable-')" 0

# ── two: the power lost after the COMMIT, before the CLOSE (LazyFS or dm-flakey) ──
kill_all() { local p; for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done; }
if [ -n "$LZPID$PC" ]; then
    head -c $((1 << 20)) /dev/urandom > "$T/b.bin.want"
    s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/b.bin.want" "$U/fotos/b.bin"
    hold_written b.bin
    # The power off first, so no CLOSE of the client reaches the server; then the cache of what was not synced goes.
    if [ -n "$PC" ]; then
        pc_cut store || echo "  FAIL [power cut]: the device was not cut"
        kill_all
        sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; MNT=""
        kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null
        sleep 0.3
        pc_unmount store || echo "  FAIL [power cut]: the store's file system stayed busy"
        pc_restore store || echo "  FAIL [power cut]: the device was not mounted again"
    else
        kill_all
        sleep 0.3
        echo "lazyfs::clear-cache" > "$T/faults.fifo"; timeout 10 head -n 1 "$T/faults.done" >/dev/null
        sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; MNT=""
        kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null
    fi
    daemon_start "$BIN"
    "$BIN" start nfsdur >/dev/null 2>&1
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
    check "after the power loss the bytes the COMMIT answered for are there" \
        "$(s3 "$ANN" "$U/fotos/b.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/b.bin.want")"
    check "under the drive's ETag of them" "$(etag_of b.bin)" "$(drive_etag "$T/b.bin.want")"
    check "and the journal is gone" "$(ls "$T/d/fotos/tmp" 2>/dev/null | grep -c '\.durable-')" 0
fi
drive_done
