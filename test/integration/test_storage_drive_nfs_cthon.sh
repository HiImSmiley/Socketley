#!/usr/bin/env bash
# Integration test: the Connectathon NFS suite (cthon04, linux-nfs.org) over a share the kernel mounts with NFSv4.2:
# its basic, general and lock tests, functional mode, one pass each. cthon04 is never copied into this tree: CTHON
# names a checkout whose basic, general and lock directories are built (`make -C basic` and so on). Skipped without
# one, without mount.nfs4, and when sudo -n asks for a password.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * basic: create/remove of files and directories, lookups across a tree, getattr/setattr, read/write, readdir,
#     rename, symlink calls, statfs -- each test1..test9 answering as a POSIX file system on NFS does. A share has
#     no hard links (an object has one key; LINK answers NFS4ERR_NOTSUPP, the kernel's errno 524), so HARDLINKS=n,
#     cthon04's own switch (basic/runtests compares "$HARDLINKS"o with no), has test7a rename where test7 links
#   * general: a small C program built, run and its output compared; nroff over a file; large files; stat of many
#     -- a build tree and its tools on the share
#   * lock: fcntl byte-range locks through NFSv4 LOCK/LOCKT/LOCKU -- conflicts between the parent and its child,
#     ranges, upgrades and downgrades, unlock of a part, locks to the file's end and past 2 GiB
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: cthon04 basic, general and lock over an NFSv4.2 mount ==="
CTHON="${CTHON:-$HOME/socketley-perf/share/cthon04}"
[ -x "$CTHON/basic/test1" ] && [ -x "$CTHON/lock/tlocklfs" ] || { echo "  SKIP: no built cthon04 at $CTHON (CTHON)"; exit 0; }
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfscthon
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1924))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfscthon --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d /tmp/socketley-cthon-XXXXXX)
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=100,actimeo=0" \
    >"$T/mount.out" 2>&1 || { check "the share mounts with vers=4.2" "$(cat "$T/mount.out")" ""; rmdir "$MNT"; MNT=""; drive_done; exit 1; }

# One part: cthon04's own runtests with -f (functional), its output kept; 0 and its "completed" line are a pass.
part() {   # flag dir
    local flag=$1 dir=$2 rc
    ( cd "$CTHON" && HARDLINKS=n NFSTESTDIR="$MNT/$dir" timeout 1800 ./runtests "$flag" -f "$MNT/$dir" ) >"$T/cthon-$dir.log" 2>&1
    rc=$?
    [ -n "${CTHON_OUT:-}" ] && mkdir -p "$CTHON_OUT" && cp "$T/cthon-$dir.log" "$CTHON_OUT/"
    local done_line; done_line=$(grep -c "All tests completed" "$T/cthon-$dir.log")
    local why; why=$(grep -iE 'fail|error|cannot|can.t|unexpected' "$T/cthon-$dir.log" | grep -v ' 0/[0-9]* fail' | head -5 | tr '\n' ' ')
    check "cthon04 $dir tests" "rc=$rc completed=$([ "$done_line" -gt 0 ] && echo yes || echo no) $why" "rc=0 completed=yes "
    # A WARNING is cthon04's own verdict short of a failure (lock 13.1: an mmap of a locked file, which Linux's NFS
    # client allows whatever the server): shown, not counted.
    grep -i 'WARNING!' "$T/cthon-$dir.log" | head -3 | sed "s/^/  ($dir) /"
}
part -b basic
part -g general
part -l lock

drive_done
