#!/usr/bin/env bash
# Integration test: a share's case by default, over the kernel's NFS client. A share only NFS offers takes names as
# written: a kernel tree's ipt_ECN.h and ipt_ecn.h are two files side by side. A share SMB offers too stays
# insensitive: the second of them is "File exists", as SMB's clients expect.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an NFS-only share that ignores case by default (tar of a kernel tree: "File exists")
#   * both files there, but one read as the other (the names folded on the way to the key)
#   * a share SMB offers that turned sensitive because NFS is beside it (two names an SMB client cannot tell apart)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive, a share's case by default ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfscase
M1=""; M2=""
cleanup() {
    for m in "$M1" "$M2"; do [ -n "$m" ] && { sudo -n umount -f -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1935))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[linux]
bucket    = linux
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA

[mixed]
bucket    = mixed
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfscase --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/linux"
s3 "$ANN" -o /dev/null -X PUT "$U/mixed"
M1=$(mktemp -d /tmp/socketley-nfs-XXXXXX); M2=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
for pair in "linux $M1" "mixed $M2"; do
    set -- $pair
    sudo -n mount -t nfs4 "127.0.0.1:/$1" "$2" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=100,retrans=2,actimeo=0" \
        >"$T/mount.out" 2>&1 || { echo "  FAIL [mount $1]: $(cat "$T/mount.out")"; exit 1; }
done

mk() { python3 -c 'import errno, os, sys
try:
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644); os.write(fd, sys.argv[2].encode() + b"\n"); os.close(fd); print("made")
except OSError as e:
    print(errno.errorcode.get(e.errno, e.errno))' "$1" "$2"; }

mk "$M1/ipt_ECN.h" upper >/dev/null
check "an NFS-only share makes ipt_ecn.h beside ipt_ECN.h (O_EXCL, as tar makes a file)" "$(mk "$M1/ipt_ecn.h" lower)" made
check "both are listed" "$(ls "$M1" | LC_ALL=C sort | tr '\n' ' ')" "ipt_ECN.h ipt_ecn.h "
check "each reads as its own" "$(cat "$M1/ipt_ECN.h") $(cat "$M1/ipt_ecn.h")" "upper lower"

mk "$M2/ipt_ECN.h" upper >/dev/null
check "a share SMB offers too refuses the second name: File exists" "$(mk "$M2/ipt_ecn.h" lower)" EEXIST
check "and keeps the first as it was" "$(ls "$M2" | tr '\n' ' ')$(cat "$M2/ipt_ECN.h")" "ipt_ECN.h upper"
drive_done
