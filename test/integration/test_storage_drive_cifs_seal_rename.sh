#!/usr/bin/env bash
# Integration test: a folder renamed right after a file in it was written, on a Linux cifs mount with seal (xfstests
# generic/023's tree/none: mkdir src, echo foo > src/bar, renameat2 src dst). cifs keeps the written file's handle open
# a while (deferred close) with a lease the folder's rename breaks, so the rename's compound (CREATE, SET_INFO, CLOSE)
# goes asynchronous at its SET_INFO. The rename is done and its program returns, and the mount goes on answering.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the CREATE's answer and the SET_INFO's interim PENDING sealed in one frame: cifs.ko, opening a sealed frame,
#     drops all of its answers when one is an interim, and waits for the CREATE's for good (the mv never returns)
#   * the rename not made, or the old name left
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a folder renamed right after a file in it was written, over a sealed cifs mount ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate cifsseal
M=""
cleanup() {
    [ -n "$M" ] && { sudo -n umount -f -l "$M" 2>/dev/null; rmdir "$M" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start cifsseal
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
M=$(mktemp -d "$T/mnt-XXXXXX")
sudo -n mount -t cifs //127.0.0.1/fotos "$M" -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,seal" ||
    { echo "  FAIL [mount with seal]"; exit 1; }
ok=0
for i in 1 2 3 4 5; do
    sudo -n mkdir "$M/src$i" && sudo -n sh -c "echo round$i > '$M/src$i/bar'" &&
        sudo -n timeout -k 1 10 mv "$M/src$i" "$M/dst$i" && ok=$((ok + 1))
done
check "five folders renamed right after a file in each was written: each rename returns" "$ok" 5
check "the renamed folder's file holds what was written" "$(s3 "$ANN" "$U/fotos/dst5/bar")" round5
check "and the old name is gone" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/src5/bar")" 404
check "the mount goes on answering" "$(sudo -n timeout -k 1 10 ls "$M" | wc -l)" 5
drive_done
