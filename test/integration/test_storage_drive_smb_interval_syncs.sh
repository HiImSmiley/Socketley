#!/usr/bin/env bash
# Integration test: under --fsync interval an SMB client's files -- written, renamed, removed -- leave their syncs to
# the store's round of --fsync-interval, as the mode says, and open no group sync of their own: one syncfs 5 ms after
# each change made a btrfs commit of the whole filesystem per file and 60 % of the worker's CPU in an untar over SMB.
# The files read back whole, and the rounds go on.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a change under interval that still opens the 5 ms group sync (names_syncs or names_unsynced moving)
#   * the interval's own rounds stopped (syncfs_rounds not moving)
#   * a file written over SMB not read back whole, a renamed one not under its new name, a removed one still there
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive under --fsync interval, no group sync per change ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbinterval
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbiv --shards 1 --fsync interval
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
stat_of() { "$BIN" stats smbiv 2>/dev/null | sed -n "s/^$1://p" | awk '{s += $1} END {print s + 0}'; }

mkdir -p "$T/src"
for i in $(seq -w 1 30); do head -c 4096 /dev/urandom > "$T/src/f$i.bin"; done
g0=$(stat_of names_syncs); u0=$(stat_of names_unsynced); r0=$(stat_of syncfs_rounds)
smb "$ANN" fotos SMB3_11 "mkdir m; cd m; lcd $T/src; prompt; mput *; rename f01.bin moved.bin; del f02.bin" >/dev/null
sleep 1.5
check "thirty files written, one renamed, one removed: no group sync opened" "$(( $(stat_of names_syncs) - g0 ))" 0
check "and none left its syncs to one" "$(( $(stat_of names_unsynced) - u0 ))" 0
check "the interval's own rounds go on" "$(( $(stat_of syncfs_rounds) > r0 ? 1 : 0 ))" 1
check "a written file reads back whole" "$(s3 "$ANN" "$U/fotos/m/f17.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src/f17.bin")"
check "the renamed one is under its new name" "$(s3 "$ANN" "$U/fotos/m/moved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src/f01.bin")"
check "the removed one is gone" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/m/f02.bin")" 404

drive_done
