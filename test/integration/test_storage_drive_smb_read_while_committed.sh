#!/usr/bin/env bash
# Integration test: a file read while its writer's commit lands is read whole and right. 64 fio jobs write a 16 MiB
# file each over 16 kernel cifs mounts (one connection each) with no fsync, then 64 jobs read and verify them at once,
# four rounds: every read is answered, every block's crc32c matches. Before the fix a read open saw the newer version
# land, pinned it and closed the old descriptor under the reads still queued on it, which the loop's close cancelled:
# the client got ACCESS_DENIED (an I/O error mapped to it) part-way through a file.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a pinned descriptor closed with reads in flight: fio "Permission denied"
#     io_u errors in 2 of 4 rounds (9 and 30 on ffd4aaacf), red before the fix
#   * a descriptor closed and its number reused: blocks that fail fio's crc32c
#     verify (the header names the wrong offset or the data is another file's)
#   * the reads refused outright, or not run: no read reported at all
#
# Needs root to mount (sudo -n), cifs-utils and fio; SKIP without them.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, files read while their writers' commits land ==="
command -v fio >/dev/null 2>&1 || { echo "  SKIP: fio is not installed"; exit 0; }
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs sudo -n"; exit 0; }
daemon_isolate smbreadcommit
MNTS=()
cleanup() { for m in "${MNTS[@]}"; do sudo -n umount -l "$m" 2>/dev/null; done; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
drive_start smbreadcommit --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for i in $(seq 1 16); do
    m="$T/mnt$i"; mkdir -p "$m"
    sudo -n mount -t cifs //127.0.0.1/fotos "$m" -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,sign,cache=none,actimeo=0,nobrl,nosharesock,uid=$(id -u),gid=$(id -g),noperm" \
        || { echo "  FAIL [mount]: mount $i failed"; exit 1; }
    MNTS+=("$m")
done
dirs=$(printf '%s:' "${MNTS[@]}" | sed 's/:$//')
errors=0; bad=0; reads=0
for r in 1 2 3 4; do
    fio --name=j --directory="$dirs" --ioengine=libaio --direct=1 --rw=write --bs=1M --iodepth=8 --numjobs=64 --size=16M \
        --verify=crc32c --do_verify=0 --verify_state_save=0 > "$T/w$r.out" 2>&1
    fio --name=j --directory="$dirs" --ioengine=libaio --direct=1 --rw=read --bs=1M --iodepth=8 --numjobs=64 --size=16M \
        --verify=crc32c --verify_state_load=0 --group_reporting > "$T/r$r.out" 2>&1
    e=$(grep -c 'io_u error' "$T/r$r.out"); v=$(grep -ci 'verify.*bad\|bad magic\|crc32c.*wanted' "$T/r$r.out")
    n=$(sed -n 's/.*READ: bw=.*io=\([0-9.]*[KMG]i*B\).*/\1/p' "$T/r$r.out" | head -1)
    echo "  round $r: $e read errors, $v bad blocks, read ${n:-nothing}"
    [ "$v" -gt 0 ] && grep -i 'verify\|bad\|crc32c\|wanted\|got' "$T/r$r.out" | head -6 | sed 's/^/    /' 
    errors=$((errors + e)); bad=$((bad + v)); [ -n "$n" ] && reads=$((reads + 1))
    rm -f "$T"/mnt*/j.* 2>/dev/null
done
check "every read of a file whose commit landed meanwhile is answered" "$errors" 0
check "and every block is what was written" "$bad" 0
check "and all four rounds read" "$reads" 4
drive_done
