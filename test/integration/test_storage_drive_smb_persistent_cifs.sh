#!/usr/bin/env bash
# Integration test: Linux's cifs with persistent handles (mount -o persistenthandles,hard) on a share with
# `persistent`, across a stop and start of the storage while a program holds a file open for writing between writes:
# the open is kept for it meanwhile (.fs/handles.<shard>), the client reconnects it, and the program's
# writes after the restart land after those before it, none lost. (Its writes are between syncs: with a FLUSH in
# flight when the server goes, cifs.ko answers it EAGAIN, or sends it again on the new session with the old handle,
# STATUS_FILE_CLOSED, before it reopens the file -- the client's way, seen with it alone.)
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * cifs not taking persistent handles from the share (the tree not CONTINUOUS_AVAILABILITY)
#   * the open not kept for its client at the stop (.fs/handles.<shard> without it)
#   * the program's later writes failing (EBADF: the handle not reconnected) or landing elsewhere, or the bytes
#     written before the restart lost
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, cifs's persistent handles across a restart ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbphcifs
MNT=""
WP=""
cleanup() {
    [ -n "$WP" ] && sudo -n kill "$WP" 2>/dev/null
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<'SHARES'
[ca]
bucket     = fotos
prefix     = ca/
persistent
SHARES
drive_start smbphcifs --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d "$SOCKETLEY_TMPD/mnt-XXXXXX")
sudo -n mount -t cifs //127.0.0.1/ca "$MNT" \
    -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,persistenthandles,hard,echo_interval=1" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
check "cifs takes persistent handles from the share" "$(mount | grep " $MNT " | grep -c persistenthandles)" 1

# The program: ten lines, each synced, then it waits (no I/O in flight) until told to go on, then ten more.
GO="$T/go"; READY="$T/ready"
sudo -n python3 - "$MNT/log.txt" "$READY" "$GO" > "$T/writer.out" 2>&1 <<'PY' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
for i in range(10):
    os.write(fd, b"line %03d\n" % i); os.fsync(fd)
open(sys.argv[2], "w").close()
while not os.path.exists(sys.argv[3]):
    time.sleep(0.1)
try:
    for i in range(10, 20):
        os.write(fd, b"line %03d\n" % i); os.fsync(fd)
    os.close(fd)
    print("writer done")
except OSError as e:
    print("writer failed: %s" % e)
PY
WP=$!
for _ in $(seq 1 100); do [ -e "$READY" ] && break; sleep 0.1; done
"$BIN" stop smbphcifs >/dev/null 2>&1
# The open as the stop left it for the client, its key in hex (.fs/handles.<shard>).
HEXKEY=$(printf 'ca/log.txt' | od -An -tx1 | tr -d ' \n')
for _ in $(seq 1 30); do cat "$T"/d/.fs/handles.* 2>/dev/null | grep -q "$HEXKEY" && break; sleep 0.1; done
check "at the stop, the open waits for its client in the storage's handles" \
    "$(cat "$T"/d/.fs/handles.* 2>/dev/null | grep -c "$HEXKEY")" 1
sleep 2
"$BIN" start smbphcifs >/dev/null 2>&1
for _ in $(seq 1 100); do smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3 2>/dev/null | grep -q '^\s*ca ' && break; sleep 0.2; done
touch "$GO"
for _ in $(seq 1 300); do kill -0 "$WP" 2>/dev/null || break; sleep 0.1; done
WP=""
check "the program's writes after the restart go on" "$(cat "$T/writer.out")" "writer done"
want=$(for i in $(seq 0 19); do printf 'line %03d\n' "$i"; done)
check "and the file holds all of them in order" "$(sudo -n cat "$MNT/log.txt")" "$want"
check "as S3 reads it" "$(s3 "$ANN" "$U/fotos/ca/log.txt")" "$want"
sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
drive_done
