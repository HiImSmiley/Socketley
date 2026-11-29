#!/usr/bin/env bash
# Integration test: a storage stopped while a client waits for an answer gives it before it closes the connection
# (storage_run::drain_answers): Linux's cifs (persistenthandles,hard) with a program syncing a file over and over, a
# FLUSH at work when the stop comes. Before, the stop closed the connection under it: cifs.ko answered the program
# EAGAIN, or sent the FLUSH again after the restart with a handle that was gone (STATUS_FILE_CLOSED, EBADF).
# Red about 1 run in 4 on Linux 7.0 (cifs 2.59), 10/10 green on 7.2: the program syncs without pause, so its next FLUSH
# leaves 40-140 us after the stop's last answer, crosses the close, and 7.0's cifs.ko fails it with EBADF at once, with
# no reconnect and no retry (captured 2026-11-29, twelve of twelve red runs). No server can close that moment, so a red
# run here is the client's and not a lost answer.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a FLUSH the stop closed the connection under: the program's fsync fails (EAGAIN, EBADF)
#   * a write after the restart lost, or one before it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a stop answers a FLUSH at work before it closes ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbdrain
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
drive_start smbdrain --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d "$SOCKETLEY_TMPD/mnt-XXXXXX")
sudo -n mount -t cifs //127.0.0.1/ca "$MNT" \
    -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,persistenthandles,hard,echo_interval=1" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
check "cifs takes persistent handles from the share" "$(mount | grep " $MNT " | grep -c persistenthandles)" 1

# The program: a line and its sync, again and again, for six seconds; the stop comes in the middle of it.
sudo -n python3 - "$MNT/log.txt" > "$T/writer.out" 2>&1 <<'PY' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
i, end = 0, time.time() + 6
try:
    while time.time() < end:
        os.write(fd, b"line %05d\n" % i); os.fsync(fd)
        i += 1
    os.close(fd)
    print("writer done %d" % i)
except OSError as e:
    print("writer failed at %d: %s" % (i, e))
PY
WP=$!
sleep 1.5
"$BIN" stop smbdrain >/dev/null 2>&1
sleep 1
"$BIN" start smbdrain >/dev/null 2>&1
for _ in $(seq 1 150); do kill -0 "$WP" 2>/dev/null || break; sleep 0.1; done
WP=""
out=$(cat "$T/writer.out")
check "the program's syncs across the stop and start all succeed" "$(sed 's/ [0-9]*$//' <<<"$out")" "writer done"
n=$(sed -n 's/^writer done //p' <<<"$out")
want=$(for i in $(seq 0 $(( ${n:-1} - 1 ))); do printf 'line %05d\n' "$i"; done)
check "and the file holds every line in order" "$(sudo -n cat "$MNT/log.txt" | md5sum)" "$(printf '%s\n' "$want" | md5sum)"
sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
drive_done
