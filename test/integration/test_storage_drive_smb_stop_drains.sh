#!/usr/bin/env bash
# Integration test: a storage stopped while a client waits for an answer gives it before it closes the connection
# (storage_run::drain_answers), and a program on Linux's cifs (persistenthandles,hard) syncs on across the stop and the
# start. Before, the stop closed the connection under a FLUSH at work: cifs.ko answered the program EAGAIN, or sent the
# FLUSH again after the restart with a handle that was gone (STATUS_FILE_CLOSED, EBADF).
# The program pauses through the stop and the start (between two of its syncs), and the FLUSH at work is a waiting
# smbprotocol client's: with the program syncing without pause, its next FLUSH left 40-140 us after the stop's last
# answer, crossed the close, and Linux 7.0's cifs.ko failed it with EBADF at once, with no reconnect and no retry
# (1 run in 4 on the desktop, twelve of twelve red runs captured, 2026-11-29); that moment is the client's, no server's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a FLUSH the stop closed the connection under: no answer, the waiting client's status is an error
#   * the stop not waiting for it at all (no "a stop waited" line): the FLUSH was not at work, and nothing was tested
#   * a persistent open not taken back after the restart: the program's next sync fails (EBADF)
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
    drive_unmount "$MNT"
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

# The program: a line and its sync, again and again, for six seconds. At the test's sign it ends the sync it is in,
# waits through the stop and the start, and goes on with the same descriptor.
sudo -n python3 - "$MNT/log.txt" "$T/pause" "$T/paused" "$T/go" > "$T/writer.out" 2>&1 <<'PY' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
pause, paused, go = sys.argv[2:5]
i, end, waited = 0, time.time() + 6, False
try:
    while time.time() < end:
        if not waited and os.path.exists(pause):
            open(paused, "w").close()
            while not os.path.exists(go):
                time.sleep(0.01)
            waited = True
            end += 3
        os.write(fd, b"line %05d\n" % i); os.fsync(fd)
        i += 1
    os.close(fd)
    print("writer done %d" % i)
except OSError as e:
    print("writer failed at %d: %s" % (i, e))
PY
WP=$!
sleep 1.5
touch "$T/pause"
for _ in $(seq 1 100); do [ -e "$T/paused" ] && break; sleep 0.01; done
"$BIN" stop smbdrain >/dev/null 2>&1
sleep 1
"$BIN" start smbdrain >/dev/null 2>&1
touch "$T/go"
for _ in $(seq 1 150); do kill -0 "$WP" 2>/dev/null || break; sleep 0.1; done
WP=""
out=$(cat "$T/writer.out")
check "the program's syncs across the stop and start all succeed" "$(sed 's/ [0-9]*$//' <<<"$out")" "writer done"
n=$(sed -n 's/^writer done //p' <<<"$out")
want=$(for i in $(seq 0 $(( ${n:-1} - 1 ))); do printf 'line %05d\n' "$i"; done)
check "and the file holds every line in order" "$(sudo -n cat "$MNT/log.txt" | md5sum)" "$(printf '%s\n' "$want" | md5sum)"
drive_unmount "$MNT"; MNT=""

# A FLUSH at work when the stop comes, from a client that waits for its answer (smbprotocol): 64 MiB written and
# not yet committed, the FLUSH sent, the stop at once; the FLUSH is answered before the connection closes.
PY3=$(drive_python)
if [ -n "$PY3" ]; then
    mkfifo "$T/flushing"
    export PS KA SA HERE T
    "$PY3" - > "$T/flush.out" 2>&1 <<'PYTHON' &
import os, sys
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "ca")
o, _ = d.open("big.bin", access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
block = os.urandom(1 << 20)
for k in range(64):
    o.write(block, k << 20)
with open(os.path.join(os.environ["T"], "flushing"), "w") as f:
    f.write("now\n")
try:
    o.flush()
    print("flush 0x0")
except Exception as e:
    print("flush %s" % getattr(e, "status", type(e).__name__))
PYTHON
    FP=$!
    waited=$(grep -c 'a stop waited' "$SOCKETLEY_DLOG")
    read -r _ < "$T/flushing"
    "$BIN" stop smbdrain >/dev/null 2>&1
    wait "$FP"
    check "a FLUSH at work when the stop comes is answered first" "$(sed -n 's/^flush //p' "$T/flush.out" | head -1)" 0x0
    check "and the stop waited for it (drain_answers)" "$(( $(grep -c 'a stop waited' "$SOCKETLEY_DLOG") - waited ))" 1
    "$BIN" start smbdrain >/dev/null 2>&1
else
    echo "  SKIP [the FLUSH at work]: no Python with smbprotocol (set SMB_PYTHON to one)"
fi
drive_done
