#!/usr/bin/env bash
# Integration test: a storage stopped and started while a client of each of NFS, SFTP and FTP is in the middle of
# writing a file (storage_run::drain_answers): the kernel's NFS client (hard) writing and syncing a line over and over,
# OpenSSH's sftp putting a file over a connection held to 100 KB/s (a ProxyCommand that sends 1 KB each 10 ms), curl storing one
# over FTP at 250 KB/s. The stop lets each finish what it
# is at, within stop_answer_bound, before it closes the connection; none of the three gets an error, and each file is
# whole. (SMB's own case: test_storage_drive_smb_stop_drains.sh.)
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the stop closing NFS's connection under a WRITE or COMMIT: the program's write or fsync fails, or a line is lost
#   * an SFTP upload cut between its requests or in the middle of one: sftp's put fails ("Connection closed")
#   * an FTP STOR cut in the middle of its data: curl fails, the file is short or not there
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a stop lets NFS, SFTP and FTP clients finish their writes ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate drvdrain
MNT=""; PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do sudo -n kill "$p" 2>/dev/null; kill "$p" 2>/dev/null; done
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1991)); PF=$((SL_PORT_BASE + 1992)); PT=$((SL_PORT_BASE + 1993)); PN=$((SL_PORT_BASE + 1994))
U="http://127.0.0.1:$P1"
KA=AKIADRAINTEST0000000; SA=draintestsecretdraintestsecretdrain000; ANN="$KA:$SA"
ssh-keygen -q -t ed25519 -N '' -f "$T/id" -C ann@test
printf '[ann]\n%s:%s\nssh_key = %s\nuid = 1000\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
cat > "$T/shares" <<SHARES
[fotos]
bucket = fotos
from   = 127.0.0.1
squash = $KA
SHARES
"$BIN" create storage drvdrain -p "$P1" --dir "$T/d" --credentials "$T/creds" --shares "$T/shares" \
    --sftp "127.0.0.1:$PF" --ftp "127.0.0.1:$PT" --nfs "127.0.0.1:$PN" -s >"$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for p in $PF $PT $PN; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d "$T/mnt-XXXXXX")
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=10,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; exit 1; }
head -c 120000 /dev/urandom > "$T/sftp.bin"
head -c 300000 /dev/urandom > "$T/ftp.bin"
# SFTP's way to the port: what ssh sends goes 1 KB each 10 ms, what comes back at once.
cat > "$T/slow.py" <<'PY'
import os, socket, sys, threading, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
def back():
    while True:
        b = s.recv(65536)
        if not b:
            break
        sys.stdout.buffer.write(b); sys.stdout.buffer.flush()
    # The server's close is ssh's end of input.
    os._exit(0)
threading.Thread(target=back, daemon=True).start()
while True:
    b = sys.stdin.buffer.read1(1024)
    if not b:
        break
    try:
        s.sendall(b)
    except OSError:
        os._exit(0)
    time.sleep(0.01)
s.shutdown(socket.SHUT_WR)
time.sleep(2)
PY
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR)

# NFS: a line and its sync, again and again, for five seconds.
sudo -n python3 - "$MNT/nfs.txt" > "$T/nfs.out" 2>&1 <<'PY' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
i, end = 0, time.time() + 5
try:
    while time.time() < end:
        os.write(fd, b"line %05d\n" % i); os.fsync(fd)
        i += 1
    os.close(fd)
    print("writer done %d" % i)
except OSError as e:
    print("writer failed at %d: %s" % (i, e))
PY
PIDS+=($!)
sleep 1
# SFTP: 120 KB whose bytes go at 100 KB/s: 1.2 s. FTP: 300 KB at 250 KB/s: 1.2 s.
(printf 'put %s /fotos/sftp.bin\n' "$T/sftp.bin" | sftp -q -o "ProxyCommand=python3 $T/slow.py $PF" \
    "${O[@]}" -i "$T/id" -b - ann@127.0.0.1 \
    > "$T/sftp.out" 2>&1; echo "rc=$?" >> "$T/sftp.out") &
PIDS+=($!)
(curl -s -S -m 30 --limit-rate 250k -u "$KA:$SA" -T "$T/ftp.bin" "ftp://127.0.0.1:$PT/fotos/ftp.bin" > "$T/ftp.out" 2>&1
    echo "rc=$?" >> "$T/ftp.out") &
PIDS+=($!)
sleep 0.3
"$BIN" stop drvdrain >/dev/null 2>&1
sleep 0.5
"$BIN" start drvdrain >/dev/null 2>&1
for p in "${PIDS[@]}"; do for _ in $(seq 1 200); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done; done
PIDS=()
out=$(cat "$T/nfs.out")
check "NFS: the program's writes and syncs across the stop and start all succeed" "$(sed 's/ [0-9]*$//' <<<"$out")" "writer done"
n=$(sed -n 's/^writer done //p' <<<"$out")
want=$(for i in $(seq 0 $(( ${n:-1} - 1 ))); do printf 'line %05d\n' "$i"; done)
check "NFS: and the file holds every line in order" "$(sudo -n cat "$MNT/nfs.txt" | md5sum)" "$(printf '%s\n' "$want" | md5sum)"
check "SFTP: the put in the middle of the stop succeeds" "$(tail -1 "$T/sftp.out")" "rc=0"
check "SFTP: and the file is whole" "$(s3 "$ANN" "$U/fotos/sftp.bin" | md5sum)" "$(md5sum < "$T/sftp.bin")"
check "FTP: the STOR in the middle of the stop succeeds" "$(tail -1 "$T/ftp.out")" "rc=0"
check "FTP: and the file is whole" "$(s3 "$ANN" "$U/fotos/ftp.bin" | md5sum)" "$(md5sum < "$T/ftp.bin")"
grep -vh "^rc=" "$T/sftp.out" "$T/ftp.out" | head -6 | sed "s/^/    | /"
sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
drive_done
