#!/usr/bin/env bash
# Integration test: a file an SFTP client is still uploading is seen by the drives at once, as sftp-server shows the
# file it is writing, and by S3 once its close commits it -- an object is there once its PUT is done. The upload is
# rclone's rcat with no streaming cutoff, which opens the file and writes what its stdin gives, held open meanwhile.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file made over SFTP unseen until its close: smbclient's listing, NFS's ls or SFTP's own stat without it
#   * S3 shown a file that is not one yet: ListObjects naming it, or a HEAD answering it, before the close
#   * the open upload's entry left after its close: the listing showing it twice, or S3 not reading what was sent
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a file seen while it is uploaded over SFTP ==="
command -v rclone >/dev/null 2>&1 || { echo "  SKIP: rclone is not installed"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate drupl
MNT=""; RC=""
cleanup() {
    [ -n "$RC" ] && kill "$RC" 2>/dev/null
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1947)); PN=$((SL_PORT_BASE + 1948))
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
printf '[fotos]\nbucket = fotos\nfrom   = 127.0.0.0/8\nsquash = %s\n' "$KA" > "$T/shares"
"$BIN" create storage drupl -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" --nfs "127.0.0.1:$PN" --shares "$T/shares" -s > "$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export RCLONE_CONFIG_SKL_TYPE=sftp RCLONE_CONFIG_SKL_HOST=127.0.0.1 RCLONE_CONFIG_SKL_PORT="$PF" \
       RCLONE_CONFIG_SKL_USER=ann RCLONE_CONFIG_SKL_KEY_FILE="$T/key" RCLONE_CONFIG_SKL_SHELL_TYPE=none \
       RCLONE_CONFIG_SKL_DISABLE_HASHCHECK=true RCLONE_CONFIG=/dev/null
rc() { rclone --contimeout 10s --timeout 60s "$@" 2>&1; }
for _ in $(seq 1 30); do rc lsd skl:/ | grep -q fotos && break; sleep 0.3; done
smb_names() { smb "$ANN" fotos SMB3 'ls' | awk '{print $1}' | grep -x "$1" | wc -l; }
s3_names() { s3 "$ANN" "$U/fotos?list-type=2" | grep -o "<Key>$1</Key>" | wc -l; }

# ── the upload, held open: 64 KiB, then nothing until the pipe is closed ──
head -c 65536 /dev/urandom > "$T/part1"
mkfifo "$T/pipe"
rc rcat --streaming-upload-cutoff 0 skl:/fotos/live.bin < "$T/pipe" > "$T/rcat.out" &
RC=$!
exec 7> "$T/pipe"
cat "$T/part1" >&7
for _ in $(seq 1 50); do [ "$(rc lsf skl:/fotos | grep -cx live.bin)" = 1 ] && break; sleep 0.2; done
check "SFTP sees the file it is writing" "$(rc lsf skl:/fotos | grep -cx live.bin)" 1
check "smbclient's listing shows it while it is uploaded" "$(smb_names live.bin)" 1
if command -v mount.nfs4 >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
    if sudo -n mount -t nfs4 127.0.0.1:/fotos "$MNT" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
        > "$T/mount.out" 2>&1; then
        check "and NFS's ls" "$(ls "$MNT" | grep -cx live.bin)" 1
    else
        echo "  (no NFS mount: $(head -1 "$T/mount.out")); the NFS check is left out)"
        rmdir "$MNT"; MNT=""
    fi
else
    echo "  (mount.nfs4 or sudo -n missing: the NFS check is left out)"
fi
check "S3 ListObjects does not name it before its close" "$(s3_names live.bin)" 0
check "nor does a HEAD find it" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$U/fotos/live.bin")" 404

# ── the close: one object, seen by all ──
head -c 4096 /dev/urandom > "$T/part2"
cat "$T/part2" >&7
exec 7>&-
wait "$RC"; RC=""
cat "$T/part1" "$T/part2" > "$T/whole"
check "after its close S3 has the object, the bytes sent" "$(s3 "$ANN" "$U/fotos/live.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/whole")"
check "and lists it once" "$(s3_names live.bin)" 1
check "smbclient lists it once" "$(smb_names live.bin)" 1
[ -n "$MNT" ] && check "and NFS shows its size" "$(stat -c %s "$MNT/live.bin")" $((65536 + 4096))
drive_done
