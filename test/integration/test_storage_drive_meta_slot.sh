#!/usr/bin/env bash
# Integration test: a change of an object's metadata alone writes its header's slot, never its bytes -- the mtime rclone
# sets after every upload, on a 1 GiB file put over SFTP, measured by the bytes the storage's process wrote
# (/proc/<pid>/io write_bytes); the time it set shown by rclone and over S3 as x-amz-meta-mtime, through a chmod and a
# rename after it; and an object S3 wrote with its own x-amz-meta-mtime read as before, then changed the same way.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a metadata change writing the object again: write_bytes of the order of the file (1 GiB), not of a header
#   * the slot's mtime not taken: rclone lsl, or S3's x-amz-meta-mtime, showing the time before
#   * the slot's entries lost by a later change of the slot: the time gone after a chmod (the fs part) or a rename
#   * the bytes touched: the file over S3 not the one put
#   * an object whose header carries its own x-amz-meta-mtime misread: rclone lsl not showing the time S3 gave it
#   * a large file without wide slots (object_format.h): its file not the body and 20 KiB of header, or 1 KiB of user
#     metadata set on it (an xattr over NFS, the header's share of S3's 2 KB) writing it again
#   * S3's 2 KB bound on user metadata not kept over S3: 2049 bytes taken; an xattr past the header's share put in the
#     header (it goes to the file's stream, and reads back from there)
#   * the room a drive's file keeps for wide slots taking blocks: a 16 KiB file's object more than its header's 4 KiB and
#     its bytes on the disk
#   * a file system other than the one the rest runs on (tmpfs) failing the commit: the file not whole, or its header
#     not the 20 KiB it keeps everywhere
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a metadata change writes the header's slot alone ==="
command -v rclone >/dev/null 2>&1 || { echo "  SKIP: rclone is not installed"; exit 0; }
command -v sftp >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's sftp is not installed"; exit 0; }
command -v ssh-keyscan >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's ssh-keyscan is not installed"; exit 0; }
daemon_isolate drmeta
MNT=""; SHM=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
    [ -n "$SHM" ] && rm -rf "$SHM"
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1943)); PN=$((SL_PORT_BASE + 1944))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
printf '[fotos]\nbucket = fotos\nfrom   = 127.0.0.0/8\nsquash = %s\n' "$KA" > "$T/shares"
"$BIN" create storage drmeta -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" --nfs "127.0.0.1:$PN" --shares "$T/shares" -s > "$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export RCLONE_CONFIG_SKL_TYPE=sftp RCLONE_CONFIG_SKL_HOST=127.0.0.1 RCLONE_CONFIG_SKL_PORT="$PF" \
       RCLONE_CONFIG_SKL_USER=ann RCLONE_CONFIG_SKL_KEY_FILE="$T/key" RCLONE_CONFIG_SKL_SHELL_TYPE=none RCLONE_CONFIG_SKL_KNOWN_HOSTS_FILE="$T/known_hosts" \
       RCLONE_CONFIG_SKL_DISABLE_HASHCHECK=true RCLONE_CONFIG=/dev/null TZ=UTC
# The server's key is checked, scanned once per port, since rclone says it checks none otherwise and an older one
# reads "none" as a file name.
rc() {
    local p=$RCLONE_CONFIG_SKL_PORT
    grep -q "^\[127.0.0.1\]:$p " "$T/known_hosts" 2>/dev/null ||
        ssh-keyscan -p "$p" 127.0.0.1 2>/dev/null | grep -v '^#' >> "$T/known_hosts"
    rclone --contimeout 10s --timeout 120s "$@" 2>&1
}
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR
      -o IdentitiesOnly=yes -i "$T/key")
ours() { printf '%s\n' "$@" | sftp -q -P "$PF" "${SSHO[@]}" -b - ann@127.0.0.1 >/dev/null 2>&1; }
for _ in $(seq 1 30); do rc lsd skl:/ | grep -q fotos && break; sleep 0.3; done
WPID=""
for _ in $(seq 1 30); do
    WPID=$("$BIN" stats drmeta 2>/dev/null | sed -n 's/^pid://p')
    [ -n "$WPID" ] && [ -r "/proc/$WPID/io" ] && break
    sleep 0.2
done
[ -n "$WPID" ] && [ -r "/proc/$WPID/io" ] || { echo "  FAIL [pid]: the storage's process is not found"; exit 1; }
wrote() { awk '/^write_bytes:/ {print $2}' "/proc/$WPID/io"; }
lsl_time() { rc lsl "skl:/fotos/$1" | awk '{print $2, substr($3, 1, 8)}'; }
meta_mtime() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | sed -n 's/^x-amz-meta-mtime: *//Ip' | cut -d. -f1; }

# ── a 1 GiB file, its mtime set after the upload as rclone sets it ──
head -c $((1 << 30)) /dev/urandom > "$T/big.bin"
ours "put $T/big.bin /fotos/big.bin"
check "the 1 GiB file is there" "$(s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | sed -n 's/^Content-Length: *//Ip')" $((1 << 30))
sync; sleep 1
before=$(wrote)
rc touch --no-create --timestamp 2020-01-02T03:04:05 skl:/fotos/big.bin >/dev/null
sleep 1
delta=$(( $(wrote) - before ))
check "setting its mtime wrote a header's bytes, not the file's ($delta bytes)" "$([ "$delta" -lt $((1 << 20)) ] && echo header)" header
check "rclone lsl shows the time it set" "$(lsl_time big.bin)" "2020-01-02 03:04:05"
check "and S3 as x-amz-meta-mtime" "$(meta_mtime big.bin)" 1577934245

# ── a change of the slot after it (the fs part, a rename) keeps the time ──
ours "chmod 640 /fotos/big.bin"
check "a chmod after it keeps the time" "$(lsl_time big.bin)" "2020-01-02 03:04:05"
ours "rename /fotos/big.bin /fotos/moved.bin"
check "and a rename" "$(lsl_time moved.bin) $(meta_mtime moved.bin)" "2020-01-02 03:04:05 1577934245"
check "the bytes are the ones put" "$(s3 "$ANN" "$U/fotos/moved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
# Its file is the body behind a header of 20 KiB: wide slots, past the first 4 KiB.
obj_file() { find "$1" -path '*/fotos/data/*' -type f -size "+$(( $2 / 1024 - 1 ))k" -size "-$(( $2 / 1024 + 64 ))k" | head -1; }
f=$(obj_file "$T/d" $((1 << 30)))
check "the large file's header has wide slots (the body and 20 KiB)" "$([ -n "$f" ] && echo $(( $(stat -c %s "$f") - (1 << 30) )))" 20480
# A small file keeps the room too, as the hole it was: no block of the disk for it.
head -c 16384 /dev/urandom > "$T/small.bin"
ours "put $T/small.bin /fotos/small.bin"
f=$(obj_file "$T/d" 16384)
check "a small file's room for slots takes no block (header 4 KiB and 16 KiB of bytes on the disk)" \
    "$([ -n "$f" ] && [ $(( $(stat -c %b "$f") * 512 )) -le $((4096 + 16384 + 4096)) ] && echo hole)" hole

# ── 1 KiB of user metadata on it, the header's share of S3's 2 KB: the header's slot alone; past it, the stream ──
if command -v setfattr >/dev/null 2>&1 && command -v mount.nfs4 >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
    if sudo -n mount -t nfs4 127.0.0.1:/fotos "$MNT" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
        > "$T/mount.out" 2>&1; then
        # mtime (5) and its value (20) are there: 1018 of the header's 1024 with "big" (3) and 990 bytes.
        sync; sleep 1
        before=$(wrote)
        sudo -n setfattr -n user.big -v "$(head -c 990 /dev/zero | tr '\0' 'x')" "$MNT/moved.bin" 2> "$T/xattr.err"
        sleep 1
        delta=$(( $(wrote) - before ))
        check "1 KiB of user metadata on the 1 GiB file wrote a header's bytes ($delta bytes)" \
            "$([ "$delta" -lt $((1 << 20)) ] && echo header) $(s3 "$ANN" -I "$U/fotos/moved.bin" | tr -d '\r' | sed -n 's/^x-amz-meta-big: *//Ip' | wc -c)" \
            "header 991"
        sudo -n setfattr -n user.c -v "$(head -c 100 /dev/zero | tr '\0' 'c')" "$MNT/moved.bin" 2> "$T/xattr.err"
        check "a name and value past the header's share go to the file's stream, not its header" \
            "$(sudo -n getfattr --only-values -n user.c "$MNT/moved.bin" 2>/dev/null | wc -c) $(s3 "$ANN" -I "$U/fotos/moved.bin" | tr -d '\r' | grep -ci '^x-amz-meta-c:')" \
            "100 0"
        sudo -n umount "$MNT"
    else
        echo "  (no NFS mount: $(head -1 "$T/mount.out")); the xattr checks are left out)"
    fi
    rmdir "$MNT"; MNT=""
else
    echo "  (setfattr, mount.nfs4 or sudo -n missing: the xattr checks are left out)"
fi
m2048=$(head -c 2047 /dev/zero | tr '\0' 'm')
check "over S3, 2048 bytes of user metadata are taken" \
    "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT -H "x-amz-meta-k: $m2048" --data-binary x "$U/fotos/m.txt")" 200
check "and 2049 refused as S3 refuses them" \
    "$(s3 "$ANN" -X PUT -H "x-amz-meta-k: ${m2048}m" --data-binary x "$U/fotos/m2.txt" | grep -o '<Code>[^<]*</Code><Message>[^<]*')" \
    "<Code>MetadataTooLarge</Code><Message>Your metadata headers exceed the maximum allowed metadata size."

# ── an object whose header carries its own x-amz-meta-mtime, as S3 or an older socketley wrote it ──
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-meta-mtime: 1600000000.5' --data-binary 'from S3' "$U/fotos/s3.txt"
check "an object S3 wrote with its mtime: rclone shows that time" "$(lsl_time s3.txt)" "2020-09-13 12:26:40"
rc touch --no-create --timestamp 2021-03-04T05:06:07 skl:/fotos/s3.txt >/dev/null
check "and the time set after it, over SFTP and S3" "$(lsl_time s3.txt) $(meta_mtime s3.txt)" "2021-03-04 05:06:07 1614834367"
check "its bytes as they were" "$(s3 "$ANN" "$U/fotos/s3.txt")" "from S3"
rm -f "$T/big.bin"

# ── on tmpfs: the same room, and the file whole ──
if [ "$(stat -f -c %T /dev/shm 2>/dev/null)" = tmpfs ] && [ -w /dev/shm ]; then
    SHM=$(mktemp -d /dev/shm/socketley-meta-XXXXXX)
    P3=$((SL_PORT_BASE + 1945)); PF3=$((SL_PORT_BASE + 1946))
    "$BIN" create storage drmeta3 -p "$P3" --dir "$SHM/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF3" -s \
        > "$T/create3.out" 2>&1 || echo "  FAIL [create on tmpfs]: $(cat "$T/create3.out")"
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P3/")" != 000 ] && break; sleep 0.1; done
    s3 "$ANN" -o /dev/null -X PUT "http://127.0.0.1:$P3/fotos"
    head -c $((2 << 20)) /dev/urandom > "$T/two.bin"
    printf '%s\n' "put $T/two.bin /fotos/two.bin" | sftp -q -P "$PF3" "${SSHO[@]}" -b - ann@127.0.0.1 >/dev/null 2>&1
    RCLONE_CONFIG_SKL_PORT="$PF3" rc touch --no-create --timestamp 2022-05-06T07:08:09 skl:/fotos/two.bin >/dev/null
    f=$(obj_file "$SHM/d" $((2 << 20)))
    check "on tmpfs the header has its 20 KiB" "$([ -n "$f" ] && echo $(( $(stat -c %s "$f") - (2 << 20) )))" 20480
    check "and the file is whole, its time the one set" \
        "$(s3 "$ANN" "http://127.0.0.1:$P3/fotos/two.bin" | sha256sum | cut -d' ' -f1) $(RCLONE_CONFIG_SKL_PORT="$PF3" lsl_time two.bin)" \
        "$(sha "$T/two.bin") 2022-05-06 07:08:09"
    "$BIN" stop drmeta3 >/dev/null 2>&1; "$BIN" remove drmeta3 >/dev/null 2>&1
else
    echo "  (no tmpfs at /dev/shm: the check of a file system without INSERT_RANGE is left out)"
fi
drive_done
