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
daemon_isolate drmeta
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1943))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
"$BIN" create storage drmeta -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export RCLONE_CONFIG_SKL_TYPE=sftp RCLONE_CONFIG_SKL_HOST=127.0.0.1 RCLONE_CONFIG_SKL_PORT="$PF" \
       RCLONE_CONFIG_SKL_USER=ann RCLONE_CONFIG_SKL_KEY_FILE="$T/key" RCLONE_CONFIG_SKL_SHELL_TYPE=none \
       RCLONE_CONFIG_SKL_DISABLE_HASHCHECK=true RCLONE_CONFIG=/dev/null TZ=UTC
rc() { rclone --contimeout 10s --timeout 120s "$@" 2>&1; }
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

# ── an object whose header carries its own x-amz-meta-mtime, as S3 or an older socketley wrote it ──
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-meta-mtime: 1600000000.5' --data-binary 'from S3' "$U/fotos/s3.txt"
check "an object S3 wrote with its mtime: rclone shows that time" "$(lsl_time s3.txt)" "2020-09-13 12:26:40"
rc touch --no-create --timestamp 2021-03-04T05:06:07 skl:/fotos/s3.txt >/dev/null
check "and the time set after it, over SFTP and S3" "$(lsl_time s3.txt) $(meta_mtime s3.txt)" "2021-03-04 05:06:07 1614834367"
check "its bytes as they were" "$(s3 "$ANN" "$U/fotos/s3.txt")" "from S3"
rm -f "$T/big.bin"
drive_done
