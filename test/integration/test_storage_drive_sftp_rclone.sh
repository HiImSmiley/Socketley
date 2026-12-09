#!/usr/bin/env bash
# Integration test: rclone's sftp backend against a storage's --sftp -- a tree of files copied up with several
# transfers at once, checked by rclone against the source (sizes and the server-side md5sum it may not ask), listed,
# moved within the share and deleted -- as rclone users point it at any SFTP server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * parallel transfers mixing files up, or a file left uncommitted: rclone check finding a difference
#   * a rename refused or copied: moveto leaving the old name, or the bucket not having the new one
#   * a recursive listing wrong: lsf naming other files
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp under rclone ==="
command -v rclone >/dev/null 2>&1 || { echo "  SKIP: rclone is not installed"; exit 0; }
command -v ssh-keyscan >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's ssh-keyscan is not installed"; exit 0; }
daemon_isolate drrclone
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1942))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
# As drive_start makes it, with ann's SSH key in the credentials from the start (they are read again once a minute).
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n[ben]\n%s:%s\n' "$KA" "$SA" "$(cat "$T/key.pub")" "$KB" "$SB" > "$T/creds"
"$BIN" create storage drrclone -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export RCLONE_CONFIG_SKL_TYPE=sftp RCLONE_CONFIG_SKL_HOST=127.0.0.1 RCLONE_CONFIG_SKL_PORT="$PF" \
       RCLONE_CONFIG_SKL_USER=ann RCLONE_CONFIG_SKL_KEY_FILE="$T/key" RCLONE_CONFIG_SKL_SHELL_TYPE=none RCLONE_CONFIG_SKL_KNOWN_HOSTS_FILE="$T/known_hosts" \
       RCLONE_CONFIG_SKL_DISABLE_HASHCHECK=true RCLONE_CONFIG=/dev/null
# The server's key is checked, scanned once per port, since rclone says it checks none otherwise and an older one
# reads "none" as a file name.
rc() {
    local p=$RCLONE_CONFIG_SKL_PORT
    grep -q "^\[127.0.0.1\]:$p " "$T/known_hosts" 2>/dev/null ||
        ssh-keyscan -p "$p" 127.0.0.1 2>/dev/null | grep -v '^#' >> "$T/known_hosts"
    rclone --contimeout 10s --timeout 30s "$@" 2>&1
}
for _ in $(seq 1 30); do rc lsd skl:/ | grep -q fotos && break; sleep 0.3; done

mkdir -p "$T/src/a/b"
for i in $(seq 1 60); do head -c $((RANDOM * 4 + 1)) /dev/urandom > "$T/src/f$i.bin"; done
for i in $(seq 1 20); do echo "deep $i" > "$T/src/a/b/d$i.txt"; done
rc copy --transfers 16 "$T/src" skl:/fotos/set > "$T/copy.out"; crc=$?
# rclone 1.76 sets each folder's modify time after it copied into it, and fails the copy when that is refused.
check "rclone copy ends without an error" "$crc $(grep -c ERROR "$T/copy.out")" "0 0"
check "rclone check finds the tree it copied whole" "$(rc check --size-only "$T/src" skl:/fotos/set | grep -c '0 differences found')" 1
check "and lsf lists its 80 files" "$(rc lsf -R --files-only skl:/fotos/set | wc -l)" 80
check "a file is the bucket's object" "$(s3 "$ANN" "$U/fotos/set/a/b/d7.txt")" "deep 7"
rc moveto skl:/fotos/set/f1.bin skl:/fotos/set/moved.bin >/dev/null
check "moveto renames" "$(rc lsf skl:/fotos/set | grep -cE '^(f1|moved)\.bin$')$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/set/f1.bin")" "1404"
rc purge skl:/fotos/set >/dev/null
check "purge takes the tree away" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=set/" | grep -c '<Key>')" 0
drive_done
