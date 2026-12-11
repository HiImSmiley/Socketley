#!/usr/bin/env bash
# Integration test: WebDAV MOVE and COPY through the clients people use, rclone and cadaver, on a folder of 1000 files
# of 64 KiB
# and a 2 GB file: a MOVE renames and writes next to nothing, a COPY copies every byte.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a folder MOVE by rclone that copies: every object must be the same file
#     (inode) under its new key, the disk no fuller, and its time short
#   * a 2 GB file MOVE that copies, measured the same way
#   * a key lost or doubled by the move, or the file's bytes changed
#   * a COPY of the folder or the file that leaves the source, or does not
#     come out byte for byte
#   * cadaver's MOVE and COPY of a file, as a person types them, not done, and
#     cadaver refused altogether: neon sends its PROPFIND again with credentials
#     on the connection whose first try was answered 401 before its body was read
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV MOVE and COPY through rclone and cadaver ==="
command -v rclone >/dev/null 2>&1 || { echo "  SKIP: rclone is not installed"; exit 0; }
[ "$(df -Pk /tmp | awk 'NR==2 {print $4}')" -gt $((12 * 1024 * 1024)) ] || { echo "  SKIP: under 12 GiB free in /tmp"; exit 0; }
daemon_isolate davclmv
# A MOVE is checked to leave each object the file it was, so every body is one; test_storage_seg_log.sh moves records.
export SOCKETLEY_STORAGE_SEG_MAX=0
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start davclmv --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
RC=(rclone --config /dev/null --webdav-url "$U/~dav/" --webdav-vendor other --webdav-user "$KA"
    --webdav-pass "$(rclone obscure "$SA")" --transfers 16 --checkers 16 -q)
# The inode of each key's object file (data/<2>/<sha256 of the key>): a rename keeps it, a copy makes another. The
# processes' write_bytes cannot tell them apart here, since a 512-byte header write marks a whole large folio dirty.
inodes() { local k h; while read -r k; do h=$(printf '%s' "$k" | sha256sum | cut -c1-64)
    stat -c %i "$T/d/fotos/data/${h:0:2}/$h" 2>/dev/null || echo "none:$k"; done | sort; }
used() { du -sk "$T/d" | cut -f1; }
ms() { date +%s%3N; }

# ── a folder of 1000 files ──────────────────────────────────────────────────
mkdir -p "$T/folder"
for i in $(seq -w 1 1000); do head -c 65536 /dev/urandom > "$T/folder/f$i.bin"; done
"${RC[@]}" copy "$T/folder" :webdav:fotos/folder
check "rclone put the 1000 files" "$("${RC[@]}" lsf :webdav:fotos/folder | wc -l)" 1000
want=$(cd "$T/folder" && sha256sum * | sort -k2 | sha256sum)
before=$(seq -w 1 1000 | sed 's|^|folder/f|; s|$|.bin|' | inodes)
sync; d0=$(used); t0=$(ms)
"${RC[@]}" moveto :webdav:fotos/folder :webdav:fotos/moved
t1=$(ms); sync; d1=$(used)
after=$(seq -w 1 1000 | sed 's|^|moved/f|; s|$|.bin|' | inodes)
check "rclone's folder MOVE leaves 1000 files at the new name" "$("${RC[@]}" lsf :webdav:fotos/moved | wc -l)" 1000
check "and none at the old" "$("${RC[@]}" lsf :webdav:fotos/folder 2>/dev/null | wc -l)" 0
check "with their bytes" "$(mkdir -p "$T/mv" && "${RC[@]}" copy :webdav:fotos/moved "$T/mv" && cd "$T/mv" && sha256sum * | sort -k2 | sha256sum)" "$want"
check "the folder MOVE left each of the 1000 objects the file it was" "$( [ "$before" = "$after" ] && echo same)" same
check "and there were 1000 of them" "$(echo "$after" | grep -vc none)" 1000
check "and the disk holds no more than before" "$(( d1 <= d0 + 8192 ))" 1
echo "  (folder MOVE: $((t1 - t0)) ms)"

sync; d0=$(used)
"${RC[@]}" copyto :webdav:fotos/moved :webdav:fotos/copied
sync; d1=$(used)
check "rclone's folder COPY makes 1000 files" "$("${RC[@]}" lsf :webdav:fotos/copied | wc -l)" 1000
check "and leaves the source" "$("${RC[@]}" lsf :webdav:fotos/moved | wc -l)" 1000
check "and the copy is the folder's bytes" "$(mkdir -p "$T/cp" && "${RC[@]}" copy :webdav:fotos/copied "$T/cp" && cd "$T/cp" && sha256sum * | sort -k2 | sha256sum)" "$want"
check "and takes the disk the folder takes again" "$(( d1 - d0 >= 60000 ))" 1

# ── a 2 GB file ─────────────────────────────────────────────────────────────
head -c 2147483648 /dev/urandom > "$T/big.bin"
big=$(sha "$T/big.bin")
"${RC[@]}" copyto "$T/big.bin" :webdav:fotos/big.bin
rm -f "$T/big.bin"
before=$(echo big.bin | inodes)
sync; d0=$(used); t0=$(ms)
"${RC[@]}" moveto :webdav:fotos/big.bin :webdav:fotos/moved/big.bin
t1=$(ms); sync; d1=$(used)
check "rclone's MOVE of 2 GB left it the file it was" "$(echo moved/big.bin | inodes)" "$before"
check "and the disk holds no more than before" "$(( d1 <= d0 + 512 ))" 1
check "and took under 5 s, which no copy of 2 GB does here" "$(( t1 - t0 < 5000 ))" 1
check "the moved file is its bytes" "$(s3 "$ANN" "$U/fotos/moved/big.bin" | sha256sum | cut -d' ' -f1)" "$big"
check "and its old name is gone" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$U/fotos/big.bin")" 404
echo "  (2 GB MOVE: $((t1 - t0)) ms)"
sync; d0=$(used)
"${RC[@]}" copyto :webdav:fotos/moved/big.bin :webdav:fotos/big-copy.bin
sync; d1=$(used)
check "a COPY of it is its bytes" "$(s3 "$ANN" "$U/fotos/big-copy.bin" | sha256sum | cut -d' ' -f1)" "$big"
check "and takes 2 GB of disk again" "$(( d1 - d0 >= 2000000 ))" 1
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/big-copy.bin"

# ── cadaver, as typed ───────────────────────────────────────────────────────
if command -v cadaver >/dev/null 2>&1; then
    printf 'machine 127.0.0.1\nlogin %s\npassword %s\n' "$KA" "$SA" > "$HOME/.netrc"
    chmod 600 "$HOME/.netrc"
    printf 'cadaver file' > "$T/cad.txt"
    s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/cad.txt" "$U/fotos/cad.txt"
    printf 'move cad.txt cad-moved.txt\ncopy cad-moved.txt cad-copy.txt\nquit\n' |
        cadaver "$U/~dav/fotos/" >"$T/cadaver.out" 2>&1
    check "cadaver's move renames" "$(s3 "$ANN" "$U/fotos/cad-moved.txt")" "cadaver file"
    check "and its copy copies" "$(s3 "$ANN" "$U/fotos/cad-copy.txt")" "cadaver file"
    check "and the old name is gone" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/cad.txt")" 404
else
    echo "  SKIP (part): cadaver is not installed"
fi

drive_done
