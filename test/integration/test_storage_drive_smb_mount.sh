#!/usr/bin/env bash
# Integration test: a bucket mounted by the Linux kernel's own SMB client (mount -t cifs), used as a folder is.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a mount that the kernel's client cannot make at 3.1.1 with signing
#   * cp in and out that is not byte for byte, and a file S3 does not see
#   * mv of a file and of a folder that S3 does not see under the new names
#   * rm -r of a tree that leaves a key behind
#   * a file kept open while it is renamed that can no longer be read through
#     the descriptor that has it
#   * fsync after a write that does not make the bytes S3's while it is open
#   * a file written and left open (the kernel closes late) that S3 does not
#     have within three seconds
#   * an append through the mount that loses what was there
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, mounted by the kernel ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbmnt
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start smbmnt
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'before the mount' "$U/fotos/early.txt"

MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
if ! sudo -n mount -t cifs "//127.0.0.1/fotos" "$MNT" \
        -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,nobrl" \
        >"$T/mount.out" 2>&1; then
    if grep -qi 'no such device\|unknown filesystem' "$T/mount.out"; then
        echo "  SKIP: the kernel has no cifs: $(cat "$T/mount.out")"; exit 0
    fi
    FAIL=1; echo "  FAIL [mount]: $(cat "$T/mount.out"; sudo -n dmesg 2>/dev/null | grep -i cifs | tail -5)"; drive_done; exit 1
fi
check "the mount lists what S3 put there" "$(cat "$MNT/early.txt" 2>/dev/null)" "before the mount"

head -c 5000000 /dev/urandom > "$T/five.bin"
# The kernel closes a second after cp does (closetimeo), and the server commits what is a second quiet: within three.
settled() { local want=$1 path=$2 _; for _ in $(seq 1 30); do
    [ "$(s3 "$ANN" "$U/fotos/$path" | sha256sum | cut -d' ' -f1)" = "$want" ] && break; sleep 0.1; done
    s3 "$ANN" "$U/fotos/$path" | sha256sum | cut -d' ' -f1; }
cp "$T/five.bin" "$MNT/five.bin"
check "cp in is S3's byte for byte within 3 s" "$(settled "$(sha "$T/five.bin")" five.bin)" "$(sha "$T/five.bin")"
cp "$MNT/five.bin" "$T/five.back"
check "and cp out" "$(sha "$T/five.back")" "$(sha "$T/five.bin")"

mkdir -p "$MNT/dir/sub"
echo inner > "$MNT/dir/sub/inner.txt"
mv "$MNT/five.bin" "$MNT/dir/moved.bin"
check "mv of a file is S3's new key" "$(s3 "$ANN" "$U/fotos/dir/moved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/five.bin")"
check "and not its old one" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/five.bin")" 404
mv "$MNT/dir/sub" "$MNT/dir/renamed"
check "mv of a folder takes what is in it" "$(s3 "$ANN" "$U/fotos/dir/renamed/inner.txt")" inner
check "and leaves nothing under its old name" \
    "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=dir/sub/" | grep -c '<Key>')" 0

# A descriptor kept open across a rename reads on.
echo "kept open" > "$MNT/held.txt"
exec 7< "$MNT/held.txt"
mv "$MNT/held.txt" "$MNT/held-renamed.txt"
check "a file open while it is renamed reads through its descriptor" "$(cat <&7)" "kept open"
exec 7<&-
check "and is at its new name" "$(cat "$MNT/held-renamed.txt")" "kept open"

# fsync makes the bytes the store's while the file is still open.
python3 - "$MNT/synced.txt" "$T/synced.ready" <<'PYTHON' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
os.write(fd, b"synced bytes")
os.fsync(fd)
open(sys.argv[2], "w").close()
time.sleep(3)
os.close(fd)
PYTHON
writer=$!
for _ in $(seq 1 100); do [ -e "$T/synced.ready" ] && break; sleep 0.05; done
check "fsync stores what was written before the close" "$(s3 "$ANN" "$U/fotos/synced.txt")" "synced bytes"
wait "$writer"
printf 'one\n' > "$MNT/append.txt"
printf 'two\n' >> "$MNT/append.txt"
check "an append keeps what was there" "$(settled "$(printf 'one\ntwo\n' | sha256sum | cut -d' ' -f1)" append.txt)" \
    "$(printf 'one\ntwo\n' | sha256sum | cut -d' ' -f1)"

rm -r "$MNT/dir"
check "rm -r of a tree leaves no key under it" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=dir/" | grep -c '<Key>')" 0
check "and the mount no longer shows it" "$(ls "$MNT" | grep -c '^dir$')" 0

drive_done
