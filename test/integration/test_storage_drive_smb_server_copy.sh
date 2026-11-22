#!/usr/bin/env bash
# Integration test: server-side copy (FSCTL_SRV_COPYCHUNK_WRITE, MS-SMB2 3.3.5.15.6). cp on a cifs mount copies with
# copy_file_range, which the kernel's client sends as a server-side copy when the server takes one: the bytes are
# copied in the server and only the requests cross the wire. A server without it has the client read and write them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no server-side copy: 32 MiB crossing the wire twice (read and write) for a copy
#   * chunks copied to the wrong place: a copy that is not the source byte for byte, over S3 and the mount
#   * a copy into a range of another file, at an offset, losing what is around it
#   * the copy made through the server's memory (a READ and a WRITE inside it) rather than by the file system: on XFS
#     the copy's file then shares no extent with the source's, where copy_file_range clones every one
#   * a copy whose parts took the source's digests for bytes they do not hold: its ETag not the bytes' own
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, server-side copy ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
command -v tcpdump >/dev/null 2>&1 || { echo "  SKIP: tcpdump is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbcopy
MNT=""
XFS=""
XD=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
    [ -n "$XD" ] && { sudo -n umount "$XD/m" 2>/dev/null; rm -rf "$XD"; }
}
trap cleanup EXIT
daemon_start "$BIN"
# The drive's files on XFS where it can be made, whose copy_file_range clones: a server-side copy then shares the
# source's extents, which only a copy the file system made can.
# Its own directory, which the drive's is a link to: the state directory goes with the daemon, the volume after it.
if command -v mkfs.xfs >/dev/null 2>&1 && command -v filefrag >/dev/null 2>&1; then
    XD=$(mktemp -d /tmp/socketley-smbcopy-xfs-XXXXXX)
    mkdir -p "$XD/m" && truncate -s 512M "$XD/img" && mkfs.xfs -q -m reflink=1 "$XD/img" &&
        sudo -n mount -o loop "$XD/img" "$XD/m" && sudo -n chown "$(id -u):$(id -g)" "$XD/m" &&
        ln -s "$XD/m" "$SOCKETLEY_TMPD/d" && XFS="$XD/m"
    [ -n "$XFS" ] || echo "  (no XFS volume could be made: the clone is not checked)"
fi
drive_start smbcopy
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
sudo -n mount -t cifs "//127.0.0.1/fotos" "$MNT" \
    -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,nobrl" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
head -c $((32 << 20)) /dev/urandom > "$T/src.bin"
cp "$T/src.bin" "$MNT/src.bin"
for _ in $(seq 1 50); do [ "$(s3 "$ANN" "$U/fotos/src.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/src.bin")" ] && break; sleep 0.1; done

# The bytes of TCP payload on the drive's port while the copy runs.
sudo -n tcpdump -i lo -nn -U -s 96 -w "$T/copy.pcap" "tcp port $PS" >/dev/null 2>&1 &
TD=$!
sleep 1
cp "$MNT/src.bin" "$MNT/dst.bin"
sleep 0.5
sudo -n kill -INT "$TD"; wait "$TD" 2>/dev/null
wire=$(sudo -n tcpdump -nn -r "$T/copy.pcap" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "length") n += $(i + 1)} END {print n + 0}')
echo "  bytes on the wire for a 32 MiB copy: $wire"
check "a 32 MiB cp within the drive crosses the wire as requests, under 1 MiB" "$([ "$wire" -lt 1048576 ] && echo yes || echo "no ($wire)")" yes
check "the copy is the source byte for byte through the mount" "$(sha "$MNT/dst.bin")" "$(sha "$T/src.bin")"
for _ in $(seq 1 50); do [ "$(s3 "$ANN" "$U/fotos/dst.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/src.bin")" ] && break; sleep 0.1; done
check "and over S3 once committed" "$(s3 "$ANN" "$U/fotos/dst.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src.bin")"
etag() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r"' | awk -F': ' 'tolower($1) == "etag" {print $2}'; }
# A GET reads the bytes while the drive still stages them; the ETag is the commit's, made once the copy is quiet.
want_etag=$(drive_etag "$T/src.bin")
for _ in $(seq 1 100); do [ "$(etag dst.bin)" = "$want_etag" ] && break; sleep 0.1; done
check "its ETag, once committed, is the multipart one of its bytes" "$(etag dst.bin)" "$want_etag"
if [ -n "$XFS" ]; then
    # The two objects' files: the only ones of more than 32 MiB on the volume.
    shared=0
    for f in $(find "$XFS" -type f -size +32M); do
        filefrag -v "$f" 2>/dev/null | grep -q shared && shared=$((shared + 1))
    done
    check "on XFS the copy was cloned: both objects' files share their extents" "$shared" 2
fi

# A range copied into the middle of another file, at an offset: what is around it stays.
head -c $((4 << 20)) /dev/urandom > "$T/other.bin"
cp "$T/other.bin" "$MNT/other.bin"
python3 - "$MNT/src.bin" "$MNT/other.bin" <<'PY'
import os, sys
s = os.open(sys.argv[1], os.O_RDONLY); d = os.open(sys.argv[2], os.O_RDWR)
left = 1 << 20
src, dst = 3 << 20, 1 << 20
while left:
    n = os.copy_file_range(s, d, left, src, dst)
    if n <= 0: break
    left -= n; src += n; dst += n
os.close(s); os.close(d)
PY
python3 - "$T/src.bin" "$T/other.bin" > "$T/want.bin" <<'PY'
import sys
s = open(sys.argv[1], "rb").read(); o = bytearray(open(sys.argv[2], "rb").read())
o[1 << 20:2 << 20] = s[3 << 20:4 << 20]
sys.stdout.buffer.write(o)
PY
check "1 MiB from 3 MiB of one file into 1 MiB of another, the rest of it kept" "$(sha "$MNT/other.bin")" "$(sha "$T/want.bin")"
drive_done
