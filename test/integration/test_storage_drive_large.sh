#!/usr/bin/env bash
# Integration test: an 8 GiB file over SMB -- put whole, changed in one place past 4 GiB, read back over S3 -- its
# ETag the file layer's `md5(part md5s)-n` of 8 MiB parts (share_P76 8.2.4), computed here from the bytes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a size or an offset kept in 32 bits: the object's length, a write past 4 GiB, a range read across 4 GiB
#   * an ETag of another shape than the parts' (a whole-file MD5 that would have to read 8 GiB again for each change),
#     a part size other than 8 MiB, or a part MD5 left over from before a change
#   * a change in place that loses or moves bytes: S3's GET after it, byte for byte, against the same change made here
#   * a range GET across the 4 GiB boundary that answers other bytes
# LARGE_GIB sets the size for a quicker run by hand (default 8). It needs three times that free under its directory.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

GIB="${LARGE_GIB:-8}"
echo "=== Integration: storage SMB drive, a ${GIB} GiB file ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is not installed"; exit 0; }
daemon_isolate drvlarge
PY=""
trap daemon_stop EXIT
daemon_start "$BIN"
free_kib=$(df -Pk "$SOCKETLEY_TMPD" | awk 'NR == 2 {print $4}')
if [ "$free_kib" -lt $(( GIB * 3 * 1024 * 1024 + 2 * 1024 * 1024 )) ]; then
    echo "  SKIP: $(( free_kib / 1024 / 1024 )) GiB free under $SOCKETLEY_TMPD, $(( GIB * 3 + 2 )) GiB needed"; exit 0
fi
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol, which writes in place"; exit 0; }
drive_start large
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SIZE=$(( GIB << 30 ))
# The same bytes every run: AES-CTR of zeros under a fixed key.
openssl enc -aes-128-ctr -nosalt -K 000102030405060708090a0b0c0d0e0f -iv 00000000000000000000000000000000 \
    -in /dev/zero 2>/dev/null | head -c "$SIZE" > "$T/big.bin"
check "the source is ${GIB} GiB" "$(stat -c %s "$T/big.bin")" "$SIZE"

# expect FILE [OFF LEN BYTE]: the sha256 and the parts' ETag of FILE, with LEN bytes BYTE written at OFF.
expect() {
    python3 - "$@" <<'PY'
import hashlib, sys
path = sys.argv[1]
off = int(sys.argv[2]) if len(sys.argv) > 2 else -1
n = int(sys.argv[3]) if len(sys.argv) > 3 else 0
b = sys.argv[4].encode() if len(sys.argv) > 4 else b""
part = 8 << 20
whole, md5s, pos = hashlib.sha256(), [], 0
with open(path, "rb") as f:
    while True:
        chunk = bytearray(f.read(part))
        if not chunk:
            break
        lo, hi = max(off, pos), min(off + n, pos + len(chunk))
        if off >= 0 and lo < hi:
            chunk[lo - pos:hi - pos] = b * (hi - lo)
        whole.update(chunk)
        md5s.append(hashlib.md5(chunk).digest())
        pos += len(chunk)
print(whole.hexdigest(), '"%s-%d"' % (hashlib.md5(b"".join(md5s)).hexdigest(), len(md5s)))
PY
}
read -r want_sha want_etag < <(expect "$T/big.bin")
etag() { s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | awk -F': ' 'tolower($1) == "etag" {print $2}'; }

started=$(date +%s)
(cd "$T" && smbclient //127.0.0.1/fotos -p "$PS" -U "${KA}%${SA}" -m SMB3_11 -c "put big.bin big.bin" > "$T/put.out" 2>&1)
echo "  put of ${GIB} GiB over SMB: $(( $(date +%s) - started )) s"
check "S3 has the whole length" "$(s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2}')" "$SIZE"
check "and the ETag of its 8 MiB parts" "$(etag)" "$want_etag"
check "and every byte (S3 GET)" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$want_sha"
# Around 4 GiB, where a 32-bit offset wraps.
if [ "$GIB" -gt 4 ]; then
    edge=$(( 4 << 30 ))
    check "a range across 4 GiB is the source's" \
        "$(s3 "$ANN" -H "Range: bytes=$(( edge - 8 ))-$(( edge + 7 ))" "$U/fotos/big.bin" | od -An -tx1 | tr -d ' \n')" \
        "$(tail -c +$(( edge - 7 )) "$T/big.bin" | head -c 16 | od -An -tx1 | tr -d ' \n')"
fi

# One MiB written in place at three quarters, unaligned -- 6 GiB in, past 4 GiB, at 8 GiB: one part changes.
OFF=$(( SIZE / 4 * 3 + 12345 )); LEN=$(( 1 << 20 ))
"$PY" - "$PS" "$KA" "$SA" "$OFF" "$LEN" <<'PY'
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "big.bin")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE,
         FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"X" * int(sys.argv[5]), int(sys.argv[4]))
o.close()
PY
read -r want_sha2 want_etag2 < <(expect "$T/big.bin" "$OFF" "$LEN" X)
got=""
for _ in $(seq 1 100); do got=$(etag); [ "$got" = "$want_etag2" ] && break; sleep 0.2; done
check "after a change in place the ETag is the parts' again, one of them new" "$got" "$want_etag2"
check "and not the one before" "$([ "$got" != "$want_etag" ] && echo moved)" moved
check "and S3 GET is the source with the change, byte for byte" \
    "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$want_sha2"
check "and its length is the same" \
    "$(s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2}')" "$SIZE"
rm -f "$T/big.bin"
drive_done
