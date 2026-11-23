#!/usr/bin/env bash
# Integration test: macOS's `._` files over WebDAV -- Finder over WebDAV keeps a file's Finder info, extended
# attributes and resource fork as an AppleDouble `._name` beside it; the storage takes it apart into the file's
# streams (AFP_AfpInfo, AFP_Resource, AFP_AppleDouble), which an SMB client sees, and gives it back byte for byte;
# S3 lists no `._` object; DELETE takes the streams, COPY copies them to another file, an AppleDouble of no file is
# 409 and one that is not an AppleDouble 415. A connection kept alive routes each request on its own: a share's
# path, then a bucket's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an AppleDouble given back otherwise than it came (Finder reads its labels and the attributes' offsets from it)
#   * a `._` object in a bucket's listing, or a stream an SMB client does not see
#   * the streams left behind by a DELETE, or not copied by a COPY
#   * a second request on a kept-alive connection routed to the share of the first
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV, macOS AppleDouble ._ files ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate davapple
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[docs]
bucket = fotos
prefix = sub/
SHARES
drive_start davapple --shares "$T/shares"
D="$U/~dav"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'in sub' "$U/fotos/sub/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'another' "$U/fotos/sub/c.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'at the top' "$U/fotos/top.txt"

# An AppleDouble as macOS writes it: the Finder's entry at 0x32 with its 32 bytes and an ATTR block of one extended
# attribute (offsets from the file's start), the resource fork behind it.
python3 - "$T/ad.bin" <<'PY'
import struct, sys
finder = b"TEXTttxt" + struct.pack(">H", 0x000C) + b"\0" * 22          # type, creator, label (orange)
name = b"com.apple.metadata:kMDItemWhereFroms\0"
value = b"bplist00\xa1\x01_\x10\x13https://example.com\x08\n\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x20"
resource = b"\0\0\x01\0\0\0\x01\0\0\0\0\0\0\0\0\x1e" + b"\0" * 240 + b"This resource fork is empty" + b"\0" * 3
hdr_at = 50 + 32
# ATTR header: 2 bytes of padding, magic, debug tag, total size, data start, data length, 3 reserved, flags, count.
entry_at = hdr_at + 2 + 36
entry_len = (11 + len(name) + 3) & ~3
data_at = entry_at + entry_len
attrs_len = data_at + len(value) - hdr_at
total = 50 + 32 + attrs_len
attrs = b"\0\0" + b"ATTR" + struct.pack(">IIII", 0x0F4AD9F0, total, data_at, len(value)) + b"\0" * 12 + struct.pack(">HH", 0, 1)
e = struct.pack(">IIHB", data_at, len(value), 0, len(name)) + name
attrs += e + b"\0" * (entry_len - len(e)) + value
assert len(attrs) == attrs_len
out = struct.pack(">II", 0x00051607, 0x00020000) + b"Mac OS X        " + struct.pack(">H", 2)
out += struct.pack(">III", 9, 50, 32 + len(attrs)) + struct.pack(">III", 2, 50 + 32 + len(attrs), len(resource))
out += finder + attrs + resource
open(sys.argv[1], "wb").write(out)
PY

check "PUT ._a.txt: taken" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$T/ad.bin" "$D/docs/._a.txt")" 201
dav "$ANN" -o "$T/ad.got" "$D/docs/._a.txt"
check "GET ._a.txt: byte for byte as it came" "$(sha "$T/ad.got")" "$(sha "$T/ad.bin")"
check "HEAD: its length" "$(dav "$ANN" -I "$D/docs/._a.txt" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2}')" "$(stat -c %s "$T/ad.bin")"
check "PROPFIND names it" "$(dav "$ANN" -X PROPFIND -H 'Depth: 0' -o /dev/null -w '%{http_code}' "$D/docs/._a.txt")" 207
check "S3 lists no ._ object" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -c '<Key>[^<]*\._')" 0
ai=$(smb "$ANN" docs SMB3 'allinfo a.txt')
check "an SMB client sees AFP_AfpInfo" "$(grep -cF 'stream: [:AFP_AfpInfo:$DATA], 60 bytes' <<<"$ai")" 1
check "and AFP_Resource of the resource fork's length" "$(grep -cF 'stream: [:AFP_Resource:$DATA], 286 bytes' <<<"$ai")" 1
check "the file itself is as it was" "$(s3 "$ANN" "$U/fotos/sub/a.txt")" "in sub"

check "COPY ._a.txt to ._c.txt: 201" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X COPY -H "Destination: $D/docs/._c.txt" "$D/docs/._a.txt")" 201
dav "$ANN" -o "$T/c.got" "$D/docs/._c.txt"
check "and c.txt has the same AppleDouble" "$(sha "$T/c.got")" "$(sha "$T/ad.bin")"
check "DELETE ._a.txt: 204" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X DELETE "$D/docs/._a.txt")" 204
check "and the streams are gone" "$(smb "$ANN" docs SMB3 'allinfo a.txt' | grep -c 'AFP_')" 0
check "the file stays" "$(s3 "$ANN" "$U/fotos/sub/a.txt")" "in sub"
check "c.txt's stay" "$(smb "$ANN" docs SMB3 'allinfo c.txt' | grep -c 'AFP_AfpInfo')" 1
check "an AppleDouble of no file is 409" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$T/ad.bin" "$D/docs/._nothing.txt")" 409
check "a ._ that is no AppleDouble is 415" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary 'not one' "$D/docs/._c.txt")" 415

# One connection: the share's path, then the bucket's (each routed on its own).
got=$(dav "$ANN" -w ' %{http_code} %{num_connects}\n' "$D/docs/a.txt" "$D/fotos/top.txt")
check "a kept-alive connection: the share's path, then the bucket's" "$got" "in sub 200 1
at the top 200 0"
drive_done
