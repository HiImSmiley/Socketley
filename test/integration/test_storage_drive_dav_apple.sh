#!/usr/bin/env bash
# Integration test: the `._` files the macOS Finder writes beside a file over WebDAV (AppleDouble, RFC 1740 v2) are
# kept as that file's streams, as SMB's Mac clients keep the same data: its FinderInfo in AFP_AfpInfo (60 bytes), its
# resource fork in AFP_Resource. S3 lists no `._` object; smbclient sees the streams; a GET gives the AppleDouble back
# made of them; a DELETE takes them; one beside a file that is not there, or a body that is no AppleDouble, is refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the `._` file kept as an object of its own (S3 and Windows see it)
#   * the FinderInfo or the resource fork not reaching the streams SMB reads,
#     or the AppleDouble read back not made of them
#   * a DELETE leaving the streams, an orphan `._` taken, garbage taken
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV drive, macOS AppleDouble files as streams ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate davapple
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start davapple
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
dav "$ANN" -o /dev/null -X PUT --data-binary 'the file' "$U/~dav/fotos/a.txt"
code() { dav "$ANN" -o /dev/null -w '%{http_code}' "$@"; }

# An AppleDouble as the Finder writes it: the header, FinderInfo (type TEXT, creator ttxt) and a resource fork.
python3 - "$T/ad" <<'PYTHON'
import struct, sys
finder = b"TEXTttxt" + b"\x01\x00" + b"\x00" * 22
resource = b"resource fork bytes " * 20
hdr = struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X        ", 2)
at = 26 + 2 * 12
entries = struct.pack(">III", 9, at, len(finder)) + struct.pack(">III", 2, at + len(finder), len(resource))
open(sys.argv[1], "wb").write(hdr + entries + finder + resource)
PYTHON

check "a ._ file beside a file is taken" "$(code -X PUT --data-binary @"$T/ad" "$U/~dav/fotos/._a.txt")" 201
check "S3 lists no ._ object" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')" "<Key>a.txt</Key> "
info=$(smb "$ANN" fotos SMB3_11 'allinfo a.txt')
check "SMB sees its FinderInfo as AFP_AfpInfo" "$(grep -c 'AFP_AfpInfo:$DATA], 60 bytes' <<<"$info")" 1
check "and its resource fork as AFP_Resource" "$(grep -c 'AFP_Resource:$DATA], 400 bytes' <<<"$info")" 1
dav "$ANN" -o "$T/back" "$U/~dav/fotos/._a.txt"
check "a GET gives the AppleDouble back made of them" \
    "$(python3 - "$T/ad" "$T/back" <<'PYTHON'
import struct, sys
def parts(p):
    b = open(p, "rb").read()
    n = struct.unpack(">H", b[24:26])[0]
    out = {}
    for i in range(n):
        eid, off, ln = struct.unpack(">III", b[26 + 12 * i: 38 + 12 * i])
        out[eid] = b[off:off + ln][:32] if eid == 9 else b[off:off + ln]
    return out
a, b = parts(sys.argv[1]), parts(sys.argv[2])
print(a.get(9) == b.get(9) and a.get(2) == b.get(2))
PYTHON
)" True
check "a DELETE takes the streams" \
    "$(code -X DELETE "$U/~dav/fotos/._a.txt") $(smb "$ANN" fotos SMB3_11 'allinfo a.txt' | grep -c 'AFP_')" "204 0"
check "the file itself stays" "$(s3 "$ANN" "$U/fotos/a.txt")" "the file"
check "a ._ file beside no file is refused" "$(code -X PUT --data-binary @"$T/ad" "$U/~dav/fotos/._missing.txt")" 409
check "a body that is no AppleDouble is refused" "$(code -X PUT --data-binary 'not apple double' "$U/~dav/fotos/._a.txt")" 415

drive_done
