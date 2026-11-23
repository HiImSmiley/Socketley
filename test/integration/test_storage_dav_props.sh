#!/usr/bin/env bash
# Integration test: WebDAV on the file layer -- PROPPATCH kept (a dead property as text, Windows' Win32 times and
# attributes into the file's header, where SMB reads them), PROPFIND giving them back, a rename keeping them, a
# folder's quota properties, OPTIONS saying classes 1, 2 and 3, and a folder COPY of a file past the 256 MiB the
# old copy held in memory.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a PROPPATCH answered 207 and kept nowhere: PROPFIND without the property
#   * a property removed that stays, one set again that keeps the old value
#   * a MOVE that loses a file's properties
#   * Win32CreationTime accepted and not the creation time SMB's allinfo gives
#   * a folder's PROPFIND without quota-available-bytes / quota-used-bytes under a bucket quota
#   * OPTIONS without DAV 3
#   * a folder COPY refused or cut short for a file over 256 MiB
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV, properties kept on the file layer ==="
daemon_isolate davprops
trap daemon_stop EXIT
daemon_start "$BIN"
DRIVE_ANN_ADMIN=1 drive_start davprops
D="$U/~dav/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'hello' "$U/fotos/doc.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary '' "$U/fotos/folder/"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'in folder' "$U/fotos/folder/f.txt"

pp() { dav "$ANN" -o "$T/pp.out" -w '%{http_code}' -X PROPPATCH -H 'Content-Type: application/xml' --data "$2" "$D/$1"; }
pf() { dav "$ANN" -X PROPFIND -H 'Depth: 0' "$D/$1"; }
check "PROPPATCH of a dead property is 207" "$(pp doc.txt '<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><x:colour xmlns:x="urn:test">blue</x:colour></D:prop></D:set></D:propertyupdate>')" 207
check "PROPFIND gives it back" "$(pf doc.txt | grep -c '>blue</')" 1
pp doc.txt '<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><x:colour xmlns:x="urn:test">green</x:colour></D:prop></D:set></D:propertyupdate>' >/dev/null
check "set again, the new value" "$(pf doc.txt | grep -c '>green</')" 1
check "and not the old one" "$(pf doc.txt | grep -c '>blue</')" 0
dav "$ANN" -o /dev/null -X MOVE -H "Destination: $D/moved.txt" "$D/doc.txt"
check "a MOVE keeps it" "$(pf moved.txt | grep -c '>green</')" 1
pp moved.txt '<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop><x:colour xmlns:x="urn:test"/></D:prop></D:remove></D:propertyupdate>' >/dev/null
check "removed, it is gone" "$(pf moved.txt | grep -c 'green')" 0

# Windows' WebDAV client sets the creation time; SMB reads it as the file's.
check "PROPPATCH of Win32CreationTime is 207" "$(pp moved.txt '<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32CreationTime>Tue, 01 Jan 2019 10:00:00 GMT</Z:Win32CreationTime><Z:Win32FileAttributes>00000021</Z:Win32FileAttributes></D:prop></D:set></D:propertyupdate>')" 207
if command -v smbclient >/dev/null 2>&1; then
    ai=$(smb "$ANN" fotos SMB3 'allinfo moved.txt')
    check "SMB's allinfo gives that creation time" "$(grep -i '^create_time' <<<"$ai" | grep -c 'Jan  1 .*2019')" 1
    check "and the attributes (archive and read-only)" "$(grep -i '^attributes' <<<"$ai" | grep -cE 'R.*A|A.*R')" 1
fi

# A folder's quota, under a bucket quota of 100 MiB.
s3 "$ANN" -o /dev/null -X PUT --data '<BucketQuota><MaxBytes>104857600</MaxBytes></BucketQuota>' "$U/fotos?quota"
fq=$(dav "$ANN" -X PROPFIND -H 'Depth: 0' "$D/folder/")
check "a folder's PROPFIND gives quota-available-bytes" "$(grep -oE 'quota-available-bytes>[0-9]+' <<<"$fq" | grep -oE '[0-9]+$' | awk '{print ($1 > 104000000 && $1 <= 104857600) ? "yes" : "no " $1}')" yes
check "and quota-used-bytes" "$(grep -oE 'quota-used-bytes>[0-9]+' <<<"$fq" | grep -oE '[0-9]+$' | awk '{print ($1 > 0) ? "yes" : "no"}')" yes
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos?quota"

check "OPTIONS says DAV 1, 2 and 3" "$(dav "$ANN" -I -X OPTIONS "$D/" | tr -d '\r' | awk -F': ' 'tolower($1) == "dav" {print $2}' | grep -c '3')" 1

# A folder COPY of a file of 300 MiB, which the copy that held a file in memory refused past 256 MiB.
head -c $((300 << 20)) /dev/zero > "$T/big.bin"
s3 "$ANN" -o /dev/null -X PUT -T "$T/big.bin" "$U/fotos/folder/big.bin"
code=$(dav "$ANN" -o /dev/null -w '%{http_code}' -X COPY -H "Destination: $D/copy/" "$D/folder/")
check "a folder COPY with a 300 MiB file is made" "$code" 201
check "the big file whole" "$(s3 "$ANN" -I "$U/fotos/copy/big.bin" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2}')" $((300 << 20))
check "and the rest of the folder" "$(s3 "$ANN" "$U/fotos/copy/f.txt")" "in folder"
rm -f "$T/big.bin"
drive_done
