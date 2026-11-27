#!/usr/bin/env bash
# Integration test: Windows' mark of a downloaded file, the named stream Zone.Identifier, over SMB. Small as Windows
# writes it (a zone, some 26 bytes) it is kept in the file's header, not as a file of the stream area: Explorer and
# Office ask it of every file they open, and the header is read anyway. One a browser gave its URLs outgrows the
# header and is a stream of the area, and the header's copy goes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a small Zone.Identifier written to the stream area (a file there), or not read back
#   * the mark lost by a rename of the file, or not listed among its streams
#   * a larger one written over it read back as the small one the header still held
#   * a small one written over a large one leaving the stream area's copy behind
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file's Zone.Identifier ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbzone
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbzone
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'downloaded' "$U/fotos/setup.exe"
area() { find "$T/d/fotos/streams" -type f 2>/dev/null | wc -l; }
zone_of() { rm -f "$T/z"; smb "$ANN" fotos SMB3 "get $1:Zone.Identifier $T/z" >/dev/null; cat "$T/z" 2>/dev/null; }

printf '[ZoneTransfer]\r\nZoneId=3\r\n' > "$T/small"
before=$(area)
smb "$ANN" fotos SMB3 "put $T/small setup.exe:Zone.Identifier" >/dev/null
check "a small Zone.Identifier is read back" "$(zone_of setup.exe | tr -d '\r' | tr '\n' ' ')" "[ZoneTransfer] ZoneId=3 "
check "and is no file of the stream area" "$(( $(area) - before ))" 0
check "the file's streams list it" "$(smb "$ANN" fotos SMB3 'allinfo setup.exe' | grep -c 'Zone.Identifier')" 1
smb "$ANN" fotos SMB3 'rename setup.exe installer.exe' >/dev/null
check "a rename takes it along" "$(zone_of installer.exe | tr -d '\r' | tr '\n' ' ')" "[ZoneTransfer] ZoneId=3 "
check "the bytes of the file are untouched" "$(s3 "$ANN" "$U/fotos/installer.exe")" downloaded

# With its URLs it outgrows the header.
{ printf '[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/'; head -c 200 /dev/zero | tr '\0' 'a'; printf '\r\n'; } > "$T/large"
smb "$ANN" fotos SMB3 "put $T/large installer.exe:Zone.Identifier" >/dev/null
check "a larger one written over it is read back whole, not the small one" "$(zone_of installer.exe | wc -c)" "$(wc -c < "$T/large")"
check "and is a file of the stream area" "$([ "$(area)" -gt "$before" ] && echo yes)" yes
smb "$ANN" fotos SMB3 "put $T/small installer.exe:Zone.Identifier" >/dev/null
check "small again, it is the small one" "$(zone_of installer.exe | wc -c)" "$(wc -c < "$T/small")"
# The area's copy goes once the header has the stream, a moment after the close is answered.
for _ in $(seq 1 30); do [ "$(area)" = "$before" ] && break; sleep 0.1; done
check "and the stream area's copy is gone" "$(( $(area) - before ))" 0
drive_done
