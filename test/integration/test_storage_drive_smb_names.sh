#!/usr/bin/env bash
# Integration test: names one protocol takes and another cannot hold (audit R12-H6, R12-H7, S3, S4). Keys put over S3
# with an empty name ("/dbl"), a backslash, a colon and a last period leave an SMB folder listable: the empty one left
# out, the others listed as Services for Macintosh writes them and opened by that name; WebDAV refuses "..", an empty
# name and NUL as SMB does; "name::$DATA" is the file itself, and a named stream such as Windows' Zone.Identifier is
# refused rather than stored as a key.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a listing giving out every key's name as it is: one key "/dbl" makes the
#     whole folder NT_STATUS_INFO_LENGTH_MISMATCH, "a\b" makes it
#     NT_STATUS_INVALID_NETWORK_RESPONSE (before the fix)
#   * a name listed but not mapped back on open: "a\b" listed and not readable
#   * WebDAV storing "../x", "/dbl" or "a\0b" as keys (before the fix: 201)
#   * a stream stored as a key "f.txt:Zone.Identifier", visible to S3
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, names S3 and WebDAV take and SMB cannot hold ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbnames
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbnames
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
printf 'plain' > "$T/plain"
for k in ok.txt %2Fdbl a%5Cb q%3Ax trail. sub/inner.txt; do
    s3 "$ANN" -o /dev/null -T "$T/plain" "$U/fotos/$k"
done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'backslash' "$U/fotos/a%5Cb"

ls_out=$(smb "$ANN" fotos SMB3_11 'ls')
echo "$ls_out" | sed 's/^/  /'
check "the folder lists without an error" "$(echo "$ls_out" | grep -c 'NT_STATUS')" 0
check "with its plain file and its folder" "$(echo "$ls_out" | grep -cE '^  (ok\.txt|sub) ')" 2
# U+F026, U+F022, U+F029 in UTF-8: SFM's backslash, colon and last period.
check "a key's backslash is listed as SFM writes it" "$(echo "$ls_out" | grep -c $'a\xef\x80\xa6b')" 1
check "a colon and a last period too" "$(echo "$ls_out" | grep -cE $'q\xef\x80\xa2x|trail\xef\x80\xa9')" 2
check "and the key with an empty name is left out" "$(echo "$ls_out" | grep -cE '^  +(D|A|N) ')" 0
check "the mapped name opens the key it stands for" \
    "$(smb "$ANN" fotos SMB3_11 $'get a\xef\x80\xa6b '"$T/back" >/dev/null; cat "$T/back" 2>/dev/null)" backslash

# WebDAV builds its keys as SMB does.
dav_code() { curl -s -o /dev/null -w '%{http_code}' --path-as-is -u "$ANN" -X PUT --data-binary x "$U/~dav/fotos/$1"; }
check "WebDAV refuses a key through \"..\"" "$(dav_code '../fotos/dd1')" 400
check "and through an encoded one" "$(dav_code '%2e%2e/x')" 400
check "an empty name" "$(dav_code '/dbl2')" 400
check "a NUL" "$(dav_code 'a%00b')" 400
check "and takes a plain one" "$(dav_code 'dav-ok.txt')" 201
check "none of the refused was stored" \
    "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -oE '<Key>[^<]*</Key>' | grep -cE 'dd1|>\.\./|/x<|dbl2')" 0

# A file's streams: the unnamed $DATA one is the file, a named one no key.
printf 'zone' > "$T/zone"
# A named stream is the file's (test_storage_drive_smb_meta has them), kept beside it and not as a key.
check "a named stream is taken as the file's" \
    "$(smb "$ANN" fotos SMB3_11 "put $T/zone f.txt:Zone.Identifier" | grep -o 'NT_STATUS_[A-Z_]*' | head -1)" ""
smb "$ANN" fotos SMB3_11 "put $T/plain f.txt::\$DATA" >/dev/null
check "f.txt::\$DATA is f.txt" "$(s3 "$ANN" "$U/fotos/f.txt")" plain
check "and no key holds a colon of a stream" \
    "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -oE '<Key>[^<]*</Key>' | grep -c 'f.txt:')" 0
drive_done
