#!/usr/bin/env bash
# Integration test: one bucket through S3, SMB and WebDAV at once: what one writes, renames or removes is what the
# other two read and list.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file written by one protocol that another does not read byte for byte
#   * a rename by SMB that S3 or WebDAV still shows under its old name, and
#     a WebDAV MOVE that SMB still shows so
#   * a removal by S3 that SMB or WebDAV still list, and one by SMB that S3
#     still serves
#   * a folder made by one that the others do not list as one
#   * the three listings of one folder disagreeing on its names
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, one bucket over S3, SMB and WebDAV ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate multiproto
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start multiproto --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

# The names directly in a folder, as each protocol lists them, sorted; a folder's with its slash.
list_s3() { s3 "$ANN" "$U/fotos?list-type=2&delimiter=/&prefix=$1" |
    grep -oE '<(Key|Prefix)>[^<]*' | cut -d'>' -f2 | grep -v "^$1\$" | sed "s|^$1||" | sort | tr '\n' ' '; }
list_dav() { dav "$ANN" -X PROPFIND -H 'Depth: 1' "$U/~dav/fotos/$1" |
    grep -o '<D:href>[^<]*' | cut -d'>' -f2 | sed "s|^/~dav/fotos/$1||" | grep -v '^$' |
    python3 -c 'import sys,urllib.parse; print(" ".join(sorted(urllib.parse.unquote(l.strip()) for l in sys.stdin)), end=" ")'; }
list_smb() { smb "$ANN" fotos SMB3_11 "cd /$1; ls" |
    awk '$2 ~ /^[DAHNSR]+$/ && $1 != "." && $1 != ".." { print ($2 ~ /D/) ? $1 "/" : $1 }' | sort | tr '\n' ' '; }

head -c 300000 /dev/urandom > "$T/s3.bin"
head -c 200000 /dev/urandom > "$T/smb.bin"
head -c 100000 /dev/urandom > "$T/dav.bin"

# ── written by each, read by the other two ──────────────────────────────────
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/s3.bin" "$U/fotos/from-s3.bin"
smb "$ANN" fotos SMB3_11 "put $T/smb.bin from-smb.bin" >/dev/null
dav "$ANN" -o /dev/null -T "$T/dav.bin" "$U/~dav/fotos/from-dav.bin"
check "S3's file over SMB" "$(smb "$ANN" fotos SMB3_11 "get from-s3.bin $T/a" >/dev/null; sha "$T/a")" "$(sha "$T/s3.bin")"
check "S3's file over WebDAV" "$(dav "$ANN" "$U/~dav/fotos/from-s3.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/s3.bin")"
check "SMB's file over S3" "$(s3 "$ANN" "$U/fotos/from-smb.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/smb.bin")"
check "SMB's file over WebDAV" "$(dav "$ANN" "$U/~dav/fotos/from-smb.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/smb.bin")"
check "WebDAV's file over S3" "$(s3 "$ANN" "$U/fotos/from-dav.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/dav.bin")"
check "WebDAV's file over SMB" "$(smb "$ANN" fotos SMB3_11 "get from-dav.bin $T/b" >/dev/null; sha "$T/b")" "$(sha "$T/dav.bin")"
# And back: SMB writes over the file S3 put, S3 reads SMB's bytes.
smb "$ANN" fotos SMB3_11 "put $T/dav.bin from-s3.bin" >/dev/null
check "SMB's write over S3's file is what S3 reads" "$(s3 "$ANN" "$U/fotos/from-s3.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/dav.bin")"

# ── folders ─────────────────────────────────────────────────────────────────
smb "$ANN" fotos SMB3_11 "mkdir by-smb" >/dev/null
dav "$ANN" -o /dev/null -X MKCOL "$U/~dav/fotos/by-dav/"
s3 "$ANN" -o /dev/null -X PUT --data-binary '' "$U/fotos/by-s3/"
want="by-dav/ by-s3/ by-smb/ from-dav.bin from-s3.bin from-smb.bin "
check "S3 lists the root" "$(list_s3 '')" "$want"
check "WebDAV lists it the same" "$(list_dav '')" "$want"
check "SMB lists it the same" "$(list_smb '')" "$want"

# ── renames crossing protocols ──────────────────────────────────────────────
smb "$ANN" fotos SMB3_11 "rename from-smb.bin by-smb/renamed.bin" >/dev/null
check "SMB's rename is S3's new key" "$(s3 "$ANN" "$U/fotos/by-smb/renamed.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/smb.bin")"
check "and WebDAV's" "$(dav "$ANN" -o /dev/null -w '%{http_code}' "$U/~dav/fotos/by-smb/renamed.bin")" 200
check "and neither has the old name" \
    "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/from-smb.bin") $(dav "$ANN" -o /dev/null -w '%{http_code}' "$U/~dav/fotos/from-smb.bin")" "404 404"
dav "$ANN" -o /dev/null -X MOVE -H "Destination: $U/~dav/fotos/by-dav/moved.bin" "$U/~dav/fotos/from-dav.bin"
check "WebDAV's MOVE is what SMB lists" "$(list_smb by-dav/)" "moved.bin "
check "and what SMB reads" "$(smb "$ANN" fotos SMB3_11 "get by-dav/moved.bin $T/c" >/dev/null; sha "$T/c")" "$(sha "$T/dav.bin")"
check "and the root no longer lists the old name to SMB" "$(list_smb '' | grep -c 'from-dav.bin')" 0

# ── removals crossing protocols ─────────────────────────────────────────────
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/from-s3.bin"
check "S3's removal is gone to SMB" "$(smb "$ANN" fotos SMB3_11 "get from-s3.bin $T/d" | grep -c NT_STATUS_OBJECT_NAME_NOT_FOUND)" 1
check "and to WebDAV" "$(dav "$ANN" -o /dev/null -w '%{http_code}' "$U/~dav/fotos/from-s3.bin")" 404
smb "$ANN" fotos SMB3_11 "del by-smb/renamed.bin" >/dev/null
check "SMB's removal is gone to S3" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/by-smb/renamed.bin")" 404
dav "$ANN" -o /dev/null -X DELETE "$U/~dav/fotos/by-dav/moved.bin"
check "WebDAV's removal is gone to SMB" "$(list_smb by-dav/)" ""

want="by-dav/ by-s3/ by-smb/ "
check "at the end S3 lists the root" "$(list_s3 '')" "$want"
check "and WebDAV agrees" "$(list_dav '')" "$want"
check "and SMB agrees" "$(list_smb '')" "$want"

drive_done
