#!/usr/bin/env bash
# Integration test: a versioned bucket's past over SMB -- Previous Versions (FSCTL_SRV_ENUMERATE_SNAPSHOTS, which
# smbclient's allinfo asks), @GMT paths read and listed as the folder was then, the #recycle view (read, restored by
# renaming out, purged by deleting in it), and a user's saves within `versions` kept as one version.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no snapshot list, or one without a file's own versions
#   * an @GMT path that reads the latest version, or another one than was there at that time
#   * a listing at a time that shows a file made later, or not one deleted later
#   * a write to an @GMT path taken (it is the past: MEDIA_WRITE_PROTECTED)
#   * a rename refused in a bucket that keeps versions, or one that loses the old name's versions or the stream
#   * a renamed file whose Previous Versions stop at the rename (its versions under the old name not reached, or
#     not read from there), or whose old name shows in #recycle or the WebDAV trash as if it had been deleted
#   * a deleted file missing from #recycle, its bytes not the last ones, a rename out that does not bring it back
#     (S3 GET), a delete in #recycle that leaves a version behind
#   * a #recycle view in a bucket that keeps no versions, or anything written into it
#   * three saves in a minute kept as three versions by a share with the default window, or as one with versions = 0
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, the past of a versioned bucket ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbver
trap daemon_stop EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos

[every]
bucket   = fotos
versions = 0

[plain]
bucket = plain

[norecycle]
bucket       = fotos
no-recycle_name
SHARES
drive_start smbver --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/plain"
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/fotos?versioning"
versions_of() { s3 "$ANN" "$U/fotos?versions&prefix=$1" | grep -o '<Version>' | wc -l; }

s3 "$ANN" -o /dev/null -X PUT --data-binary 'first' "$U/fotos/doc.txt"
sleep 2.2
s3 "$ANN" -o /dev/null -X PUT --data-binary 'second' "$U/fotos/doc.txt"
sleep 2.2
s3 "$ANN" -o /dev/null -X PUT --data-binary 'later' "$U/fotos/later.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'gone soon' "$U/fotos/gone.txt"
sleep 2.2
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/gone.txt"

ai=$(smb "$ANN" fotos SMB3 'allinfo doc.txt')
mapfile -t snaps < <(grep -oE '@GMT-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{2}\.[0-9]{2}\.[0-9]{2}' <<<"$ai" | sort -u)
check "Previous Versions lists the file's two versions" "${#snaps[@]}" 2
old=${snaps[0]}; new=${snaps[1]}
check "the older @GMT path reads the first version" "$(smb "$ANN" fotos SMB3 "get $old\\doc.txt $T/o" >/dev/null; cat "$T/o")" first
check "the newer one the second" "$(smb "$ANN" fotos SMB3 "get $new\\doc.txt $T/n" >/dev/null; cat "$T/n")" second
lst=$(smb "$ANN" fotos SMB3 "ls $old\\*")
check "a listing at the first time has doc.txt" "$(grep -c ' doc.txt ' <<<"$lst")" 1
check "and not a file made after it" "$(grep -c ' later.txt ' <<<"$lst")" 0
gl=$(smb "$ANN" fotos SMB3 'allinfo later.txt' | grep -oE '@GMT-[0-9.-]+' | sort -u | tail -1)
check "a file deleted later is in the listing of a time before" "$(smb "$ANN" fotos SMB3 "ls $gl\\*" | grep -c ' gone.txt ')" 1
echo x > "$T/x"
check "a write into the past is refused" "$(smb "$ANN" fotos SMB3 "put $T/x $old\\doc.txt" | grep -cE 'NT_STATUS_(MEDIA_WRITE_PROTECTED|ACCESS_DENIED)')" 1

# The recycle view.
check "the share's root shows #recycle" "$(smb "$ANN" fotos SMB3 'ls' | grep -c ' #recycle ')" 1
check "it lists the deleted file" "$(smb "$ANN" fotos SMB3 'ls #recycle\*' | grep -c ' gone.txt ')" 1
check "whose bytes are its last" "$(smb "$ANN" fotos SMB3 "get #recycle\\gone.txt $T/g" >/dev/null; cat "$T/g")" "gone soon"
check "nothing is written into it" "$(smb "$ANN" fotos SMB3 "put $T/x #recycle\\new.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
smb "$ANN" fotos SMB3 'rename #recycle\gone.txt back.txt' >/dev/null
check "renamed out of it, the file is back under the new name" "$(s3 "$ANN" "$U/fotos/back.txt")" "gone soon"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/later.txt"
smb "$ANN" fotos SMB3 'del #recycle\later.txt' >/dev/null
check "deleted in it, no version of it is left" "$(versions_of later.txt)" 0
check "a bucket without versions has no #recycle" "$(smb "$ANN" plain SMB3 'ls' | grep -c '#recycle')" 0
check "no-recycle_name hides it" "$(smb "$ANN" norecycle SMB3 'ls' | grep -c '#recycle')" 0

# A rename in a bucket that keeps versions: the new name is the file, with its stream; the old name's versions stay.
echo "early" > "$T/re"; echo "renamed" > "$T/rn"; echo "its stream" > "$T/rs"
# Over S3, which a drive's window of saves (versions =) does not fold into the next save.
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/re" "$U/fotos/before.txt"
sleep 2.2
smb "$ANN" fotos SMB3 "put $T/rn before.txt; put $T/rs before.txt:note" >/dev/null
rn=$(smb "$ANN" fotos SMB3 'rename before.txt after.txt')
check "a rename in a bucket that keeps versions is taken" "$(grep -c NT_STATUS_ <<<"$rn")" 0
check "the new name has the file" "$(s3 "$ANN" "$U/fotos/after.txt")" renamed
check "the old name is gone over S3" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/before.txt")" 404
check "and keeps its version behind a delete marker" "$([ "$(versions_of before.txt)" -ge 1 ] && echo kept)" kept
check "the stream went with the file" "$(rm -f "$T/rs2"; smb "$ANN" fotos SMB3 "get after.txt:note $T/rs2" >/dev/null; cat "$T/rs2" 2>/dev/null)" "its stream"
# Its past goes with it (share_P76 8.2.3): Previous Versions of the new name reach the versions kept under the old.
mapfile -t rsnaps < <(smb "$ANN" fotos SMB3 'allinfo after.txt' | grep -oE '@GMT-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{2}\.[0-9]{2}\.[0-9]{2}' | sort -u)
check "Previous Versions of the renamed file reach back past the rename" "$([ "${#rsnaps[@]}" -ge 2 ] && echo yes || echo "${#rsnaps[@]}")" yes
check "its oldest @GMT path reads what it held under the old name" "$(rm -f "$T/re2"; smb "$ANN" fotos SMB3 "get ${rsnaps[0]:-none}\\after.txt $T/re2" >/dev/null; cat "$T/re2" 2>/dev/null)" early
check "a renamed file is not in #recycle" "$(smb "$ANN" fotos SMB3 'ls #recycle\*' | grep -c ' before.txt ')" 0
check "nor in the WebDAV trash" "$(dav "$ANN" "$U/~dav/fotos/?trash" | grep -c 'before.txt')" 0

# A user's saves within the window keep one version; versions = 0 keeps each.
for i in 1 2 3; do echo "save $i" > "$T/s"; smb "$ANN" fotos SMB3 "put $T/s saved.txt" >/dev/null; done
# The save before is let go after the commit is answered (summarize), so it may still be listed a moment.
for _ in $(seq 1 25); do [ "$(versions_of saved.txt)" = 1 ] && break; sleep 0.2; done
check "three saves in seconds through a share with the default window: one version" "$(versions_of saved.txt)" 1
for i in 1 2 3; do echo "save $i" > "$T/s"; smb "$ANN" every SMB3 "put $T/s each.txt" >/dev/null; done
check "through versions = 0: three" "$(versions_of each.txt)" 3
check "the latest is the last save" "$(s3 "$ANN" "$U/fotos/saved.txt")" "save 3"
drive_done
