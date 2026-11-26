#!/usr/bin/env bash
# Integration test: --shares, the share file of the network drives. Its shares are what SMB offers, each named as the
# file says, of a bucket or a folder of one, read-only, hidden from the list or offered only to the addresses it names;
# a bucket the file does not name is no share. A change to the file is offered within seconds, and a version that is
# wrong leaves the shares before it in force and says so in the log. create refuses a file that is wrong, by its line.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the file not read: every bucket listed as before, under its own name
#   * a setting dropped on the way to SMB: a hidden share listed, a read-only
#     one written, a folder's share showing the bucket's root
#   * `from` not applied: a share named for 10.0.0.0/8 reached from 127.0.0.1
#   * the file read once: a share added later never offered
#   * a broken version taken: the shares gone after a bad edit
#   * a share's rights not given: ben refused the folder the share lets him
#     read, cid refused the write it lets him make
#   * a share's rights given too widely: ben writing where he may only read,
#     ben reading the same object over S3, or reading what a policy denies him
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, the share file of --shares ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbshares
trap 'daemon_stop' EXIT
daemon_start "$BIN"
F="$SOCKETLEY_TMPD/shares"

# create refuses a file that is wrong, by its line.
printf '[fotos]\nread_only = maybe\n' > "$F"
out=$("$BIN" create storage badshares -p $((SL_PORT_BASE + 1941)) --dir "$SOCKETLEY_TMPD/bad" --anonymous --shares "$F" 2>&1)
check "create refuses a share file that is wrong, naming the line" \
    "$(echo "$out" | grep -c 'line 2: read_only is a switch written as a bare word (read_only to turn it on), not read_only = maybe')" 1

cat > "$F" <<'SHARES'
# The family's photos, and the club's scans read-only and unlisted.
[Fotos]
comment = Family photos

[eingang]
bucket     = verein
prefix     = scans/
read_only
no-browseable

[privat]
bucket = fotos
from   = 10.0.0.0/8

[team]
bucket = fotos
prefix = team/
read   = ben
write  = cid
SHARES
drive_start smbshares --shares "$F"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/verein"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'scan' "$U/verein/scans/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'other' "$U/verein/other.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'team doc' "$U/fotos/team/doc.txt"
list() { smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3_11 2>&1; }
names() { list | sed -n 's/^\s\+\([^ ]\+\)\s\+Disk.*/\1/p' | sort | tr '\n' ' '; }
check "the list holds the file's listed shares, by its names, and no other bucket" "$(names)" "Fotos team "
check "with the comment it gives" "$(list | grep -c 'Fotos.*Disk.*Family photos')" 1
check "a hidden share is reached by its name, its folder the root" \
    "$(smb "$ANN" eingang SMB3_11 'ls' | grep -oE ' (a|other)\.txt ' | tr -d ' ' | tr '\n' ' ')" "a.txt "
echo new > "$SOCKETLEY_TMPD/new.txt"
check "and takes no write, being read-only" \
    "$(smb "$ANN" eingang SMB3_11 "put $SOCKETLEY_TMPD/new.txt new.txt" | grep -cE 'NT_STATUS_(MEDIA_WRITE_PROTECTED|ACCESS_DENIED)')" 1
check "a share offered to 10.0.0.0/8 alone is no share from 127.0.0.1" \
    "$(smb "$ANN" privat SMB3_11 'ls' | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1
check "nor is a bucket the file does not name" \
    "$(smb "$ANN" verein SMB3_11 'ls' | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1

# Rights a share gives: ben, who may not list ann's bucket, reads its team/ through the share and writes nothing; cid
# writes there; neither gains anything over S3, and a policy's Deny still refuses.
check "a user the share lets read sees it in his list" \
    "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KB%$SB" -m SMB3_11 2>&1 | grep -cE '^\s+team\s+Disk')" 1
check "and reads its file" "$(smb "$BEN" team SMB3_11 "get doc.txt $SOCKETLEY_TMPD/got.txt" >/dev/null; cat "$SOCKETLEY_TMPD/got.txt" 2>/dev/null)" "team doc"
check "and writes nothing there" \
    "$(smb "$BEN" team SMB3_11 "put $SOCKETLEY_TMPD/new.txt ben.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "a user the share lets write writes there" \
    "$(smb "$CID" team SMB3_11 "put $SOCKETLEY_TMPD/new.txt cid.txt" | grep -c NT_STATUS; s3 "$ANN" "$U/fotos/team/cid.txt")" "0
new"
check "the share gives nothing over S3" "$(s3 "$BEN" -o /dev/null -w '%{http_code}' "$U/fotos/team/doc.txt")" 403
s3 "$ANN" -o /dev/null -X PUT --data-binary '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"ben"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::fotos/team/*"}]}' "$U/fotos?policy"
rm -f "$SOCKETLEY_TMPD/got.txt"
check "and a policy's Deny refuses what the share would give" \
    "$(smb "$BEN" team SMB3_11 "get doc.txt $SOCKETLEY_TMPD/got.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos?policy"

# A share added to the file is offered within seconds; the mtime moves a second on, so the change is seen.
printf '\n[verein]\n' >> "$F"
touch -d '+2 seconds' "$F"
for _ in $(seq 1 40); do [ "$(names)" = "Fotos team verein " ] && break; sleep 0.1; done
check "a share added to the file is offered without a restart" "$(names)" "Fotos team verein "

# A version that is wrong keeps the shares before it, and the log says why.
printf '[Fotos]\nencrypt = required\n' > "$F"
touch -d '+4 seconds' "$F"
for _ in $(seq 1 40); do names >/dev/null; grep -q 'shares read before stay' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
check "a broken version is refused in the log, naming its line" \
    "$(grep -q 'line 2: encrypt is not taken yet.*the shares read before stay' "$SOCKETLEY_DLOG" && echo yes)" yes
check "and the shares before it stay" "$(names)" "Fotos team verein "

# The dashboard's editor writes the file through the runtime's share-file verb: taken only whole, a wrong text never
# written and its line said; a right one replaces the file, keeps its mode, and is offered at once.
chmod 640 "$F"
before=$(sha "$F")
out=$("$BIN" smbshares share-file --set "$(printf '[neu]\nbucket = fotos\nwrite = *\nbogus = 1\n')" 2>&1)
check "a wrong text through share-file is refused, naming its line" "$(grep -c 'line 4' <<<"$out")" 1
check "and the file is not touched" "$(sha "$F")" "$before"
"$BIN" smbshares share-file --set "$(printf '[neu]\nbucket = fotos\nwrite = *\n')" > "$T/set.out" 2>&1
check "a right one is written" "$("$BIN" smbshares share-file 2>&1 | head -1)" "[neu]"
check "with the file's mode kept" "$(stat -c %a "$F")" 640
for _ in $(seq 1 40); do [ "$(names)" = "neu " ] && break; sleep 0.1; done
check "and offered without a restart" "$(names)" "neu "
drive_done
