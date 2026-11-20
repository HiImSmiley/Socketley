#!/usr/bin/env bash
# Integration test: who the SMB drive lets in, and to what, judged as S3 and WebDAV judge the same user.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a wrong password, a user nobody knows, or a guest let in
#   * a user let into a bucket he may not list, or shown it as a share
#   * a user a policy lets read and list let write, rename or delete
#   * an object's ACL that SMB judges otherwise than S3 and WebDAV do: a
#     private object read by another user, or a granted one refused him
#   * a share the right user may use refused him
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, who may do what ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbauth
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbauth --shards 2

# ann's bucket, which a policy lets ben read and list and nothing more, and ann's library of objects with ACLs.
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'ann wrote this' "$U/fotos/ann.txt"
check "ben may read and list fotos" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT "$U/fotos?policy" -d \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/ben"},"Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::fotos","arn:aws:s3:::fotos/*"]}]}')" 204
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-object-ownership: ObjectWriter' "$U/akten"
check "ben may list akten" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT "$U/akten?policy" -d \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/ben"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::akten"}]}')" 204
s3 "$ANN" -o /dev/null -X PUT --data-binary geheim "$U/akten/geheim.txt"
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-grant-read: id="ben"' --data-binary offen "$U/akten/offen.txt"
echo "ben's" > "$T/ben.txt"

# ── signing in ──────────────────────────────────────────────────────────────
check "a wrong password is refused" \
    "$(smb "$KA:wrong-password-wrong-password-0000" fotos SMB3_11 ls | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "a user nobody knows is refused" \
    "$(smb "AKIANOBODY0000000000:$SA" fotos SMB3_11 ls | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "a guest is refused where no guests are taken" \
    "$(smbclient //127.0.0.1/fotos -p "$PS" -N -m SMB3_11 -c ls 2>&1 | grep -c 'ann.txt')" 0
check "and so is the guest account by name" \
    "$(smbclient //127.0.0.1/fotos -p "$PS" -U 'guest%' -m SMB3_11 -c ls 2>&1 | grep -c 'ann.txt')" 0
check "ann's own sign-in lists her file" "$(smb "$ANN" fotos SMB3_11 ls | grep -c 'ann.txt')" 1

# ── which shares ────────────────────────────────────────────────────────────
check "cid, whom nothing lets list fotos, is refused its tree" \
    "$(smb "$CID" fotos SMB3_11 ls | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1
check "and is shown no share of it" "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KC%$SC" -m SMB3_11 2>&1 | grep -cE '^\s+(fotos|akten)\s+Disk')" 0
check "ben is shown both shares the policies let him list" \
    "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KB%$SB" -m SMB3_11 2>&1 | grep -cE '^\s+(fotos|akten)\s+Disk')" 2

# ── read, but not write ─────────────────────────────────────────────────────
check "ben reads ann's file" "$(smb "$BEN" fotos SMB3_11 "get ann.txt $T/got.txt" >/dev/null; cat "$T/got.txt" 2>/dev/null)" "ann wrote this"
check "ben's put is refused" "$(smb "$BEN" fotos SMB3_11 "put $T/ben.txt ben.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "and stored nothing" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/ben.txt")" 404
check "ben's del is refused" "$(smb "$BEN" fotos SMB3_11 "del ann.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "ben's rename is refused" "$(smb "$BEN" fotos SMB3_11 "rename ann.txt taken.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "ben's mkdir is refused" "$(smb "$BEN" fotos SMB3_11 "mkdir neu" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "ann's file is where it was" "$(s3 "$ANN" "$U/fotos/ann.txt")" "ann wrote this"
check "ann herself writes" "$(smb "$ANN" fotos SMB3_11 "put $T/ben.txt by-ann.txt" >/dev/null; s3 "$ANN" "$U/fotos/by-ann.txt")" "ben's"

# ── object ACLs, the same over all three ────────────────────────────────────
check "S3 refuses ben the private file" "$(s3 "$BEN" -o /dev/null -w '%{http_code}' "$U/akten/geheim.txt")" 403
check "WebDAV refuses it too" "$(dav "$BEN" -o /dev/null -w '%{http_code}' "$U/~dav/akten/geheim.txt")" 403
check "and SMB" "$(smb "$BEN" akten SMB3_11 "get geheim.txt $T/geheim.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "SMB fetched none of it" "$(cat "$T/geheim.txt" 2>/dev/null | wc -c)" 0
check "S3 reads ben the granted file" "$(s3 "$BEN" "$U/akten/offen.txt")" offen
check "WebDAV too" "$(dav "$BEN" "$U/~dav/akten/offen.txt")" offen
check "and SMB" "$(smb "$BEN" akten SMB3_11 "get offen.txt $T/offen.txt" >/dev/null; cat "$T/offen.txt" 2>/dev/null)" offen
check "ann reads both over SMB" \
    "$(smb "$ANN" akten SMB3_11 "get geheim.txt $T/ag.txt; get offen.txt $T/ao.txt" >/dev/null; cat "$T/ag.txt" "$T/ao.txt" 2>/dev/null)" "geheimoffen"

drive_done
