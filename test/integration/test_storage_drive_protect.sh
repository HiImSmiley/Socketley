#!/usr/bin/env bash
# Integration test: what a share file protects its files with -- the audit (audit = writes|all|off and the
# `audit` verb), worm (a file written cannot be overwritten, renamed or removed while its retention holds), and the
# policies veto, extensions_denied, hide_dot, max_file and home -- each driven over SMB as a client drives it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the audit's P2 actions missing: no create/write/rename/remove line, no read line with audit = all
#   * no-audit ignored: lines for its share
#   * worm not held: a second put, a rename or a removal of a held file going through, or not audited
#   * the retention not set: no COMPLIANCE retention on the version
#   * a held file in a bucket without versions replaced past the share: an S3 PUT or a CopyObject over it taken
#   * veto not applied: a vetoed name listed or made; extensions_denied: a .exe written
#   * hide_dot not shown: a dot file without the H attribute; max_file: a file past it written
#   * home not made the user's folder: ann's files outside ann/
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, audit, worm and the share file's policies ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate drprotect
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[akten]
bucket = archiv
write = *
audit = all
worm = 1d
[ablage]
bucket = fotos
prefix = ablage/
write = *
veto = .DS_Store, *.tmp
extensions_denied = exe
hide_dot
max_file = 1M
[still]
bucket = fotos
prefix = still/
write = *
no-audit
[heim]
bucket = fotos
prefix = heim/
write = *
home
[siegel]
bucket = siegel
write = *
worm = 1d
SHARES
drive_start drprotect --shares "$T/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-bucket-object-lock-enabled: true' "$U/archiv"
s3 "$ANN" -o /dev/null -X PUT "$U/siegel"
echo 'eins' > "$T/a.txt"
echo 'zwei' > "$T/b.txt"
audit() { "$BIN" drprotect audit 500 --json; }

# The audit: what was made, written, renamed, read and removed, with who and how.
smb "$BEN" still SMB3_11 "put $T/a.txt quiet.txt; rm quiet.txt" >/dev/null
smb "$BEN" ablage SMB3_11 "put $T/a.txt a.txt; rename a.txt c.txt; get c.txt $T/got.txt; rm c.txt" >/dev/null
sleep 1
check "a file made is audited as create, with its user and protocol" \
    "$(audit | grep '"action":"create"' | grep '"key":"ablage/a.txt"' | grep -c "\"user\":\"ben\".*\"principal\":\"$KB\".*\"protocol\":\"smb\"")" 1
check "its rename and its removal" \
    "$(audit | grep -cE '"action":"(rename|remove)".*"key":"ablage/(a|c)\.txt"')" 2
check "no-audit writes nothing of its share" "$(audit | grep -c 'still/quiet')" 0

# worm: written once, then held.
smb "$BEN" akten SMB3_11 "put $T/a.txt beleg.txt" >/dev/null
sleep 1
check "the version is held by a COMPLIANCE retention" \
    "$(s3 "$ANN" "$U/archiv/beleg.txt?retention" | grep -c '<Mode>COMPLIANCE</Mode>')" 1
check "an overwrite is refused" "$(smb "$BEN" akten SMB3_11 "put $T/b.txt beleg.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "a rename is refused" "$(smb "$BEN" akten SMB3_11 'rename beleg.txt other.txt' | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "a removal is refused" "$(smb "$BEN" akten SMB3_11 'rm beleg.txt' | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "and the file is as it was" "$(s3 "$ANN" "$U/archiv/beleg.txt")" "eins"
check "every refusal is audited" "$(audit | grep -c '"action":"worm_refused"')" 3
# A bucket without versions has no version to keep beside a new one: the held file is not replaced past the share either.
smb "$BEN" siegel SMB3_11 "put $T/a.txt beleg.txt" >/dev/null
s3 "$ANN" -o /dev/null -X PUT --data-binary 'anders' "$U/fotos/quelle.txt"
sleep 1
check "in a bucket without versions, an S3 PUT over a held file is refused" \
    "$(printf 'over' | s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary @- "$U/siegel/beleg.txt")" 403
check "and so is a CopyObject onto it" \
    "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT -H 'x-amz-copy-source: /fotos/quelle.txt' "$U/siegel/beleg.txt")" 403
check "and the file is as it was" "$(s3 "$ANN" "$U/siegel/beleg.txt")" "eins"
check "audit = all audits a read" \
    "$(smb "$BEN" akten SMB3_11 "get beleg.txt $T/r.txt" >/dev/null; sleep 1; audit | grep -c '"action":"read".*"key":"beleg.txt"')" 1

# veto, extensions_denied, hide_dot, max_file.
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/ablage/.DS_Store"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/ablage/.profile"
check "a vetoed name is not listed" "$(smb "$BEN" ablage SMB3_11 'ls' | grep -c 'DS_Store')" 0
check "nor made" "$(smb "$BEN" ablage SMB3_11 "put $T/a.txt x.tmp" | grep -cE 'NT_STATUS_(ACCESS_DENIED|OBJECT_NAME_NOT_FOUND)')" 1
check "a denied ending is not written" "$(smb "$BEN" ablage SMB3_11 "put $T/a.txt run.exe" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "a dot name is shown hidden" "$(smb "$BEN" ablage SMB3_11 'ls' | grep '\.profile' | grep -c ' AH \| H ')" 1
head -c 2000000 /dev/zero > "$T/big.bin"
check "a file past max_file is refused" \
    "$(smb "$BEN" ablage SMB3_11 "put $T/big.bin big.bin" | grep -cE 'NT_STATUS_(FILE_TOO_LARGE|DISK_FULL)')" 1

# home: each user's share is the folder of its name.
smb "$ANN" heim SMB3_11 "put $T/a.txt mine.txt" >/dev/null
check "ann's file is in a folder of her own, not the share's root" \
    "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=heim/" | grep -oE '<Key>heim/[^<]*</Key>' | sed 's/<[^>]*>//g' | grep -cE '^heim/[^/]+/mine\.txt$')" 1
check "and ben does not see it in his" "$(smb "$BEN" heim SMB3_11 'ls' | grep -c mine.txt)" 0
drive_done
