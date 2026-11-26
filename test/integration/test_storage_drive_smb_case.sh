#!/usr/bin/env bash
# Integration test: names looked up as Windows and macOS clients expect -- a name in another case finds the key, over
# four shards, a new name whose case-folded form is a key collides with it; a case-sensitive share and a share's
# prefix keep to their own.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a GET of docs\report.txt for the key Docs/Report.TXT that is not found (the lookup only exact)
#   * a folded lookup that finds the key on its own shard only, not the one another shard owns
#   * a CREATE_NEW of DOCS\report.TXT that makes a second key beside the first (no collision)
#   * two keys that differ only in case not listed both, or opened as each other
#   * a `case = sensitive` share that finds the other case anyway
#   * a rename onto another file's name in another case taken (two keys of one name), or a file's own rename into
#     another case refused
#   * a prefix share whose folded lookup reaches a key outside its prefix
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, names in another case ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbcase
trap daemon_stop EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos

[exact]
bucket = fotos
case   = sensitive

[sub]
bucket = fotos
prefix = inner/
SHARES
drive_start smbcase --shards 4 --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for i in $(seq 1 12); do
    s3 "$ANN" -o /dev/null -X PUT --data-binary "report $i" "$U/fotos/Docs/Report$i.TXT"
done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'upper' "$U/fotos/Twin.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'lower' "$U/fotos/twin.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'outside' "$U/fotos/Outside.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'inside' "$U/fotos/inner/Inside.txt"

# Twelve keys, so the four shards each own some: every one found in lower case.
found=0
for i in $(seq 1 12); do
    rm -f "$T/got"
    smb "$ANN" fotos SMB3 "get docs\\report$i.txt $T/got" >/dev/null
    [ "$(cat "$T/got" 2>/dev/null)" = "report $i" ] && found=$((found + 1))
done
check "docs\\reportN.txt finds Docs/ReportN.TXT on whichever of four shards owns it" "$found" 12
check "two keys differing only in case are both listed" "$(smb "$ANN" fotos SMB3 'ls' | grep -ciE '^ +twin\.txt ')" 2
smb "$ANN" fotos SMB3 "get Twin.txt $T/t1; get twin.txt $T/t2" >/dev/null
check "and each opened as itself" "$(cat "$T/t1") $(cat "$T/t2")" "upper lower"

collide() {
    "$PY" - "$PS" "$KA" "$SA" "$1" "$2" <<'PY'
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
from smbprotocol.exceptions import SMBResponseException
port, user, secret, share, name = sys.argv[1:6]
c = Connection(uuid.uuid4(), "127.0.0.1", int(port)); c.connect()
s = Session(c, user, secret); s.connect()
t = TreeConnect(s, rf"\\127.0.0.1\{share}"); t.connect()
o = Open(t, name)
try:
    o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_WRITE, FileAttributes.FILE_ATTRIBUTE_NORMAL,
             ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE)
    o.write(b"new", 0)
    o.close()
    print("created")
except SMBResponseException as e:
    print("0x%08x" % e.status)
PY
}
check "a new DOCS\\REPORT1.txt collides with Docs/Report1.TXT" "$(collide fotos 'DOCS\REPORT1.txt')" 0xc0000035
check "S3 still has one key of it" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=" | grep -oiE '<Key>docs/report1\.txt</Key>' | wc -l)" 1
check "a case-sensitive share makes the other case anew" "$(collide exact 'DOCS\REPORT2.txt')" created
check "a case-sensitive share does not find the other case" "$(smb "$ANN" exact SMB3 "get docs\\report3.txt $T/x" | grep -c NT_STATUS_OBJECT_NAME_NOT_FOUND)" 1
check "a prefix share finds its own key in another case" "$(smb "$ANN" sub SMB3 "get inside.txt $T/in" >/dev/null; cat "$T/in")" inside
check "and not one outside its prefix" "$(smb "$ANN" sub SMB3 "get ..\\outside.txt $T/o; get outside.txt $T/o" | grep -c NT_STATUS_OBJECT_NAME)" 2

# A rename onto another file's name in another case collides with it (MS-FSA 2.1.5.15.12); the file's own rename into
# another case is taken.
s3 "$ANN" -o /dev/null -X PUT --data-binary 'alpha' "$U/fotos/Alpha.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'beta' "$U/fotos/beta.txt"
check "a rename onto another file's name in another case collides" \
    "$(smb "$ANN" fotos SMB3 'rename beta.txt ALPHA.txt' | grep -c NT_STATUS_OBJECT_NAME_COLLISION)" 1
check "and leaves both files as they were" "$(s3 "$ANN" "$U/fotos/Alpha.txt") $(s3 "$ANN" "$U/fotos/beta.txt")" "alpha beta"
check "a file's own rename into another case is taken" \
    "$(smb "$ANN" fotos SMB3 'rename beta.txt Beta.txt' | grep -c NT_STATUS_; s3 "$ANN" "$U/fotos/Beta.txt")" "0
beta"
drive_done
