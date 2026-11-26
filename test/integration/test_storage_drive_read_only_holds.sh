#!/usr/bin/env bash
# Integration test: a share that is read only changes nothing, by any protocol and whatever its user may do to the
# bucket elsewhere. SMB took FILE_DELETE_ON_CLOSE with MAXIMUM_ALLOWED on a read-only share (MAXIMUM_ALLOWED counts as
# no write there, and satisfied the option's need of DELETE), so the CLOSE removed the file; and FTP asked the share's
# `read_only` nowhere, so the bucket's owner stored, removed and renamed through it, and a guest wrote to a guest share
# without `write = *`.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * DELETE_ON_CLOSE granted on a read-only share: the CREATE answered SUCCESS and the file gone after its CLOSE
#   * the same of a named stream's open
#   * the refusal taking the share's writable twin: the same CREATE refused where the share may be written
#   * FTP writing through a read-only share: STOR, DELE, MKD and a rename answered 2xx, the bucket changed
#   * a guest's FTP upload to a guest share that names no `write = *`
#   * the refusal taking reads: a file of the read-only share not read
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a read-only share changes nothing ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate rohold
trap 'daemon_stop' EXIT
daemon_start "$BIN"
PF=$((SL_PORT_BASE + 1934)); PLO=$((SL_PORT_BASE + 1935)); PHI=$((SL_PORT_BASE + 1938))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
ftp_ports = $PLO-$PHI

[archiv]
bucket = fotos
read_only
from = 127.0.0.0/8

[arbeit]
bucket = fotos
from = 127.0.0.0/8

[gast]
bucket = fotos
guest
SHARES
drive_start rohold --anonymous --shares "$SOCKETLEY_TMPD/shares" --ftp "127.0.0.1:$PF"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for f in a.txt b.txt c.txt d.txt; do s3 "$ANN" -o /dev/null -X PUT --data-binary "kept $f" "$U/fotos/$f"; done
has() { s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/$1"; }

# ── SMB: DELETE_ON_CLOSE with MAXIMUM_ALLOWED, by the bucket's owner ──
export PS KA SA HERE
"$PY" - > "$T/smb.out" 2>&1 <<'PYTHON'
import os, sys
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import Drive
from smbprotocol.open import CreateDisposition, CreateOptions
MAXIMUM = 0x02000000
DOC = CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE
ro = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "archiv")
print("ro maximum+doc %08x" % ro.status_of_open("a.txt", access=MAXIMUM, options=DOC))
print("ro read+doc %08x" % ro.status_of_open("a.txt", access=0x00120089, options=DOC))
print("ro stream maximum+doc %08x" % ro.status_of_open("b.txt:s", access=MAXIMUM, options=DOC,
                                                       disposition=CreateDisposition.FILE_OPEN_IF))
print("ro maximum %08x" % ro.status_of_open("a.txt", access=MAXIMUM))
rw = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "arbeit")
print("rw maximum+doc %08x" % rw.status_of_open("d.txt", access=MAXIMUM, options=DOC))
PYTHON
sed 's/^/  /' "$T/smb.out"
# STATUS_ACCESS_DENIED 0xc0000022
check "SMB refuses DELETE_ON_CLOSE with MAXIMUM_ALLOWED on a read-only share" "$(grep -c '^ro maximum+doc c0000022' "$T/smb.out")" 1
check "and with read access, which grants no DELETE" "$(grep -c '^ro read+doc c0000022' "$T/smb.out")" 1
check "and of a named stream" "$(grep -c '^ro stream maximum+doc c0000022' "$T/smb.out")" 1
check "MAXIMUM_ALLOWED alone still opens the file there" "$(grep -c '^ro maximum 00000000' "$T/smb.out")" 1
check "the files of the read-only share are still there" "$(has a.txt) $(has b.txt)" "200 200"
check "where the share may be written the same CREATE is taken" "$(grep -c '^rw maximum+doc 00000000' "$T/smb.out")" 1
check "and its CLOSE removed the file" "$(has d.txt)" 404

# ── FTP: the owner through the read-only share, and a guest where no write = * ──
ftp() { local who=$1; shift; curl -s -m 30 -u "$who" "$@"; }
echo new > "$T/new"
check "FTP reads a file of the read-only share" "$(ftp "$KA:$SA" "ftp://127.0.0.1:$PF/archiv/c.txt")" "kept c.txt"
ftp "$KA:$SA" -T "$T/new" "ftp://127.0.0.1:$PF/archiv/new.txt" >/dev/null; rc=$?
check "FTP stores nothing through it (curl: 25, upload refused)" "$rc $(has new.txt)" "25 404"
ftp "$KA:$SA" -T "$T/new" "ftp://127.0.0.1:$PF/archiv/c.txt" >/dev/null
check "nor over a file that is there" "$(s3 "$ANN" "$U/fotos/c.txt")" "kept c.txt"
ftp "$KA:$SA" -Q 'DELE /archiv/c.txt' "ftp://127.0.0.1:$PF/" >/dev/null; rc=$?
check "nor removes one (curl: 21, the command refused)" "$rc $(has c.txt)" "21 200"
ftp "$KA:$SA" -Q 'RNFR /archiv/c.txt' -Q 'RNTO /archiv/moved.txt' "ftp://127.0.0.1:$PF/" >/dev/null
check "nor renames one" "$(has c.txt) $(has moved.txt)" "200 404"
ftp "$KA:$SA" -Q 'MKD /archiv/neu' "ftp://127.0.0.1:$PF/" >/dev/null; rc=$?
check "nor makes a folder" "$rc $(has neu/)" "21 404"
ftp "$KA:$SA" -T "$T/new" "ftp://127.0.0.1:$PF/arbeit/new.txt" >/dev/null
check "the writable share of the same bucket takes the upload" "$(s3 "$ANN" "$U/fotos/new.txt")" "new"
check "a guest reads the guest share" "$(ftp anonymous:x "ftp://127.0.0.1:$PF/gast/a.txt")" "kept a.txt"
ftp anonymous:x -T "$T/new" "ftp://127.0.0.1:$PF/gast/guest.txt" >/dev/null; rc=$?
check "and stores nothing where no write = * (curl: 25)" "$rc $(has guest.txt)" "25 404"
ftp anonymous:x -Q 'DELE /gast/a.txt' "ftp://127.0.0.1:$PF/" >/dev/null
check "nor removes a file" "$(has a.txt)" 200
drive_done
