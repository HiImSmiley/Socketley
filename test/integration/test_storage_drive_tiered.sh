#!/usr/bin/env bash
# Integration test: a file whose object lies in a tier, changed through a network drive -- a lifecycle rule moves the
# object to another storage runtime (COLD); smbclient reads it whole from there; 4 KiB written in its middle over SMB
# bring it back: S3 then says STANDARD, and reads the whole file with the change, byte for byte.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive read of a tiered object that gives its stub, or nothing
#   * a change in the middle that writes over a staging begun empty (the rest of the file lost) or that leaves the
#     object in the tier with the old bytes
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, an object in a tier changed in its middle ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate drvtier
trap daemon_stop EXIT
SOCKETLEY_STORAGE_LIFECYCLE_DAY_SECS=2 daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PT=$((SL_PORT_BASE + 1969))
echo "COLD http://127.0.0.1:$PT/cold/arch us-east-1 $KA $SA" > "$T/tiers"
DRIVE_ANN_ADMIN=1 drive_start drvtier --tiers "$T/tiers"
"$BIN" create storage drvcold -p "$PT" --dir "$T/cold" --credentials "$T/creds" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PT/")" != 000 ] && break; sleep 0.1; done
CU="http://127.0.0.1:$PT"
s3 "$ANN" -o /dev/null -X PUT "$CU/cold"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
LC='<LifecycleConfiguration><Rule><ID>c</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>COLD</StorageClass></Transition></Rule></LifecycleConfiguration>'
s3 "$ANN" -o /dev/null -X PUT -H "Content-MD5: $(printf %s "$LC" | openssl md5 -binary | base64)" --data "$LC" "$U/fotos?lifecycle"
head -c $((6 << 20)) /dev/urandom > "$T/f.bin"
s3 "$ANN" -o /dev/null -X PUT -T "$T/f.bin" "$U/fotos/f.bin"
# The storage class HEAD says; none said is STANDARD.
class() { local c; c=$(s3 "$ANN" -I "$U/fotos/f.bin" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-storage-class" {print $2}'); echo "${c:-STANDARD}"; }
for _ in $(seq 1 120); do [ "$(class)" = COLD ] && break; sleep 0.5; done
check "the lifecycle moved the object to the tier" "$(class)" COLD

# The rule goes, so the changed file stays where the change puts it.
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos?lifecycle"
smb "$ANN" fotos SMB3 "get f.bin $T/f.got" >/dev/null
check "smbclient reads it whole from the tier" "$(sha "$T/f.got")" "$(sha "$T/f.bin")"
"$PY" - "$PS" "$KA" "$SA" <<'PY' >"$T/w.out" 2>&1
import os, sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "f.bin")
o.create(ImpersonationLevel.Impersonation, 0x12019F, FileAttributes.FILE_ATTRIBUTE_NORMAL, 7,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"\xab" * 4096, 3 << 20)
o.close()
print("written")
PY
check "4 KiB written in its middle over SMB" "$(tail -1 "$T/w.out")" written
python3 - "$T/f.bin" > "$T/want.bin" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[3 << 20:(3 << 20) + 4096] = b"\xab" * 4096
sys.stdout.buffer.write(b)
PY
for _ in $(seq 1 50); do [ "$(class)" != COLD ] && break; sleep 0.2; done
check "the object is local again" "$(class)" STANDARD
check "and S3 reads the whole file with the change" "$(s3 "$ANN" "$U/fotos/f.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/want.bin")"
smb "$ANN" fotos SMB3 "get f.bin $T/f2.got" >/dev/null
check "so does the drive" "$(sha "$T/f2.got")" "$(sha "$T/want.bin")"
drive_done
