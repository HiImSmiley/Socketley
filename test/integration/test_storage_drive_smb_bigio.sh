#!/usr/bin/env bash
# Integration test: 8 MiB READs and WRITEs in one request each, on sessions signed with HMAC-SHA256 (SMB 2.1) and
# AES-CMAC (3.0, a client that cannot seal) and on a sealed one (3.1.1): every READ is the file's bytes at its offset, aligned or not and the file's short last part, and every WRITE
# lands where it was sent, as S3 then reads the whole file. The answers are made where the bytes are read into and
# signed or sealed there, and a WRITE's data is written from the frame it came in, so these are what catch a header,
# a length or a signature put in the wrong place, or data taken from the wrong offset of a frame.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a READ answered with its data at the wrong place behind its header, or
#     its length or signature wrong: a client that refuses the answer, or
#     bytes not the file's
#   * a sealed READ whose transform header is not in front of what it seals:
#     a client that cannot open it
#   * a WRITE whose data is taken from the wrong place of its frame: S3's
#     bytes not the model's
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, 8 MiB reads and writes in one request, signed and sealed ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbbigio
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbbigio
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
# 40 MiB and 12345 bytes, so the last read is short.
head -c $(( (40 << 20) + 12345 )) /dev/urandom > "$T/big.bin"
smb "$ANN" fotos SMB3_11 "put $T/big.bin big.bin" >/dev/null
export PS KA SA

for mode in signed21 signed30 sealed; do
    out=$("$PY" - "$T/big.bin" "$mode" <<'PYTHON'
import hashlib, os, sys, uuid
from smbprotocol.connection import Capabilities, Connection, Dialects
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
model, mode = sys.argv[1], sys.argv[2]
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]), require_signing=True)
if mode == "sealed":
    c.connect()
else:
    # A client that cannot seal is signed, which it checks of every answer.
    c.client_capabilities &= ~Capabilities.SMB2_GLOBAL_CAP_ENCRYPTION
    c.connect(dialect=Dialects.SMB_2_1_0 if mode == "signed21" else Dialects.SMB_3_0_2)
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=(mode == "sealed"))
s.connect()
# The credits an 8 MiB request is charged (128), asked for once.
c.echo(sid=s.session_id, credit_request=256)
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
o = Open(t, "big.bin")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
         FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
n = 8 << 20
size = os.path.getsize(model)
bad = 0
with open(model, "rb") as f:
    for off in (0, n, 2 * n + 4095, size - 12345 - (n - 12345)):
        f.seek(off)
        want = f.read(n)
        got = o.read(off, min(n, size - off))
        bad += hashlib.sha256(got).digest() != hashlib.sha256(want).digest()
    # The last 12345 bytes, and nothing past them.
    f.seek(size - 12345)
    got = o.read(size - 12345, 12345)
    bad += got != f.read()
print("reads wrong %d" % bad)
print("sealed %s" % ("yes" if s.encrypt_data else "no"))
data = os.urandom(n)
at = {"signed21": (4 << 20) + 1, "signed30": (12 << 20) + 3, "sealed": (20 << 20) + 7}[mode]
o.write(data, at)
md = os.open(model, os.O_RDWR)
os.pwrite(md, data, at)
os.close(md)
back = o.read(at, n)
print("write read back %s" % ("same" if back == data else "different"))
o.close()
t.disconnect()
s.disconnect()
c.disconnect()
PYTHON
)
    echo "$out" | sed "s/^/  $mode: /"
    check "$mode: 8 MiB reads, aligned or not, and the short last part, are the file's bytes" \
        "$(echo "$out" | sed -n 's/^reads wrong //p')" 0
    check "$mode: an 8 MiB write reads back as it was sent" "$(echo "$out" | sed -n 's/^write read back //p')" same
    check "$mode: and the session is $([ $mode = sealed ] && echo sealed || echo signed, not sealed)" \
        "$(echo "$out" | sed -n 's/^sealed //p')" "$([ $mode = sealed ] && echo yes || echo no)"
done
settled=""
for _ in $(seq 1 60); do
    [ "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/big.bin")" ] && { settled=yes; break; }
    sleep 0.5
done
check "and once closed, S3 reads the file the writes made" "$settled" yes

drive_done
