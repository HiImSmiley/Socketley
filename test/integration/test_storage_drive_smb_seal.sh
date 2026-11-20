#!/usr/bin/env bash
# Integration test: SMB sessions are signed and sealed only when someone asks. By default a 3.1.1 session is signed
# and not sealed, even of a client that could seal: no ENCRYPT_DATA in its session flags and no transform header on
# what the server sends it. A client that requires encryption seals, and is answered sealed. With --smb ...,seal every
# session is sealed by the server's word, and a client that cannot seal is refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive that seals every session that could be sealed (the default
#     before): a transform header on a plain client's answers, and the session
#     flag set
#   * one that does not seal for a client that asks: plain answers to it
#   * a ,seal that seals nothing, or lets in a client that cannot seal
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, sessions sealed only when asked ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbseal
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbseal
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
printf 'some bytes' > "$T/f.txt"
s3 "$ANN" -o /dev/null -T "$T/f.txt" "$U/fotos/f.txt"

# A session as smbprotocol makes it: `mode` plain (offers a cipher, asks for none), asks (requires encryption) or
# old (SMB 2.1, which cannot seal); what the server's session flags say, and the first bytes of every message after
# the sign-in, 0xFE 'SMB' plain or 0xFD 'SMB' behind a transform header.
session() {
    PORT=$1 "$PY" - "$2" <<'PYTHON'
import os, sys, uuid
import smbprotocol.transport as tr
from smbprotocol.connection import Capabilities, Connection, Dialects
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
mode = sys.argv[1]
seen = []
recv = tr.Tcp.recv
def watched(self, timeout):
    b = recv(self, timeout)
    if b:
        seen.append(bytes(b[:4]))
    return b
tr.Tcp.recv = watched
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PORT"]), require_signing=True)
if mode == "old":
    c.client_capabilities &= ~Capabilities.SMB2_GLOBAL_CAP_ENCRYPTION
    c.connect(dialect=Dialects.SMB_2_1_0)
else:
    c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=(mode == "asks"))
try:
    s.connect()
except Exception as e:
    print("refused %s" % type(e).__name__)
    sys.exit(0)
# For a client that does not require encryption itself, this is the server's ENCRYPT_DATA.
print("flag %s" % ("yes" if s.encrypt_data else "no"))
del seen[:]
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
o = Open(t, "f.txt")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA, 0x80, 7,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
data = o.read(0, 10)
o.close()
print("read %s" % data.decode())
kinds = set("sealed" if m == b"\xfdSMB" else "plain" if m == b"\xfeSMB" else "other" for m in seen)
print("frames %s" % ",".join(sorted(kinds)))
PYTHON
}
export KA SA

out=$(session "$PS" plain)
echo "$out" | sed 's/^/  default, plain client: /'
check "by default a 3.1.1 client that could seal reads the file" "$(echo "$out" | sed -n 's/^read //p')" "some bytes"
check "and its session is not flagged to encrypt" "$(echo "$out" | sed -n 's/^flag //p')" no
check "and no answer to it comes behind a transform header" "$(echo "$out" | sed -n 's/^frames //p')" plain
out=$(session "$PS" asks)
echo "$out" | sed 's/^/  default, client that requires encryption: /'
check "a client that requires encryption reads the file" "$(echo "$out" | sed -n 's/^read //p')" "some bytes"
check "and every answer to it is sealed" "$(echo "$out" | sed -n 's/^frames //p')" sealed
check "smbclient signs and reads by default" "$(smb "$ANN" fotos SMB3_11 'ls' | grep -c 'f.txt')" 1

# A second drive that seals every session.
P2=$((SL_PORT_BASE + 1941)); PS2=$((SL_PORT_BASE + 1942))
"$BIN" create storage smbseal2 -p "$P2" --dir "$T/d2" --credentials "$T/creds" --smb "127.0.0.1:$PS2,seal" -s \
    >"$T/create2.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create2.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS2") 2>/dev/null && break; sleep 0.1; done
curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o /dev/null -X PUT "http://127.0.0.1:$P2/fotos"
curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o /dev/null -T "$T/f.txt" "http://127.0.0.1:$P2/fotos/f.txt"
out=$(session "$PS2" plain)
echo "$out" | sed 's/^/  ,seal, plain client: /'
check "with ,seal the same client reads the file" "$(echo "$out" | sed -n 's/^read //p')" "some bytes"
check "and its session is flagged to encrypt" "$(echo "$out" | sed -n 's/^flag //p')" yes
check "and every answer to it is sealed" "$(echo "$out" | sed -n 's/^frames //p')" sealed
out=$(session "$PS2" old)
echo "$out" | sed 's/^/  ,seal, SMB 2.1 client: /'
check "and a client that cannot seal is refused" "$(echo "$out" | grep -c '^refused')" 1
check "smbclient over SMB 2.1 is refused too" \
    "$(smbclient //127.0.0.1/fotos -p "$PS2" -U "$KA%$SA" -m SMB2_10 -c ls 2>&1 | grep -c 'f.txt')" 0

drive_done
