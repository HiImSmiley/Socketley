#!/usr/bin/env bash
# Integration test: a file whose write failed is not committed with a hole where the write was. A staging counted a
# write's range as written before the bytes were on its file; a write that failed (the disk full) was answered with
# its error, and a later close committed the staging all the same -- the range taken from the staging file, where
# nothing or half of it lies, in place of the object's own bytes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a staging committed after a failed write: the file with zeros (or half a write) in the middle of bytes that were
#     there before and that no write its client was told of replaced
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a write that failed and the close after it ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: no sudo for a small file system"; exit 0; }
daemon_isolate tornwrite
SMALL="$SOCKETLEY_TMPD/small"
mkdir -p "$SMALL"
sudo -n mount -t tmpfs -o "size=24m,uid=$(id -u),gid=$(id -g),mode=700" tmpfs "$SMALL" || { echo "  SKIP: no tmpfs could be mounted"; exit 0; }
trap 'sudo -n umount -l "$SMALL" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage tornwrite -p "$P1" --dir "$SMALL/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
# A file of 6 MiB of 'A', and a filler that leaves the disk room for some of an overwrite of it and not all.
head -c $((6 << 20)) /dev/zero | tr '\0' A > "$T/a.bin"
head -c $((14 << 20)) /dev/urandom > "$T/fill.bin"
check "the file is put" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -T "$T/a.bin" "$U/fotos/a.bin")" 200
check "and the filler" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -T "$T/fill.bin" "$U/fotos/fill.bin")" 200

export PS KA SA U T
"$PY" - > "$T/torn.out" 2>&1 <<'PYTHON'
import os, subprocess, uuid
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import CreateDisposition, CreateOptions, ImpersonationLevel, Open
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"])); c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "a.bin")
o.create(ImpersonationLevel.Impersonation, 0x0012019f, 0x80, 7, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
piece = b"B" * (1 << 20)
failed_at = None
for i in range(6):
    try:
        o.write(piece, i << 20)
    except SMBResponseException as e:
        failed_at = i
        print("write %d failed %08x" % (i, e.status), flush=True)
        break
print("failed at MiB %s" % failed_at, flush=True)
# Room again, then the close.
subprocess.run(["curl", "-s", "-o", "/dev/null", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u",
                os.environ["KA"] + ":" + os.environ["SA"], "-X", "DELETE", os.environ["U"] + "/fotos/fill.bin"], check=False)
try:
    o.close()
    print("close 00000000", flush=True)
except SMBResponseException as e:
    print("close %08x" % e.status, flush=True)
PYTHON
sed 's/^/  /' "$T/torn.out"
check "a write of the overwrite fails for want of room" "$(grep -c '^failed at MiB [1-5]' "$T/torn.out")" 1
s3 "$ANN" -o "$T/after.bin" "$U/fotos/a.bin"
# Each MiB of the file is all 'A' (as it was) or all 'B' (a write that was answered): never zeros, never a mix.
python3 - "$T/after.bin" > "$T/verdict" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
kinds = []
for i in range(0, len(b), 1 << 20):
    m = b[i:i + (1 << 20)]
    kinds.append("A" if m == b"A" * len(m) else "B" if m == b"B" * len(m) else "?")
print("%d bytes %s" % (len(b), "".join(kinds)))
PY
echo "  ($(cat "$T/verdict"))"
check "the file is as long as it was" "$(cut -d' ' -f1 "$T/verdict")" "$((6 << 20))"
check "and no MiB of it is anything but what was there or what a write was answered for" "$(grep -c '?' "$T/verdict")" 0
drive_done
