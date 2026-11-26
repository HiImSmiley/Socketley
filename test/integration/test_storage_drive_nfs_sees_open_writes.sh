#!/usr/bin/env bash
# Integration test: a file a SMB client is writing and has not closed (nothing committed yet, as a client's deferred
# close keeps it), stat'ed and read through the kernel's NFS mount of the same share on the same shard: the size and
# bytes are the writer's, not the committed object's -- close-to-open, a client sees another's writes once that one
# closed, and on this server before -- and the same once the writer closed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a GETATTR that answers the committed object's size while another open's staging holds more: the NFS client
#     reads the file cut at its old length, or keeps the bytes it cached
#   * a read that does not see the writer's bytes while its staging is open
#   * the size or bytes after the writer's close not the ones it wrote
# KNOWN RED (2026-11-27, share_P76 P2 NFS, share-h1): the NFS stat shows the size a SMB client is writing, but the
# kernel's read gives the bytes it cached before, also after the writer's close ("short" against "grown over SMB, not
# yet closed"). Red on team/share 1161dd3ae and on its rebase onto dev alike, the first time the test ran with root:
# most likely a read delegation the SMB write does not recall, or a change attribute that does not count on.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, NFS sees what a SMB client writes before it closes ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (SMB_PYTHON)"; exit 0; }
daemon_isolate nfsopenw
MN=""; WP=""
cleanup() {
    [ -n "$WP" ] && kill "$WP" 2>/dev/null
    [ -n "$MN" ] && { sudo -n umount -f -l "$MN" 2>/dev/null; rmdir "$MN" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1933))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
# One shard: the SMB and the NFS connection on the same one, whose staging of the file both see.
drive_start nfsopenw --shards 1 --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'short' "$U/fotos/grows.txt"
MN=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
# actimeo=0: every stat is a GETATTR, so what it shows is the server's answer.
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MN" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; rmdir "$MN"; MN=""; exit 1; }
check "the NFS mount shows the committed file" "$(stat -c %s "$MN/grows.txt") $(cat "$MN/grows.txt")" "5 short"

# The SMB writer: open, write, and hold the open until told to close.
"$PY" - "$PS" "$KA" "$SA" "$T/close-now" "$T/written" <<'PY' &
import os, sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "grows.txt")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE,
         FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"grown over SMB, not yet closed", 0)
open(sys.argv[5], "w").close()
for _ in range(300):
    if os.path.exists(sys.argv[4]):
        break
    time.sleep(0.1)
o.close()
open(sys.argv[5] + ".closed", "w").close()
PY
WP=$!
for _ in $(seq 1 100); do [ -e "$T/written" ] && break; sleep 0.1; done
check "the SMB client wrote and holds the file open" "$([ -e "$T/written" ] && echo yes)" yes
check "an NFS stat shows the size the SMB client wrote, before its close" "$(stat -c %s "$MN/grows.txt")" 30
check "and an NFS read its bytes" "$(cat "$MN/grows.txt")" "grown over SMB, not yet closed"
check "S3 still has the committed object" "$(s3 "$ANN" "$U/fotos/grows.txt")" "short"
touch "$T/close-now"
for _ in $(seq 1 100); do [ -e "$T/written.closed" ] && break; sleep 0.1; done
wait "$WP" 2>/dev/null; WP=""
check "after the close, the NFS mount shows the same" "$(stat -c %s "$MN/grows.txt") $(cat "$MN/grows.txt")" \
    "30 grown over SMB, not yet closed"
check "and so does S3" "$(s3 "$ANN" "$U/fotos/grows.txt")" "grown over SMB, not yet closed"

drive_done
