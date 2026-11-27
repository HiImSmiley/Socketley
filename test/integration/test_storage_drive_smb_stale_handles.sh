#!/usr/bin/env bash
# Integration test: a SMB open and a SMB file id name one file and never another (share_P76 8.2.1, fs_index
# generation). An open held while its file is deleted and put again over S3 -- the same name and, with no file layer
# in between, the same id -- reads the file it opened, not the new one, and where it holds nothing of it (a sealed
# object, opened again for every read) its read is FILE_CLOSED. A file deleted and made again over SMB has another
# file id (IndexNumber), and a file renamed keeps its id while the one made under its old name has another.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an open that reads the key's object whatever file it is now: the new a.txt's bytes through the old open
#   * the same for a sealed object, which no descriptor holds: the new bytes instead of FILE_CLOSED
#   * a file the file layer makes given its name's id: the same IndexNumber after a delete and a create
#   * the renamed file and the one made under its old name sharing an id
#   * the generation not kept by a drive's commit: another client's write over SMB seen as another file
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, a SMB open of a file deleted and made again never reads the new one ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (SMB_PYTHON)"; exit 0; }
daemon_isolate smbstale
WP=""
cleanup() { [ -n "$WP" ] && kill "$WP" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
head -c 32 /dev/urandom > "$SOCKETLEY_TMPD/sse.key"; chmod 600 "$SOCKETLEY_TMPD/sse.key"
drive_start smbstale --sse-key-file "$SOCKETLEY_TMPD/sse.key"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/sealed"
s3 "$ANN" -o /dev/null -X PUT --data '<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>' "$U/sealed?encryption"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the first a' "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the first s' "$U/sealed/s.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'w before' "$U/fotos/w.txt"

# The client: opens held across what the test does over S3, then the ids of files it makes, removes and renames.
"$PY" - "$PS" "$KA" "$SA" "$T" <<'PY' &
import os, sys, time, uuid
import smbclient
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
from smbprotocol.exceptions import SMBResponseException
port, user, secret, out = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
c = Connection(uuid.uuid4(), "127.0.0.1", port); c.connect()
s = Session(c, user, secret); s.connect()
def tree(name):
    t = TreeConnect(s, r"\\127.0.0.1" + "\\" + name); t.connect(); return t
def opened(t, name, write=False):
    o = Open(t, name)
    access = FilePipePrinterAccessMask.GENERIC_READ | (FilePipePrinterAccessMask.GENERIC_WRITE if write else 0)
    o.create(ImpersonationLevel.Impersonation, access, FileAttributes.FILE_ATTRIBUTE_NORMAL,
             ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
             CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    return o
def said(name, what):
    with open(os.path.join(out, name), "w") as f:
        f.write(what)
def wait(name):
    while not os.path.exists(os.path.join(out, name)):
        time.sleep(0.05)
def read(o):
    try:
        return "read " + o.read(0, 100).decode()
    except SMBResponseException as e:
        return "status 0x%08x" % e.status
fotos, sealed = tree("fotos"), tree("sealed")
a, sv, w = opened(fotos, "a.txt"), opened(sealed, "s.txt"), opened(fotos, "w.txt")
said("held", read(a) + " | " + read(sv) + " | " + read(w))
wait("replaced")
said("a.held", read(a))
said("s.held", read(sv))
# w.txt written by another SMB client meanwhile: the same file, its bytes the open's now.
said("w.held", read(w))
for o in (a, sv, w):
    o.close()
smbclient.register_session("127.0.0.1", username=user, password=secret, port=port)
root = r"\\127.0.0.1\fotos"
def put(name, data):
    with smbclient.open_file(root + "\\" + name, mode="w", port=port) as f:
        f.write(data)
def ino(name):
    return smbclient.stat(root + "\\" + name, port=port).st_ino
put("b.txt", "the first b"); b1 = ino("b.txt")
smbclient.remove(root + "\\b.txt", port=port)
put("b.txt", "the second b"); b2 = ino("b.txt")
said("b.ids", "same" if b1 == b2 else "differ")
put("c.txt", "c, renamed later"); c1 = ino("c.txt")
smbclient.rename(root + "\\c.txt", root + "\\d.txt", port=port)
put("c.txt", "another c")
said("c.ids", ("kept" if ino("d.txt") == c1 else "changed") + " " + ("differ" if ino("c.txt") != c1 else "same"))
said("done", "")
PY
WP=$!
for _ in $(seq 1 300); do [ -e "$T/held" ] && break; sleep 0.1; done
check "the SMB client holds a.txt, s.txt (sealed) and w.txt open, as S3 put them" "$(cat "$T/held" 2>/dev/null)" \
    "read the first a | read the first s | read w before"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'another a' "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X DELETE "$U/sealed/s.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'another s' "$U/sealed/s.txt"
printf 'w written over SMB' > "$T/w.src"
smb "$ANN" fotos SMB3 "put $T/w.src w.txt" > "$T/w.put" 2>&1
touch "$T/replaced"
for _ in $(seq 1 600); do [ -e "$T/done" ] && break; sleep 0.1; done
check "an open of a.txt deleted and put again over S3 reads the file it opened, not the new one" \
    "$(cat "$T/a.held" 2>/dev/null)" "read the first a"
check "an open of a sealed file deleted and put again is FILE_CLOSED, not the new file" \
    "$(cat "$T/s.held" 2>/dev/null)" "status 0xc0000128"
check "an open of w.txt sees another SMB client's write of the same file" "$(cat "$T/w.held" 2>/dev/null)" \
    "read w written over SMB"
check "b.txt removed and made again over SMB has another file id" "$(cat "$T/b.ids" 2>/dev/null)" "differ"
check "c.txt renamed to d.txt keeps its id, and the new c.txt has another" "$(cat "$T/c.ids" 2>/dev/null)" "kept differ"
drive_done
