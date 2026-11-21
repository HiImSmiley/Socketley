#!/usr/bin/env bash
# Integration test: a file an SMB client wrote and holds open costs the server one descriptor, not two. 20 files
# created, written and left open on a 4-shard runtime, three of them opened a second time to read: once the commits land
# (a second's quiet), the shards hold one descriptor of each file -- its staging's, which every open's handle reads
# through rather than open the object again. The readers still read what they must: the bytes written, a newer version
# an S3 PUT made, and the bytes they opened after an S3 DELETE takes the key.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the handle pinning its own descriptor of the file its staging holds:
#     43 descriptors for 20 files and 3 readers (before the fix)
#   * a handle reading through a staging that no longer holds its version:
#     the old bytes after the S3 PUT
#   * a handle with no descriptor and no staging after the key is removed:
#     nothing read where the file's bytes were
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, one descriptor for a file written and held open ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbopenfds
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbopenfds --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export KA SA PS T
"$PY" - > "$T/py.out" 2>&1 <<'PYTHON' &
import os, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, ImpersonationLevel
T = os.environ["T"]
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
opens = []
for i in range(20):
    o = Open(t, "held%d.txt" % i)
    o.create(ImpersonationLevel.Impersonation, 0x12019f, 0x80, 7, CreateDisposition.FILE_OPEN_IF,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    o.write(b"written through SMB %d" % i, 0)
    opens.append(o)
# A file written and then quiet for a second is committed, the client's open kept.
time.sleep(2.5)
readers = []
for i in (0, 1, 2):
    r = Open(t, "held%d.txt" % i)
    r.create(ImpersonationLevel.Impersonation, 0x120089, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    readers.append(r)
open(T + "/ready", "w").close()
for _ in range(300):
    if os.path.exists(T + "/go"):
        break
    time.sleep(0.1)
for i, r in enumerate(readers):
    print("read%d %s" % (i, r.read(0, 100).decode()), flush=True)
for o in readers + opens:
    o.close()
PYTHON
py=$!
for _ in $(seq 1 150); do [ -f "$T/ready" ] && break; sleep 0.1; done
check "20 files were created, written and held open, three opened again to read" "$([ -f "$T/ready" ] && echo yes)" yes
fds=0
for p in $(ss -ltnpH "sport = :$PS" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    n=$(for f in /proc/$p/fd/*; do readlink "$f"; done 2>/dev/null | grep -c "/d/fotos/data/")
    fds=$((fds + n))
done
check "the shards hold one descriptor for each of the 20 open files, whoever reads them" "$fds" 20
s3 "$ANN" -o /dev/null -X PUT --data-binary 'a newer version, from S3' "$U/fotos/held0.txt"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos/held1.txt"
touch "$T/go"
wait $py
sed 's/^/  /' "$T/py.out" | head -20
check "a reader reads the version an S3 PUT made after the commit" "$(sed -n 's/^read0 //p' "$T/py.out")" \
    "a newer version, from S3"
check "a reader reads the bytes it opened after an S3 DELETE took the key" "$(sed -n 's/^read1 //p' "$T/py.out")" \
    "written through SMB 1"
check "and a reader of a file nobody else touched reads what was written" "$(sed -n 's/^read2 //p' "$T/py.out")" \
    "written through SMB 2"
drive_done
