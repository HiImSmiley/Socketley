#!/usr/bin/env bash
# Integration test: a file saved anew over itself through SMB -- every 8 MiB part written again from its first byte,
# in order -- is hashed as it is written, as a new file is, so its commit reads nothing back to make the multipart
# ETag; and the ETag and the bytes are those of the new write. A part written again in part and then from its first
# byte is hashed from the second pass.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a rewrite taken for an overlay: the commit reads the file back and hashes
#     it, the workers' rchar growing by the file's 40 MiB (before the fix)
#   * a part's digest kept from a pass a later one wrote over, or a stream taken
#     that did not reach the part's end: an ETag that is not the bytes'
#   * bytes of the first pass left where the second wrote: S3 reads them
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file saved anew over itself is hashed as it is written ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbrewrite
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbrewrite
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
etag_of() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: "\(.*\)"/\1/p'; }
head -c 41943040 /dev/urandom > "$T/one.bin"
head -c 41943040 /dev/urandom > "$T/two.bin"
WORKERS=$(ss -ltnpH "sport = :$PS" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u | tr '\n' ' ')
export PS KA SA WORKERS
out=$("$PY" - "$T/one.bin" "$T/two.bin" <<'PYTHON'
import os, sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, ImpersonationLevel
def rchar():
    n = 0
    for p in os.environ["WORKERS"].split():
        for line in open("/proc/%s/io" % p):
            if line.startswith("rchar:"):
                n += int(line.split()[1])
    return n
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
def write_file(path, first_part_twice=False):
    data = open(path, "rb").read()
    o = Open(t, "saved.bin")
    o.create(ImpersonationLevel.Impersonation, 0x12019f, 0x80, 7, CreateDisposition.FILE_OPEN_IF,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    if first_part_twice:
        # The first part begun with other bytes, then written again from its first byte.
        o.write(os.urandom(3 << 20), 0)
    for off in range(0, len(data), 1 << 20):
        o.write(data[off:off + (1 << 20)], off)
    before = rchar()
    o.close()
    return rchar() - before
print("first %d" % write_file(sys.argv[1]))
print("again %d" % write_file(sys.argv[2], first_part_twice=True))
PYTHON
)
echo "$out" | sed 's/^/  /'
again=$(echo "$out" | sed -n 's/^again //p')
check "the file was written twice" "$([ -n "$again" ] && echo yes)" yes
# The commit's own reads (the header, the part digests' file): KiB, where hashing the file back is its 40 MiB.
check "saving it anew reads under 1 MiB back to hash it" "$([ -n "$again" ] && [ "$again" -lt 1048576 ] && echo yes)" yes
check "and its ETag is the multipart one of the new bytes" "$(etag_of saved.bin)" "$(drive_etag "$T/two.bin")"
check "and S3 reads the new bytes" "$(s3 "$ANN" "$U/fotos/saved.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/two.bin")"
drive_done
