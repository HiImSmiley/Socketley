#!/usr/bin/env bash
# Integration test: a 1 GiB file written over SMB and closed becomes its object without being copied: the storage
# worker writes the file's bytes once (its /proc/<pid>/io write_bytes), the put is done in bounded time, and S3 reads
# the same bytes, with the multipart ETag of its 8 MiB parts. Then a change in the middle of it, which S3 reads too.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a commit that copies the staged bytes into a new object: about 2 GiB
#     written where 1 GiB is (write_bytes, which a file system in memory does
#     not count: skipped there), and seconds more for the close
#   * a commit that loses or reorders bytes, or one whose ETag is not the
#     multipart one of the bytes (a part's digest taken over the wrong range)
#   * a change in the middle of a committed file that S3 does not read, or
#     that disturbs the bytes around it
#   * a commit killed between renaming the file into the bucket and its
#     journal record (SOCKETLEY_STORAGE_KILL_AFTER_RENAME on killme/crash, the store's hook)
#     that leaves anything but the old object or the new one, whole: a GET and
#     a listing that disagree, or a body short of its length
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a 1 GiB file committed without a copy ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
# Read by the workers the daemon starts, so it is set before the daemon is.
export SOCKETLEY_STORAGE_KILL_AFTER_RENAME="killme/crash"
daemon_isolate smblarge
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smblarge
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

head -c 1073741824 /dev/urandom > "$T/big.bin"
WORKER=$(ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$WORKER" ] || { echo "  FAIL [worker]: no process listens on $PS"; exit 1; }
wrote() { sed -n 's/^write_bytes: //p' "/proc/$WORKER/io"; }

before=$(wrote)
t0=$(date +%s%N)
out=$(smb "$ANN" fotos SMB3_11 "put $T/big.bin big.bin")
t1=$(date +%s%N)
after=$(wrote)
echo "  put 1 GiB: $(( (t1 - t0) / 1000000 )) ms, the worker wrote $(( (after - before) / 1048576 )) MiB"
check "smbclient puts the file" "$(echo "$out" | grep -ci 'NT_STATUS')" 0
if [ "$(stat -f -c %T "$T")" = tmpfs ]; then
    echo "  SKIP (2 checks): $T is tmpfs, whose writes no block device counts in write_bytes"
else
    # The bytes once, and a margin for the bucket's journal and headers; a copy is 2048.
    check "the worker writes the file's bytes once, not twice" "$([ $(( (after - before) / 1048576 )) -lt 1300 ] && echo yes)" yes
    # Once at least, so the process measured is the one that writes them.
    check "and once at least" "$([ $(( (after - before) / 1048576 )) -ge 1000 ] && echo yes)" yes
fi
check "and the put is done within 60 s" "$([ $(( (t1 - t0) / 1000000000 )) -lt 60 ] && echo yes)" yes
check "S3 reads the same bytes" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
etag=$(s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: "\(.*\)"/\1/p')
check "and its ETag is the multipart one of them, over 8 MiB parts" "$etag" "$(drive_etag "$T/big.bin")"

# A change in the middle, through a client that writes in place.
PY=$(drive_python)
if [ -z "$PY" ]; then
    echo "  SKIP (part): no Python with smbprotocol (set SMB_PYTHON to one)"
else
    printf 'CHANGED IN THE MIDDLE' | dd of="$T/big.bin" bs=1 seek=536870912 conv=notrunc status=none
    PS=$PS KA=$KA SA=$SA "$PY" - <<'PYTHON' 2>&1 | tail -3
import os, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
o = Open(t, "big.bin")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
         FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"CHANGED IN THE MIDDLE", 536870912)
o.close()
PYTHON
    check "a change in the middle is what S3 reads, the rest as it was" \
        "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
fi
rm -f "$T/big.bin"

# A commit killed after its rename, before its journal record: the shard restarts and serves the key whole or not
# at all, its listing saying the same.
head -c 4194304 /dev/urandom > "$T/crash.bin"
smb "$ANN" fotos SMB3_11 "mkdir killme; put $T/crash.bin killme/crash.bin" >/dev/null
for _ in $(seq 1 100); do [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos?list-type=2")" = 200 ] && break; sleep 0.1; done
code=$(s3 "$ANN" -o "$T/crash.back" -w '%{http_code}' "$U/fotos/killme/crash.bin")
listed=$(s3 "$ANN" "$U/fotos?list-type=2&prefix=killme/crash.bin" | grep -c '<Key>killme/crash.bin</Key>')
case "$code" in
    200) state="new:$(cmp -s "$T/crash.back" "$T/crash.bin" && echo whole || { [ -s "$T/crash.back" ] && echo short || echo empty; })" ;;
    404) state="none" ;;
    *)   state="answer $code" ;;
esac
# The worker dies at the first commit under killme/, the empty file CREATE makes at once, or the whole one.
check "a commit killed after its rename is the old object or the new one, whole" \
    "$(echo "$state" | grep -cE '^(none|new:whole|new:empty)$')" 1
check "and its listing says the same as its GET" "$listed" "$([ "$code" = 200 ] && echo 1 || echo 0)"
echo "  after the kill: $state"

drive_done
