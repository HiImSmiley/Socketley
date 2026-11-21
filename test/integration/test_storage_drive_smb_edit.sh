#!/usr/bin/env bash
# Integration test: a 4 KiB change to a 1 GiB file over SMB, opened, written and closed ten times: each commit is
# written in place into the object's file, so it takes what the same change to a 1 MiB file takes (each round makes
# both, so a loaded disk slows them alike) and not the file's size, and the worker writes about what changed; the object carries a multipart ETag over its 8 MiB parts, which S3 reads with the bytes,
# and which a rewrite of the same bytes leaves as it is. A worker killed in the middle of writing a commit into the
# file applies its journal when it starts again, so S3 reads the old bytes or the new, never a mix.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a commit that writes the whole file again (a copy, or a rehash of every
#     part): seconds per close where the 1 MiB file's takes tens of
#     milliseconds, and the worker writing the file's size each time (its
#     write_bytes, which a file system in memory does not count: skipped there)
#   * an ETag that is not md5(md5(part 1) .. md5(part N))-N of the bytes: a part
#     hashed from the wrong place, a part a write touched kept from before
#   * an ETag that moves when the bytes do not
#   * a start that does not apply a journal a crash left: the first range in
#     the file and the rest not, under the old header
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, 4 KiB edits of a 1 GiB file committed in place ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
# Read by the workers the daemon starts, so it is set before the daemon is.
export SOCKETLEY_STORAGE_KILL_MID_APPLY="killme/"
daemon_isolate smbedit
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbedit --fsync interval
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
worker() { ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1; }
etag_of() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: "\(.*\)"/\1/p'; }
# Waits until the key's ETag is not $2, and prints it.
etag_after() {
    local e=""
    for _ in $(seq 1 200); do e=$(etag_of "$1"); [ -n "$e" ] && [ "$e" != "$2" ] && break; sleep 0.05; done
    echo "$e"
}

head -c 1073741824 /dev/urandom > "$T/big.bin"
head -c 1048576 /dev/urandom > "$T/small.bin"
smb "$ANN" fotos SMB3_11 "put $T/big.bin big.bin; put $T/small.bin small.bin" >/dev/null
first=$(etag_after big.bin "")
etag_after small.bin "" >/dev/null
WORKER=$(worker)
[ -n "$WORKER" ] || { echo "  FAIL [worker]: no process listens on $PS"; exit 1; }

# Ten rounds of open, a 4 KiB write at a place of its own, close, first of the 1 MiB file and then of the 1 GiB one;
# the model takes the big file's writes.
export PS KA SA U ANN
out=$("$PY" - "$T/big.bin" "/proc/$WORKER/io" "$first" <<'PYTHON'
import os, random, subprocess, sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
model, io, etag = sys.argv[1], sys.argv[2], sys.argv[3]
def wrote():
    for line in open(io):
        if line.startswith("write_bytes:"):
            return int(line.split()[1])
def etag_of(name="big.bin"):
    out = subprocess.run(["curl", "-s", "-I", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u", os.environ["ANN"],
                          os.environ["U"] + "/fotos/" + name], capture_output=True, text=True).stdout
    for l in out.splitlines():
        if l.lower().startswith("etag:"):
            return l.split(":", 1)[1].strip().strip('"')
c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
c.connect()
s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos")
t.connect()
rng = random.Random(11)
md = os.open(model, os.O_RDWR)
small_etag = etag_of("small.bin")
# The close's time: the commit, which the client waits for.
def edit(name, off, data):
    o = Open(t, name)
    o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
             FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    o.write(data, off)
    t0 = time.monotonic()
    o.close()
    return time.monotonic() - t0
def landed(name, was):
    for _ in range(400):
        e = etag_of(name)
        if e and e != was:
            return e
        time.sleep(0.01)
    return e
for r in range(10):
    small = edit("small.bin", rng.randrange(1 << 8) * 4096, rng.randbytes(4096))
    small_etag = landed("small.bin", small_etag)
    before = wrote()
    data, off = rng.randbytes(4096), rng.randrange(1 << 18) * 4096
    os.pwrite(md, data, off)
    took = edit("big.bin", off, data)
    etag = landed("big.bin", etag)
    print("round %d %d %d %d" % (r, int(took * 1000), wrote() - before, int(small * 1000)))
os.close(md)
PYTHON
)
echo "$out" | sed 's/^/  /'
median() { sort -n | awk '{ v[NR] = $1 } END { print NR ? v[int((NR + 1) / 2)] : 0 }'; }
big_ms=$(echo "$out" | awk '/^round/ { print $3 }' | median)
small_ms=$(echo "$out" | awk '/^round/ { print $5 }' | median)
echo "  median commit: 1 GiB file $big_ms ms, 1 MiB file $small_ms ms"
# Bytes a block device was asked to write, which a file system in memory never is.
on_tmpfs=$([ "$(stat -f -c %T "$T")" = tmpfs ] && echo yes)
most=$(echo "$out" | awk '/^round/ { if ($4 > m) m = $4 } END { print m + 0 }')
least=$(echo "$out" | awk '/^round/ { if (n++ == 0 || $4 < m) m = $4 } END { print m + 0 }')
rounds=$(echo "$out" | grep -c '^round')
check "ten rounds of open, write 4 KiB, close" "$rounds" 10
# The same syncs for both files, so a loaded disk slows both alike; medians, so a sync held up in one round is not
# the answer. A commit that copies or hashes 1 GiB took 2.8 to 15 s on the laptop, where these take tens of ms.
check "a commit of a 4 KiB change to 1 GiB takes what one to 1 MiB takes (median of ten, within 4x and 100 ms)" \
    "$([ "$rounds" -eq 10 ] && [ "$big_ms" -le $((small_ms * 4 + 100)) ] && echo yes)" yes
if [ "$on_tmpfs" = yes ]; then
    echo "  SKIP (2 checks): $T is tmpfs, whose writes no block device counts in write_bytes"
else
    # The change, its journal, the header twice, the parts' digests and the index: tens of KiB where a copy is 1 GiB.
    # The metadata the file system dirties meanwhile is charged a block device's folio at a time, 2 MiB on this
    # kernel, which some commits take.
    check "and the worker writes under 8 MiB for it" "$([ "$rounds" -eq 10 ] && [ "$most" -lt 8388608 ] && echo yes)" yes
    # And the process measured is the one that writes: each commit's 4 KiB at least, or the bound above says nothing.
    check "and at least the change itself, each time" "$([ "$rounds" -eq 10 ] && [ "$least" -ge 4096 ] && echo yes)" yes
fi
etag=$(etag_of big.bin)
check "the ETag is the multipart one over 8 MiB parts" "$etag" "$(drive_etag "$T/big.bin")"
check "S3 reads the bytes the writes made" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"

# The same 4 KiB written again: a commit is made (Last-Modified moves), and the ETag stays.
lm() { s3 "$ANN" -I "$U/fotos/big.bin" | tr -d '\r' | sed -n 's/^[Ll]ast-[Mm]odified: //p'; }
was_lm=$(lm)
sleep 1.1
"$PY" - "$T/big.bin" <<'PYTHON'
import os, sys, uuid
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
with open(sys.argv[1], "rb") as f:
    f.seek(4096 * 1000)
    same = f.read(4096)
o = Open(t, "big.bin")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
         FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(same, 4096 * 1000)
o.close()
PYTHON
for _ in $(seq 1 100); do [ "$(lm)" != "$was_lm" ] && break; sleep 0.05; done
check "a rewrite of the same bytes is committed" "$([ "$(lm)" != "$was_lm" ] && echo yes)" yes
check "and leaves the ETag as it was" "$(etag_of big.bin)" "$etag"
rm -f "$T/big.bin"

# A commit in place killed after its first range: the next start applies its journal, and S3 reads the new bytes
# whole, never the first range under the old header.
head -c 20971520 /dev/urandom > "$T/old.bin"
smb "$ANN" fotos SMB3_11 "mkdir killme; put $T/old.bin killme/edit.bin" >/dev/null
killed=$(etag_after killme/edit.bin "")
cp "$T/old.bin" "$T/new.bin"
"$PY" - "$T/new.bin" <<'PYTHON' >/dev/null 2>&1
import os, sys, uuid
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
md = os.open(sys.argv[1], os.O_RDWR)
o = Open(t, "killme\\edit.bin")
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA |
         FilePipePrinterAccessMask.FILE_WRITE_DATA, 0x80, 7, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
for off in (4096, 12 << 20):
    data = os.urandom(4096)
    o.write(data, off)
    os.pwrite(md, data, off)
os.close(md)
o.close()
PYTHON
for _ in $(seq 1 200); do [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/killme/edit.bin")" = 200 ] && break; sleep 0.1; done
got=$(s3 "$ANN" "$U/fotos/killme/edit.bin" | sha256sum | cut -d' ' -f1)
case "$got" in
    "$(sha "$T/new.bin")") state=new ;;
    "$(sha "$T/old.bin")") state=old ;;
    *)                     state=mix ;;
esac
echo "  after the kill: $state"
check "a commit in place killed after its first range is the new bytes whole once the worker is back" "$state" new
check "and its ETag is theirs" "$(etag_of killme/edit.bin)" "$(drive_etag "$T/new.bin")"
check "and the worker was killed and started again" "$([ "$(worker)" != "$WORKER" ] && echo yes)" yes

drive_done
