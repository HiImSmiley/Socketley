#!/usr/bin/env bash
# Integration test: one SMB client at work on a share of four shards while WebDAV, S3 and a second SMB client of
# another shard reach the same files (share_P76 13, the multiproto scenario): what it holds without sharing writes is
# 423 to WebDAV, the lease it reads under is broken within a second by a write of the other shard's client and by an
# S3 PUT, the folder it watches is told of an S3 PUT within a second, and what it wrote into a file S3 replaced
# meanwhile is kept beside it as a conflict copy.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the two SMB clients landing on one shard, so "across shards" would be said of nothing
#   * a WebDAV PUT over a file an SMB open holds without sharing writes taken (no 423)
#   * a lease asked for and not granted, so no break could be seen at all
#   * a lease break that does not reach the holder when the writer is another shard's client, or comes late: the
#     holder goes on reading what it cached (Office, Explorer)
#   * an S3 PUT that breaks no lease, or after more than a second
#   * a break counted where there was none: a file nobody changed has none within a second (the control)
#   * a folder's CHANGE_NOTIFY not completed by an S3 PUT within a second
#   * a file S3 replaced while the SMB client wrote it losing one of the two versions
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, an SMB client at work while WebDAV, S3 and another shard's client reach its files ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate mplive
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start mplive --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for f in held cross puts quiet report; do s3 "$ANN" -o /dev/null -X PUT --data-binary "$f, as it was" "$U/fotos/$f.txt"; done
export PS KA SA U ANN T HERE BIN

out=$("$PY" - <<'PYTHON'
import os, re, struct, subprocess, sys, threading, time, uuid
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.change_notify import CompletionFilter, FileSystemWatcher
from smbprotocol.create_contexts import CreateContextName, SMB2CreateContextRequest
from smbprotocol.open import (CreateDisposition, CreateOptions, DirectoryAccessMask, FileAttributes,
                              ImpersonationLevel, Open, ShareAccess)
U, ANN = os.environ["U"], os.environ["ANN"]

def curl(*args):
    return subprocess.run(["curl", "-s", "-m", "30"] + list(args), capture_output=True, text=True).stdout
def s3_put(key, body):
    curl("--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN, "-o", "/dev/null", "-X", "PUT", "--data-binary", body,
         U + "/fotos/" + key)
def s3_get(key):
    return curl("--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN, U + "/fotos/" + key)

def shard_of(guid, shards=4):
    # The server's own choice (smb_listener owner_of): FNV-1a of the ClientGuid's 16 bytes.
    h = 2166136261
    for b in guid.bytes:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h % shards
def guid_for(shard):
    while True:
        g = uuid.uuid4()
        if shard_of(g) == shard:
            return g

class Watched(dict):
    """The connection's requests, with every message no request asked for (a lease break) noted with its time."""
    def __init__(self, inner):
        super().__init__(inner)
        self.breaks = []
    def __missing__(self, message_id):
        if message_id == 0xFFFFFFFFFFFFFFFF:
            self.breaks.append(time.monotonic())
            return ops._Unsolicited()
        raise KeyError(message_id)

def lease(state):
    # SMB2_CREATE_REQUEST_LEASE_V2: key, state, flags, duration, parent key, epoch, reserved.
    c = SMB2CreateContextRequest()
    c["buffer_name"] = CreateContextName.SMB2_CREATE_REQUEST_LEASE
    c["buffer_data"] = struct.pack("<16sIIQ16sHH", uuid.uuid4().bytes, state, 0, 0, b"\0" * 16, 0, 0)
    return c

a = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos", client_guid=guid_for(0))
a.conn.outstanding_requests = seen = Watched(a.conn.outstanding_requests)
b = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos", client_guid=guid_for(1))
ses = subprocess.run([os.environ["BIN"], "mplive", "sessions", "--tsv"], capture_output=True, text=True).stdout
print("session_shards=%s" % " ".join(sorted({l.split("\t")[0] for l in ses.splitlines() if l.strip()})))

# What the client holds without sharing writes is 423 to WebDAV.
held, _ = a.open("held.txt", access=ops.READ | ops.WRITE, share=ShareAccess.FILE_SHARE_READ)
print("dav_put_held=%s" % curl("-u", ANN, "-o", "/dev/null", "-w", "%{http_code}", "-T", "/dev/null",
                               U + "/~dav/fotos/held.txt"))

# A read lease on three files; a break of one is the next message nobody asked for.
READ_CACHING = 1
opens = {}
for name in ("cross", "puts", "quiet"):
    o, got = a.open(name + ".txt", access=ops.READ, contexts=[lease(READ_CACHING)], oplock=0xFF)
    o.read(0, 16)
    opens[name] = o
    # The lease as granted: the answer's RqLs context, its state after the 16-byte key.
    granted = [struct.unpack_from("<I", bytes(c["buffer_data"].get_value()), 16)[0] for c in (got or [])
               if bytes(c["buffer_name"].get_value()) == b"RqLs"]
    print("lease_%s=%s" % (name, granted[0] if granted else "none"))
def broken_within(change, limit=1.0):
    n, t0 = len(seen.breaks), time.monotonic()
    if change:
        change()
    while time.monotonic() - t0 < limit:
        if len(seen.breaks) > n:
            return "%.0f" % ((seen.breaks[n] - t0) * 1000)
        time.sleep(0.005)
    return "none"
print("break_quiet_ms=%s" % broken_within(None))
def other_shard_writes():
    w, _ = b.open("cross.txt", access=ops.READ | ops.WRITE)
    w.write(b"CROSS", 0)
    other_shard_writes.o = w
ms = broken_within(other_shard_writes)
print("break_cross_shard=%s" % ("in time" if ms != "none" else "none"))
print("break_cross_shard_ms=%s" % ms)
other_shard_writes.o.close()
ms = broken_within(lambda: s3_put("puts.txt", "puts, from S3"))
print("break_s3=%s" % ("in time" if ms != "none" else "none"))
print("break_s3_ms=%s" % ms)

# The folder watched: an S3 PUT of a new file completes the CHANGE_NOTIFY within a second.
root = Open(a.tree, "")
root.create(ImpersonationLevel.Impersonation, DirectoryAccessMask.FILE_LIST_DIRECTORY,
            FileAttributes.FILE_ATTRIBUTE_DIRECTORY, ops.SHARE_ALL, CreateDisposition.FILE_OPEN,
            CreateOptions.FILE_DIRECTORY_FILE)
w = FileSystemWatcher(root)
w.start(CompletionFilter.FILE_NOTIFY_CHANGE_FILE_NAME | CompletionFilter.FILE_NOTIFY_CHANGE_SIZE |
        CompletionFilter.FILE_NOTIFY_CHANGE_LAST_WRITE)
time.sleep(0.3)
done = threading.Event()
def waiter():
    try:
        w.wait()
    except Exception:
        pass
    done.set()
threading.Thread(target=waiter, daemon=True).start()
t0 = time.monotonic()
s3_put("arrived.txt", "new")
told = done.wait(1.0)
print("notify=%s" % ("in time" if told else "none"))
print("notify_ms=%s" % ("%.0f" % ((time.monotonic() - t0) * 1000) if told else "none"))
print("notify_names=%s" % (" ".join(x["file_name"].get_value() for x in w.result) if told else ""))

# What the client wrote into a file S3 replaced meanwhile is kept beside it.
r, _ = a.open("report.txt", access=ops.READ | ops.WRITE)
r.write(b"smb's edit", 0)
s3_put("report.txt", "s3's version")
r.close()
time.sleep(0.5)
listing = curl("--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN, U + "/fotos?list-type=2&prefix=report")
copies = re.findall(r"<Key>(report \(conflict [^<]*\)\.txt)</Key>", listing)
print("named=%s" % s3_get("report.txt"))
print("conflict_copies=%d" % len(copies))
if copies:
    print("copy_bytes=%s" % s3_get(copies[0].replace(" ", "%20").replace("(", "%28").replace(")", "%29")))
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
echo "    | breaks: other shard $(v break_cross_shard_ms) ms, S3 $(v break_s3_ms) ms; notify $(v notify_ms) ms"
check "the two SMB clients are of different shards" "$(v session_shards | wc -w)" 2
check "a WebDAV PUT over a file the SMB client holds without sharing writes is 423" "$(v dav_put_held)" 423
check "the client is granted a read lease on each of the three files" "$(v lease_cross) $(v lease_puts) $(v lease_quiet)" "1 1 1"
check "a file nobody changes has no lease break within a second" "$(v break_quiet_ms)" none
check "a write by another shard's SMB client breaks the read lease within a second" "$(v break_cross_shard)" "in time"
check "an S3 PUT breaks the read lease within a second" "$(v break_s3)" "in time"
check "an S3 PUT completes the folder's CHANGE_NOTIFY within a second" "$(v notify)" "in time"
check "naming the file" "$(v notify_names | grep -c 'arrived.txt')" 1
check "S3's version keeps the name of a file both wrote" "$(v named)" "s3's version"
check "and the SMB client's edit is a conflict copy beside it" "$(v conflict_copies)" 1
check "holding what it wrote" "$(v copy_bytes | cut -c1-10)" "smb's edit"
drive_done
