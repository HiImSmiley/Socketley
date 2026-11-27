#!/usr/bin/env bash
# Integration test: what an SMB open is and keeps, driven with smbprotocol -- delete on close and DELETE_PENDING
# across connections, POSIX delete, durable handles (v2) and resilient ones surviving a cut connection, an open by
# file id after a rename, a folder's lease, a WebDAV lock and an SMB share mode against each other, the conflict copy
# when S3 changed a file an SMB client has open, and commit_after.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a disposition set on one open that a second connection's open does not see (no DELETE_PENDING), a file removed
#     while another open has it, or kept after the last close; a disposition taken back that removes it anyway
#   * DELETE_ON_CLOSE that leaves the file; POSIX delete that keeps the name, or ends the other open's reads
#   * a durable open not given back on a new connection with its CreateGuid, or given to another user
#   * LMR_REQUEST_RESILIENCY refused, a timeout over 300 s taken, a resilient open lost with the connection
#   * an open by file id that does not find a file renamed, or finds a deleted one
#   * a folder granted a write-caching lease
#   * a WebDAV PUT over a file an SMB client holds without sharing writes; an SMB write under a WebDAV lock
#   * a file S3 replaced while an SMB client wrote it: one of the two versions lost (no conflict copy)
#   * a file open and written that S3 sees before commit_after's quiet, or not after it
#   * commits in place on one open that each make and sync a journal name of their own, or leave one behind
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, opens and what they keep ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbhnd
trap daemon_stop EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos
write  = ben

[slow]
bucket       = fotos
commit_after = 3s
SHARES
drive_start smbhnd --shards 2 --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for f in a b c d e f g; do s3 "$ANN" -o /dev/null -X PUT --data-binary "file $f" "$U/fotos/$f.txt"; done
s3 "$ANN" -o /dev/null -X PUT --data-binary '' "$U/fotos/album/"
export HERE PS KA SA KB SB U SOCKETLEY_TMPD
code() { s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/$1"; }

run() { "$PY" - "$@" 2>&1; }

# ── a file overwritten again and again by smbclient (OVERWRITE_IF, emptied at the CREATE) is updated each time ──
for i in 1 2 3; do echo "save $i" > "$T/s"; smb "$ANN" fotos SMB3 "put $T/s saved.txt" >/dev/null; done
check "three overwrites by smbclient: the file holds the last" "$(s3 "$ANN" "$U/fotos/saved.txt")" "save 3"
check "and no conflict copy is made of the client's own empty commit" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=saved" | grep -c conflict)" 0

# ── delete on close, DELETE_PENDING, POSIX delete ──
out=$(run <<'PY'
import os, sys, subprocess
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.open import CreateOptions
def code(k):
    return subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--aws-sigv4", "aws:amz:us-east-1:s3",
                           "-u", os.environ["KA"] + ":" + os.environ["SA"], os.environ["U"] + "/fotos/" + k],
                          capture_output=True, text=True).stdout
d1 = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
d2 = Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
o1, _ = d1.open("a.txt", access=READ | DELETE)
o2, _ = d2.open("a.txt", access=READ)
print("set_disposition=%x" % d1.set_info(o1, 1, 13, disposition(True)))
print("third_open=%x" % d2.status_of_open("a.txt"))
o1.close()
print("after_first_close=" + code("a.txt"))
print("second_reads=" + o2.read(0, 6).decode())
o2.close()
print("after_last_close=" + code("a.txt"))
o1, _ = d1.open("b.txt", access=READ | DELETE)
d1.set_info(o1, 1, 13, disposition(True))
print("taken_back=%x" % d1.set_info(o1, 1, 13, disposition(False)))
o1.close()
print("kept=" + code("b.txt"))
o1, _ = d1.open("c.txt", access=READ | DELETE, options=CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE)
o1.close()
print("delete_on_close=" + code("c.txt"))
o1, _ = d1.open("d.txt", access=READ | DELETE)
o2, _ = d2.open("d.txt", access=READ)
print("posix=%x" % d1.set_info(o1, 1, 64, disposition_ex(0x3)))
print("posix_name=%x" % d2.status_of_open("d.txt"))
print("posix_reads=" + o2.read(0, 6).decode())
o1.close(); o2.close()
print("posix_gone=" + code("d.txt"))
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
check "a disposition set" "$(v set_disposition)" 0
check "a third open, on another connection, is DELETE_PENDING" "$(v third_open)" c0000056
check "the file stays while another open has it" "$(v after_first_close)" 200
check "which still reads it" "$(v second_reads)" "file a"
check "and goes with the last close" "$(v after_last_close)" 404
check "a disposition taken back" "$(v taken_back)" 0
check "keeps the file" "$(v kept)" 200
check "FILE_DELETE_ON_CLOSE removes it at the close" "$(v delete_on_close)" 404
check "POSIX delete is taken" "$(v posix)" 0
check "and the name is gone at once" "$(v posix_name)" c0000034
check "while the other open still reads" "$(v posix_reads)" "file d"
check "and the file is gone after" "$(v posix_gone)" 404
[ -n "$(v set_disposition)" ] || echo "$out" | tail -5

# ── durable (v2) and resilient opens over a cut connection; an open by file id ──
out=$(run <<'PY'
import os, sys, struct, uuid
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.create_contexts import (CreateContextName, SMB2CreateContextRequest, SMB2CreateDurableHandleRequestV2,
    SMB2CreateDurableHandleReconnectV2, SMB2CreateDurableHandleReconnect, SMB2CreateRequestLeaseV2)
from smbprotocol.open import RequestedOplockLevel
P, KA, SA, KB, SB = (os.environ[k] for k in ("PS", "KA", "SA", "KB", "SB"))
def ctx(name, data):
    c = SMB2CreateContextRequest()
    c["buffer_name"] = name
    c["buffer_data"] = data
    return c
client = uuid.uuid4()
d = Drive(P, KA, SA, "fotos", client)
guid = uuid.uuid4().bytes
dh = SMB2CreateDurableHandleRequestV2(); dh["timeout"] = 60000; dh["create_guid"] = guid
lease = SMB2CreateRequestLeaseV2(); lease["lease_key"] = uuid.uuid4().bytes; lease["lease_state"] = 7; lease["parent_lease_key"] = b"\0" * 16; lease["epoch"] = b"\x01\x00"
o, got = d.open("e.txt", access=READ | WRITE, contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh),
                                                       ctx(CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2, lease)],
                oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
print("durable_granted=%d" % int(any(c["buffer_name"].get_value() == b"DH2Q" for c in (got or []))))
o.write(b"durable!", 0)
fid = o.file_id
d.drop()
def reconnect(user, secret, g):
    try:
        d2 = Drive(P, user, secret, "fotos", client)
    except Exception as e:
        # A user the share is not for is refused at TREE_CONNECT already.
        return "%x" % getattr(e, "status", 1), None
    rc = SMB2CreateDurableHandleReconnectV2(); rc["file_id"] = fid; rc["create_guid"] = g
    l2 = SMB2CreateRequestLeaseV2(); l2["lease_key"] = lease["lease_key"].get_value(); l2["lease_state"] = 7; l2["parent_lease_key"] = b"\0" * 16; l2["epoch"] = b"\x01\x00"
    try:
        o2, _ = d2.open("e.txt", access=READ | WRITE, contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, rc),
                                                              ctx(CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2, l2)],
                        oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
        return "ok:" + o2.read(0, 8).decode(), o2
    except Exception as e:
        return "%x" % getattr(e, "status", 1), None
print("other_user=" + reconnect(KB, SB, guid)[0])
print("other_guid=" + reconnect(KA, SA, uuid.uuid4().bytes)[0])
r, o2 = reconnect(KA, SA, guid)
print("reconnected=" + r)
if o2: o2.close()
# Resilient: an open without a lease.
d = Drive(P, KA, SA, "fotos", client)
o, _ = d.open("f.txt", access=READ)
print("resilient_too_long=%x" % d.ioctl(o, 0x001401D4, struct.pack("<II", 300001, 0), 0)[0])
print("resilient=%x" % d.ioctl(o, 0x001401D4, struct.pack("<II", 30000, 0), 0)[0])
fid = o.file_id
d.drop()
d3 = Drive(P, KA, SA, "fotos", client)
rc = SMB2CreateDurableHandleReconnect(); rc["data"] = fid
try:
    o3, _ = d3.open("f.txt", contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT, rc)])
    print("resilient_back=ok:" + o3.read(0, 6).decode())
except Exception as e:
    print("resilient_back=%x" % getattr(e, "status", 1))
# By file id: FileInternalInformation, a rename, then FILE_OPEN_BY_FILE_ID.
o, _ = d3.open("g.txt", access=READ)
st, b = d3.query_info(o, 1, 6, 8)
fileid = b[:8]
o.close()
o, _ = d3.open("g.txt", access=READ | DELETE)
name = "moved-g.txt".encode("utf-16-le")
print("rename=%x" % d3.set_info(o, 1, 10, struct.pack("<B7xQI", 0, 0, len(name)) + name))
o.close()
from smbprotocol.open import Open, CreateOptions, CreateDisposition, ImpersonationLevel, FileAttributes
def by_id(fid8):
    o = Open(d3.tree, "x")
    req, recv = o.create(ImpersonationLevel.Impersonation, READ, FileAttributes.FILE_ATTRIBUTE_NORMAL, SHARE_ALL,
                         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE | 0x2000, send=False)
    req["buffer_path"] = fid8
    try:
        sent = d3.conn.send(req, sid=d3.session.session_id, tid=d3.tree.tree_connect_id)
        recv(sent)
        data = o.read(0, 6).decode()
        o.close()
        return "ok:" + data
    except Exception as e:
        return "%x" % getattr(e, "status", 1)
print("by_id=" + by_id(fileid))
print("by_unknown_id=" + by_id(b"\x01\x02\x03\x04\x05\x06\x07\x08"))
# A folder's lease: R and H, never W.
l3 = SMB2CreateRequestLeaseV2(); l3["lease_key"] = uuid.uuid4().bytes; l3["lease_state"] = 7; l3["parent_lease_key"] = b"\0" * 16; l3["epoch"] = b"\x01\x00"
from smbprotocol.create_contexts import SMB2CreateResponseLeaseV2
o, got = d3.open("album", access=READ, options=CreateOptions.FILE_DIRECTORY_FILE,
                 contexts=[ctx(CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2, l3)], oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
state = -1
for c in got or []:
    if c["buffer_name"].get_value() == CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2:
        r = c["buffer_data"].get_value()
        state = r["lease_state"].get_value() if hasattr(r, "fields") else struct.unpack_from("<I", r, 16)[0]
print("dir_lease=%d" % state)
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a durable v2 open is granted" "$(v durable_granted)" 1
check "and not given back to another user" "$(v other_user)" c0000034
check "nor for another CreateGuid" "$(v other_guid)" c0000034
check "but to its own on a new connection, with what it wrote" "$(v reconnected)" "ok:durable!"
check "a resiliency over 300 s is refused" "$(v resilient_too_long)" c000000d
check "LMR_REQUEST_RESILIENCY of 30 s is taken" "$(v resilient)" 0
check "and the open comes back over a new connection" "$(v resilient_back)" "ok:file f"
check "the rename" "$(v rename)" 0
check "an open by file id finds the file under its new name" "$(v by_id)" "ok:file g"
check "and an id no file has is not found" "$(v by_unknown_id)" c0000034
check "a folder's lease is R and H (3), never W" "$(v dir_lease)" 3
[ -n "$(v durable_granted)" ] || echo "$out" | tail -8

# ── WebDAV locks and SMB share modes, the conflict copy, commit_after ──
out=$(run <<'PY'
import os, sys, subprocess, time
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
P, KA, SA, U = (os.environ[k] for k in ("PS", "KA", "SA", "U"))
def dav(*args):
    return subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-u", KA + ":" + SA] + list(args),
                          capture_output=True, text=True).stdout
def s3(*args):
    return subprocess.run(["curl", "-s", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u", KA + ":" + SA] + list(args),
                          capture_output=True).stdout
d = Drive(P, KA, SA, "fotos")
s3("-X", "PUT", "--data-binary", "dav file", U + "/fotos/dav.txt")
o, _ = d.open("dav.txt", access=READ, share=1)
print("dav_put_unshared=" + dav("-X", "PUT", "--data-binary", "x", U + "/~dav/fotos/dav.txt"))
print("dav_delete_unshared=" + dav("-X", "DELETE", U + "/~dav/fotos/dav.txt"))
o.close()
o, _ = d.open("dav.txt", access=READ, share=7)
print("dav_put_shared=" + dav("-X", "PUT", "--data-binary", "y", U + "/~dav/fotos/dav.txt"))
o.close()
lock = subprocess.run(["curl", "-s", "-i", "-u", KA + ":" + SA, "-X", "LOCK", "-H", "Timeout: Second-60",
                       "--data", '<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
                       '<D:locktype><D:write/></D:locktype></D:lockinfo>', U + "/~dav/fotos/dav.txt"],
                      capture_output=True, text=True).stdout
token = [l.split(":", 1)[1].strip() for l in lock.splitlines() if l.lower().startswith("lock-token:")]
print("smb_write_under_lock=%x" % d.status_of_open("dav.txt", access=READ | WRITE))
if token:
    dav("-X", "UNLOCK", "-H", "Lock-Token: " + token[0], U + "/~dav/fotos/dav.txt")
print("smb_write_unlocked=%x" % d.status_of_open("dav.txt", access=READ | WRITE))
# S3 replaces a file an SMB client has open and written: both kept.
s3("-X", "PUT", "--data-binary", "the original", U + "/fotos/report.txt")
o, _ = d.open("report.txt", access=READ | WRITE)
o.write(b"smb's edit", 0)
s3("-X", "PUT", "--data-binary", "s3's version", U + "/fotos/report.txt")
o.close()
time.sleep(0.5)
listing = s3(U + "/fotos?list-type=2&prefix=report").decode()
print("named=" + s3(U + "/fotos/report.txt").decode())
import re
copies = re.findall(r"<Key>(report \(conflict [^<]*\)\.txt)</Key>", listing)
print("conflict_copies=%d" % len(copies))
if copies:
    import urllib.parse
    print("copy_bytes=" + s3(U + "/fotos/" + urllib.parse.quote(copies[0])).decode())
# commit_after = 3s: written and left open, S3 sees it after the quiet, not before.
s3("-X", "PUT", "--data-binary", "before", U + "/fotos/quiet.txt")
d2 = Drive(P, KA, SA, "slow")
o, _ = d2.open("quiet.txt", access=READ | WRITE)
o.write(b"after!", 0)
time.sleep(1.5)
print("at_1s=" + s3(U + "/fotos/quiet.txt").decode())
time.sleep(3.5)
print("at_5s=" + s3(U + "/fotos/quiet.txt").decode())
o.close()
# Three quiets on one open of a 1 MiB file, each a commit in place: two apply journals kept in tmp/ and written in
# turn (each name synced once), none once the file is closed (the object synced first), and the file the writes made.
TMP = os.path.join(os.environ["SOCKETLEY_TMPD"], "d", "fotos", "tmp")
journals = lambda: {n for n in os.listdir(TMP) if ".apply-" in n}
big = bytearray(os.urandom(1 << 20))
src = os.path.join(os.environ["SOCKETLEY_TMPD"], "inplace.bin")
open(src, "wb").write(big)
s3("-X", "PUT", "--data-binary", "@" + src, U + "/fotos/inplace.bin")
o, _ = d2.open("inplace.bin", access=READ | WRITE)
seen = set()
for k in range(3):
    chunk = os.urandom(4096)
    at = 4096 + k * 65536
    o.write(chunk, at)
    big[at:at + 4096] = chunk
    time.sleep(4)
    seen |= journals()
print("inplace_journals_open=%d" % len(seen))
# The last write's commit comes 3 s after it and then takes what the disk takes: waited for, not given a second.
for _ in range(100):
    if s3(U + "/fotos/inplace.bin") == bytes(big):
        break
    time.sleep(0.1)
print("inplace_mid=" + str(s3(U + "/fotos/inplace.bin") == bytes(big)))
o.close()
# The close's commit takes what the disk takes: waited for, as the bytes above are.
for _ in range(100):
    if not journals():
        break
    time.sleep(0.1)
print("inplace_journals_closed=%d" % len(journals()))
print("inplace_end=" + str(s3(U + "/fotos/inplace.bin") == bytes(big)))
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a WebDAV PUT over a file SMB holds without sharing writes is 423" "$(v dav_put_unshared)" 423
check "and a DELETE" "$(v dav_delete_unshared)" 423
check "with writes shared it is taken" "$(v dav_put_shared)" 201
check "an SMB write open under a WebDAV lock is FILE_LOCK_CONFLICT" "$(v smb_write_under_lock)" c0000054
check "and taken once it is unlocked" "$(v smb_write_unlocked)" 0
check "S3's version keeps the name" "$(v named)" "s3's version"
check "and the SMB edit is a conflict copy beside it" "$(v conflict_copies)" 1
check "holding what SMB wrote" "$(v copy_bytes)" "smb's edital"
check "commit_after = 3s: S3 has the old bytes a second after the write" "$(v at_1s)" before
check "and the new ones after the quiet" "$(v at_5s)" after!
check "three commits in place on one open: two apply journals written in turn" "$(v inplace_journals_open)" 2
check "and the file is what the writes made" "$(v inplace_mid)" True
check "no journal left once the file is closed" "$(v inplace_journals_closed)" 0
check "and the file is still what they made" "$(v inplace_end)" True
[ -n "$(v dav_put_unshared)" ] || echo "$out" | tail -8
drive_done
