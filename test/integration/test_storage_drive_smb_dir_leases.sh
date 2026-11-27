#!/usr/bin/env bash
# Integration test: a folder's lease over SMB (MS-SMB2 3.3.4.7) as Windows 11 Explorer holds one -- a change in the
# folder breaks it to none (the listing is to be read again, as Windows breaks it), except a change the holder made itself through an open
# that names the folder's lease as its ParentLeaseKey; the same change without that key, or by another client, breaks
# it. smbprotocol drives the client, with the lease breaks taken off the connection beside its answers.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no lease granted on a folder (CREATE dropping it, as before B73), or one with W in it
#   * the holder's own change, under its ParentLeaseKey, breaking its own folder lease (Explorer re-reading the
#     folder after each file it saves)
#   * a change without the key, or by another client, not breaking it (a stale listing on the client)
#   * a break to something other than H, or one not asking for the acknowledgement it must
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB, folder leases and ParentLeaseKey ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: smbprotocol is not installed"; exit 0; }
daemon_isolate drdirlease
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start drdirlease
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for d in own other; do s3 "$ANN" -o /dev/null -X PUT --data-binary seed "$U/fotos/$d/seed.txt"; done

"$PY" - "$PS" "$KA" "$SA" > "$T/leases.out" 2>&1 <<'PY'
import struct, sys, threading, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.header import Commands
from smbprotocol.open import (Open, ImpersonationLevel, FilePipePrinterAccessMask, FileAttributes, ShareAccess,
                              CreateDisposition, CreateOptions, RequestedOplockLevel)
from smbprotocol.create_contexts import CreateContextName, SMB2CreateContextRequest, SMB2CreateRequestLeaseV2
port, user, secret = int(sys.argv[1]), sys.argv[2], sys.argv[3]
A = FilePipePrinterAccessMask

class breaks:
    """Stands where smbprotocol looks up the request of an answer: a lease break comes with message id 2^64 - 1."""
    class _zero:
        def get_value(self): return 0
    def __init__(self):
        self.got, self.session_id, self.async_id = [], None, None
        self.message = {"reserved": self._zero()}
        self.response_event, self.response_event_lock = threading.Event(), threading.Lock()
    @property
    def response(self): return None
    @response.setter
    def response(self, header):
        if header is None or header["command"].get_value() != Commands.SMB2_OPLOCK_BREAK:
            return
        b = header["data"].get_value()
        # Lease Break Notification: StructureSize, NewEpoch, Flags, LeaseKey, CurrentLeaseState, NewLeaseState, ...
        if len(b) >= 44 and struct.unpack_from("<H", b, 0)[0] == 44:
            flags, = struct.unpack_from("<I", b, 4)
            cur, new = struct.unpack_from("<II", b, 24)
            self.got.append((b[8:24], cur, new, flags))

class drive:
    def __init__(self):
        self.conn = Connection(uuid.uuid4(), "127.0.0.1", port); self.conn.connect()
        self.caught = breaks()
        self.conn.outstanding_requests[0xFFFFFFFFFFFFFFFF] = self.caught
        self.s = Session(self.conn, user, secret, require_encryption=False); self.s.connect()
        self.t = TreeConnect(self.s, r"\\127.0.0.1\fotos"); self.t.connect()
    def open(self, name, folder=False, create=False, key=None, state=0, parent=None):
        o = Open(self.t, name)
        ctxs, oplock = None, RequestedOplockLevel.SMB2_OPLOCK_LEVEL_NONE
        if key:
            l = SMB2CreateRequestLeaseV2()
            l["lease_key"] = key; l["lease_state"] = state
            l["lease_flags"] = 4 if parent else 0          # SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET
            l["parent_lease_key"] = parent or b"\0" * 16
            l["epoch"] = b"\0\0"
            c = SMB2CreateContextRequest()
            c["buffer_name"] = CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2
            c["buffer_data"] = l
            ctxs, oplock = [c], RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE
        got = o.create(ImpersonationLevel.Impersonation,
                       A.FILE_READ_DATA | A.FILE_READ_ATTRIBUTES | (0 if folder else A.FILE_WRITE_DATA),
                       FileAttributes.FILE_ATTRIBUTE_DIRECTORY if folder else FileAttributes.FILE_ATTRIBUTE_NORMAL,
                       ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
                       CreateDisposition.FILE_CREATE if create else CreateDisposition.FILE_OPEN,
                       CreateOptions.FILE_DIRECTORY_FILE if folder else CreateOptions.FILE_NON_DIRECTORY_FILE,
                       create_contexts=ctxs, oplock_level=oplock)
        granted = -1
        # create() gives the answer's contexts as their parsed data: the lease is the one with a lease_state.
        for c in got or []:
            if hasattr(c, "fields") and "lease_state" in c.fields:
                granted = c["lease_state"].get_value()
        return o, granted
    def save(self, name, **lease):
        o, _ = self.open(name, create=True, **lease)
        o.write(b"saved", 0)
        o.close()
    def ack(self, key, state):
        class lease_break_ack:
            COMMAND = Commands.SMB2_OPLOCK_BREAK
            def __init__(self, b): self.b = b
            def pack(self): return self.b
            def __len__(self): return len(self.b)
        # StructureSize 36, Reserved, Flags, LeaseKey, LeaseState, LeaseDuration.
        req = self.conn.send(lease_break_ack(struct.pack("<HHI16sIQ", 36, 0, 0, key, state, 0)),
                             self.s.session_id, self.t.tree_connect_id)
        self.conn.receive(req)
    def wait_break(self, key, seconds):
        end = time.time() + seconds
        while time.time() < end:
            for b in self.caught.got:
                if b[0] == key:
                    return b
            time.sleep(0.05)
        return None

def told(b):
    return "none" if b is None else "%d->%d ack=%d" % (b[1], b[2], b[3] & 1)

a, other = drive(), drive()
own_key, other_key = uuid.uuid4().bytes, uuid.uuid4().bytes
own_dir, granted = a.open("own", folder=True, key=own_key, state=7)
print("granted %d" % granted)
# A file the holder saves under its folder's lease: its own change, no break.
a.save(r"own\mine.txt", key=uuid.uuid4().bytes, state=7, parent=own_key)
print("own " + told(a.wait_break(own_key, 2.0)))
# The same without the ParentLeaseKey: a change the lease does not know of.
a.save(r"own\plain.txt")
b = a.wait_break(own_key, 3.0)
print("plain " + told(b))
if b and b[3] & 1:
    a.ack(own_key, b[2])
# Another client's file in a folder the first holds a lease on.
other_dir, _ = a.open("other", folder=True, key=other_key, state=7)
other.save(r"other\theirs.txt", key=uuid.uuid4().bytes, state=7, parent=uuid.uuid4().bytes)
b = a.wait_break(other_key, 3.0)
print("other " + told(b))
if b and b[3] & 1:
    a.ack(other_key, b[2])
PY
v() { sed -n "s/^$1 //p" "$T/leases.out"; }
grep -q Traceback "$T/leases.out" && sed 's/^/    /' "$T/leases.out" | tail -8
check "a folder's lease is granted, R and H" "$(v granted)" 3
check "the holder's own file under its ParentLeaseKey breaks nothing" "$(v own)" none
check "the same without the key breaks the lease to none" "$(v plain)" "3->0 ack=1"
check "and another client's file does" "$(v other)" "3->0 ack=1"
drive_done
