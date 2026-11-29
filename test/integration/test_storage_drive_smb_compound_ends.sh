#!/usr/bin/env bash
# Integration test: the rest of a compound behind a waiting command runs after whatever ended that command, never
# inside it. A signed-in client sends a LOCK on a range another connection holds with a related TREE_DISCONNECT (or
# LOGOFF) behind it, which waits with the LOCK, then a TREE_DISCONNECT (or LOGOFF) of its own: that one ends the LOCK,
# and the related one ran inside it and took away the tree (the session) it went on to erase -- a use after free that
# ended the storage's worker, and every client's S3 with it. Two LOGOFFs in one compound did the same through the first
# one's answer. A CHANGE_NOTIFY with a related request behind it never waits there (INTERNAL_ERROR, as Windows answers).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the related rest run inside the command that ended its LOCK: the worker gone (no answer, the connection
#     reset), or the answers in the old order -- the related TREE_DISCONNECT answered SUCCESS, not NAME_DELETED
#   * the same through LOGOFF: the related LOGOFF answered SUCCESS, not USER_SESSION_DELETED
#   * a LOCK that no longer waits behind another connection's: "both LOCKs wait" short of 2
#   * a NOTIFY that waits with a related request behind it: no INTERNAL_ERROR, the related one held for a change
#   * a worker that came back by its restart: another connection's open made before no longer answering
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what ends a waiting command's compound ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbends
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbends
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'still here' "$U/fotos/a.txt"

export PS KA SA
"$PY" - > "$T/ends.out" 2>&1 <<'PYTHON'
import os, uuid
from smbprotocol.change_notify import SMB2ChangeNotifyRequest
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (CreateDisposition, CreateOptions, ImpersonationLevel, LockFlags, Open,
                               SMB2LockElement, SMB2LockRequest)
from smbprotocol.session import Session, SMB2Logoff
from smbprotocol.tree import TreeConnect, SMB2TreeDisconnect

def signed_in():
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos")
    t.connect()
    return c, s, t

def status(c, req):
    try:
        return "%08x" % c.receive(req, timeout=10)["status"].get_value()
    except SMBResponseException as e:
        return "%08x" % e.status
    except Exception as e:
        return type(e).__name__

def opened(t):
    f = Open(t, "a.txt")
    f.create(ImpersonationLevel.Impersonation, 0x00120089, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    return f

def lock_of(f, flags):
    e = SMB2LockElement()
    e["offset"] = 0
    e["length"] = 4
    e["flags"] = flags
    q = SMB2LockRequest()
    q["file_id"] = f.file_id
    q["locks"] = [e]
    return q

def waiting(c, s, t, behind):
    q = lock_of(opened(t), LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK)
    reqs = c.send_compound([q, behind], s.session_id, t.tree_connect_id, related=True)
    # The interim answer, read where it lies: receive() would give the request up with it.
    reqs[0].response_event.wait(10)
    print("waits %08x" % reqs[0].response["status"].get_value(), flush=True)
    return reqs

# Another connection's open, which only a worker that never went away still knows.
kc, ks, kt = signed_in()
kept = opened(kt)
# Its lock on the range is what the others' LOCKs wait behind.
kept_lock = kc.send(lock_of(kept, LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK | LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY),
                    ks.session_id, kt.tree_connect_id)
print("kept locks %s" % status(kc, kept_lock), flush=True)

def tree():
    c, s, t = signed_in()
    reqs = waiting(c, s, t, SMB2TreeDisconnect())
    own = c.send(SMB2TreeDisconnect(), s.session_id, t.tree_connect_id)
    print("tree: own %s lock %s related %s" % (status(c, own), status(c, reqs[0]), status(c, reqs[1])), flush=True)

def logoff():
    c, s, t = signed_in()
    reqs = waiting(c, s, t, SMB2Logoff())
    own = c.send(SMB2Logoff(), s.session_id, t.tree_connect_id)
    print("logoff: own %s lock %s related %s" % (status(c, own), status(c, reqs[0]), status(c, reqs[1])), flush=True)

def two_logoffs():
    c, s, t = signed_in()
    reqs = c.send_compound([SMB2Logoff(), SMB2Logoff()], s.session_id, t.tree_connect_id, related=True)
    print("two logoffs: %s %s" % (status(c, reqs[0]), status(c, reqs[1])), flush=True)

def notify_not_last():
    c, s, t = signed_in()
    d = Open(t, "")
    d.create(ImpersonationLevel.Impersonation, 0x00100081, 0x10, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_DIRECTORY_FILE)
    n = SMB2ChangeNotifyRequest()
    n["output_buffer_length"] = 4096
    n["file_id"] = d.file_id
    n["completion_filter"] = 1
    reqs = c.send_compound([n, SMB2TreeDisconnect()], s.session_id, t.tree_connect_id, related=True)
    print("notify not last: notify %s related %s" % (status(c, reqs[0]), status(c, reqs[1])), flush=True)

# Each on a connection of its own; a worker that went away answers the next one nothing.
for attack in (tree, logoff, two_logoffs, notify_not_last):
    try:
        attack()
    except Exception as e:
        print("%s: %s" % (attack.__name__, type(e).__name__), flush=True)

try:
    print("kept open reads %r" % kept.read(0, 64), flush=True)
except Exception as e:
    print("kept open: %s" % type(e).__name__, flush=True)
PYTHON
sed 's/^/  /' "$T/ends.out"
check "another connection holds the range" "$(grep '^kept locks' "$T/ends.out")" "kept locks 00000000"
check "both LOCKs wait" "$(grep -c '^waits 00000103' "$T/ends.out")" 2
# STATUS_RANGE_NOT_LOCKED 0xc000007e, STATUS_NETWORK_NAME_DELETED 0xc00000c9, STATUS_USER_SESSION_DELETED 0xc0000203.
check "a TREE_DISCONNECT ends the LOCK, and the related one behind it finds the tree gone" \
    "$(grep '^tree:' "$T/ends.out")" "tree: own 00000000 lock c000007e related c00000c9"
check "a LOGOFF ends the LOCK, and the related one behind it finds the session gone" \
    "$(grep '^logoff:' "$T/ends.out")" "logoff: own 00000000 lock c000007e related c0000203"
check "two LOGOFFs in one compound are both answered" "$(grep '^two logoffs:' "$T/ends.out")" "two logoffs: 00000000 00000000"
# STATUS_INTERNAL_ERROR 0xc00000e5 (MS-SMB2 <159>, <162>; smbtorture smb2.compound.interim2).
check "a NOTIFY with a related request behind it does not wait, and the related one goes on" \
    "$(grep '^notify not last:' "$T/ends.out")" "notify not last: notify c00000e5 related 00000000"
check "the worker never went away: another connection's open reads on" "$(grep '^kept open' "$T/ends.out")" \
    "kept open reads b'still here'"
check "and a new client is served" "$(smb "$ANN" fotos SMB3_11 ls | grep -c ' a.txt ')" 1
drive_done
