"""Persistent and durable SMB opens for test_storage_drive_smb_persistent.sh, over smbprotocol.

    lib_smb_persistent.py PORT USER PASSWORD SHARE STATE open|other|reconnect

open: a CREATE of p.txt asking DH2Q with the persistent flag, read and write, sharing only reads; writes "persist me",
locks bytes 0-9 exclusively and drops the connection without a CLOSE or a LOGOFF. It prints the tree's CA flag and the flags of the DH2Q answer,
and keeps the client GUID, the CreateGuid and the file id in STATE (JSON).
other: another client opening p.txt for writing: its status. otherlock: another client opening it for reading (the
share mode lets it) and locking bytes 0-9 at once: its status.
reconnect: the first client again (its GUID), a CREATE with DH2C naming the open: its status, then what the open
reads, its unlock of bytes 0-9 (the lock is still its own), and a CLOSE.
leaseopen: a persistent open of l.txt under a lease (RWH, v2), as Linux's cifs asks for one, "leased me" written and the
connection dropped; its client GUID, CreateGuid, file id and lease key kept in STATE. leasereconnect: that client again,
DH2C with the same lease: its status and what it reads. leasestranger: the same with another client GUID: its status.
replay: a persistent open of r.txt, then its CREATE sent again with SMB2_FLAGS_REPLAY_OPERATION (as a client sends it
on another channel when the first one failed): its status and whether it names the same file id; then the same CREATE
without the flag, which is a second open and meets the first one's share mode.
"""
import json
import sys
import uuid

from smbprotocol.connection import Connection
from smbprotocol.create_contexts import (CreateContextName, DurableHandleFlags, SMB2CreateContextRequest,
                                         SMB2CreateDurableHandleReconnectV2, SMB2CreateDurableHandleRequestV2)
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, FilePipePrinterAccessMask,
                              ImpersonationLevel, LockFlags, Open, ShareAccess, SMB2LockElement)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

port, user, password, share, state, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
RW = FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE


def tree_of(guid):
    conn = Connection(guid, "127.0.0.1", int(port))
    conn.connect()
    sess = Session(conn, user, password)
    sess.connect()
    tree = TreeConnect(sess, r"\\127.0.0.1\%s" % share)
    tree.connect()
    return conn, tree


def context(name, data):
    c = SMB2CreateContextRequest()
    c["buffer_name"] = name
    c["buffer_data"] = data
    return c


def create(tree, disposition, contexts, share_access=ShareAccess.FILE_SHARE_READ, access=RW):
    f = Open(tree, "p.txt")
    got = f.create(ImpersonationLevel.Impersonation, access, FileAttributes.FILE_ATTRIBUTE_NORMAL, share_access,
                   disposition, CreateOptions.FILE_NON_DIRECTORY_FILE, create_contexts=contexts)
    return f, got or []


def lock(f, flags):
    e = SMB2LockElement()
    e["offset"] = 0
    e["length"] = 10
    e["flags"] = flags
    try:
        f.lock([e])
        return "0x0"
    except SMBResponseException as ex:
        return hex(ex.status)


if mode == "open":
    guid, create_guid = uuid.uuid4(), uuid.uuid4()
    conn, tree = tree_of(guid)
    print("ca", tree.is_ca_share)
    dh = SMB2CreateDurableHandleRequestV2()
    dh["timeout"] = 120000
    dh["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
    dh["create_guid"] = create_guid
    f, got = create(tree, CreateDisposition.FILE_OVERWRITE_IF,
                    [context(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh)])
    flags = [g["flags"].get_value() for g in got if hasattr(g, "fields") and "flags" in g.fields and "timeout" in g.fields]
    print("granted", flags[0] if flags else "none")
    f.write(b"persist me", 0)
    print("locked", lock(f, LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK | LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY))
    json.dump({"guid": str(guid), "create_guid": str(create_guid), "file_id": f.file_id.hex()}, open(state, "w"))
    conn.disconnect(close=False)
elif mode == "other":
    conn, tree = tree_of(uuid.uuid4())
    try:
        f, _ = create(tree, CreateDisposition.FILE_OPEN, None, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE)
        print("other", "0x0")
        f.close()
    except SMBResponseException as e:
        print("other", hex(e.status))
    conn.disconnect()
elif mode == "otherlock":
    conn, tree = tree_of(uuid.uuid4())
    try:
        f, _ = create(tree, CreateDisposition.FILE_OPEN, None,
                      ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE, FilePipePrinterAccessMask.GENERIC_READ)
        print("otherlock", lock(f, LockFlags.SMB2_LOCKFLAG_SHARED_LOCK | LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY))
        f.close()
    except SMBResponseException as e:
        print("otherlock", "open " + hex(e.status))
    conn.disconnect()
elif mode == "replay":
    import smbprotocol.connection as smbconn
    guid, create_guid = uuid.uuid4(), uuid.uuid4()
    conn, tree = tree_of(guid)

    def dh2q():
        dh = SMB2CreateDurableHandleRequestV2()
        dh["timeout"] = 120000
        dh["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
        dh["create_guid"] = create_guid
        return [context(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh)]

    def make(replay):
        f = Open(tree, "r.txt")
        flags = smbconn.Smb2Flags.SMB2_FLAGS_DFS_OPERATIONS
        if replay:
            # smbprotocol sends no replay flag of its own: it goes out with the DFS one on a tree said to be DFS,
            # which a server of no cluster takes as no DFS at all.
            smbconn.Smb2Flags.SMB2_FLAGS_DFS_OPERATIONS = 0x10000000 | 0x20000000
            tree.is_dfs_share = True
        try:
            f.create(ImpersonationLevel.Impersonation, RW, FileAttributes.FILE_ATTRIBUTE_NORMAL,
                     ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_OVERWRITE_IF, CreateOptions.FILE_NON_DIRECTORY_FILE,
                     create_contexts=dh2q())
            return f, "0x0"
        except SMBResponseException as e:
            return None, hex(e.status)
        finally:
            smbconn.Smb2Flags.SMB2_FLAGS_DFS_OPERATIONS = flags
            tree.is_dfs_share = False

    first, s = make(False)
    print("replay_first", s)
    again, s = make(True)
    print("replay_again", s)
    print("replay_same_id", again is not None and first is not None and again.file_id == first.file_id)
    _, s = make(False)
    print("replay_unflagged", s)
    conn.disconnect()
elif mode.startswith("lease"):
    from smbprotocol.create_contexts import LeaseState, SMB2CreateRequestLeaseV2
    from smbprotocol.open import RequestedOplockLevel

    def leased(tree, disposition, durable, key):
        rq = SMB2CreateRequestLeaseV2()
        rq["lease_key"] = key
        rq["parent_lease_key"] = b"\0" * 16
        rq["epoch"] = 0
        rq["reserved"] = 0
        rq["lease_state"] = (LeaseState.SMB2_LEASE_READ_CACHING | LeaseState.SMB2_LEASE_HANDLE_CACHING |
                             LeaseState.SMB2_LEASE_WRITE_CACHING)
        f = Open(tree, "l.txt")
        f.create(ImpersonationLevel.Impersonation, RW, FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ,
                 disposition, CreateOptions.FILE_NON_DIRECTORY_FILE,
                 create_contexts=[durable, context(CreateContextName.SMB2_CREATE_REQUEST_LEASE, rq)],
                 oplock_level=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
        return f

    if mode == "leaseopen":
        guid, create_guid, key = uuid.uuid4(), uuid.uuid4(), uuid.uuid4().bytes
        conn, tree = tree_of(guid)
        dh = SMB2CreateDurableHandleRequestV2()
        dh["timeout"] = 120000
        dh["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
        dh["create_guid"] = create_guid
        f = leased(tree, CreateDisposition.FILE_OVERWRITE_IF,
                   context(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh), key)
        f.write(b"leased me", 0)
        json.dump({"guid": str(guid), "create_guid": str(create_guid), "file_id": f.file_id.hex(), "key": key.hex()},
                  open(state, "w"))
        print("leaseopen", "0x0")
        conn.disconnect(close=False)
    else:
        s = json.load(open(state))
        conn, tree = tree_of(uuid.UUID(s["guid"]) if mode == "leasereconnect" else uuid.uuid4())
        dc = SMB2CreateDurableHandleReconnectV2()
        dc["file_id"] = bytes.fromhex(s["file_id"])
        dc["create_guid"] = uuid.UUID(s["create_guid"])
        dc["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
        try:
            f = leased(tree, CreateDisposition.FILE_OPEN,
                       context(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, dc), bytes.fromhex(s["key"]))
            print(mode, "0x0")
            print(mode + "_read", f.read(0, 64).decode())
            f.close()
        except SMBResponseException as e:
            print(mode, hex(e.status))
        conn.disconnect()
else:
    s = json.load(open(state))
    conn, tree = tree_of(uuid.UUID(s["guid"]))
    dc = SMB2CreateDurableHandleReconnectV2()
    dc["file_id"] = bytes.fromhex(s["file_id"])
    dc["create_guid"] = uuid.UUID(s["create_guid"])
    dc["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
    try:
        f, _ = create(tree, CreateDisposition.FILE_OPEN,
                      [context(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, dc)])
        print("reconnect", "0x0")
        print("read", f.read(0, 64).decode())
        print("unlock", lock(f, LockFlags.SMB2_LOCKFLAG_UNLOCK))
        f.close()
    except SMBResponseException as e:
        print("reconnect", hex(e.status))
    conn.disconnect()
