"""Persistent and durable SMB opens for test_storage_drive_smb_persistent.sh, over smbprotocol.

    lib_smb_persistent.py PORT USER PASSWORD SHARE STATE open|other|reconnect

open: a CREATE of p.txt asking DH2Q with the persistent flag, read and write, sharing only reads; writes "persist me"
and drops the connection without a CLOSE or a LOGOFF. It prints the tree's CA flag and the flags of the DH2Q answer,
and keeps the client GUID, the CreateGuid and the file id in STATE (JSON).
other: another client opening p.txt for writing: its status.
reconnect: the first client again (its GUID), a CREATE with DH2C naming the open: its status, then what the open
reads, and a CLOSE.
"""
import json
import sys
import uuid

from smbprotocol.connection import Connection
from smbprotocol.create_contexts import (CreateContextName, DurableHandleFlags, SMB2CreateContextRequest,
                                         SMB2CreateDurableHandleReconnectV2, SMB2CreateDurableHandleRequestV2)
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, FilePipePrinterAccessMask,
                              ImpersonationLevel, Open, ShareAccess)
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


def create(tree, disposition, contexts, share_access=ShareAccess.FILE_SHARE_READ):
    f = Open(tree, "p.txt")
    got = f.create(ImpersonationLevel.Impersonation, RW, FileAttributes.FILE_ATTRIBUTE_NORMAL, share_access,
                   disposition, CreateOptions.FILE_NON_DIRECTORY_FILE, create_contexts=contexts)
    return f, got or []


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
        f.close()
    except SMBResponseException as e:
        print("reconnect", hex(e.status))
    conn.disconnect()
