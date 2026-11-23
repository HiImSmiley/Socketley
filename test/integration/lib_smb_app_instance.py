"""SMB2_CREATE_APP_INSTANCE_ID and _VERSION (MS-SMB2 3.3.5.9.13, .15) for test_storage_drive_smb_app_instance.sh:
clients of their own ClientGuid opening one file with no sharing, under application instances; prints a line per
step, "<step> <status>".

    lib_smb_app_instance.py PORT USER PASSWORD SHARE
"""
import struct
import sys
import uuid

from smbprotocol.connection import Connection
from smbprotocol.create_contexts import CreateContextName, SMB2CreateContextRequest
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, FilePipePrinterAccessMask,
                              ImpersonationLevel, Open)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

port, user, password, share = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
RW = FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE


def client():
    conn = Connection(uuid.uuid4(), "127.0.0.1", port)
    conn.connect()
    sess = Session(conn, user, password)
    sess.connect()
    tree = TreeConnect(sess, rf"\\127.0.0.1\{share}")
    tree.connect()
    return conn, tree


def ctx(name, data):
    c = SMB2CreateContextRequest()
    c["buffer_name"] = name
    c["buffer_data"] = data
    return c


def app_id(i):
    return ctx(CreateContextName.SMB2_CREATE_APP_INSTANCE_ID, struct.pack("<HH16s", 20, 0, i))


def app_version(high, low):
    return ctx(CreateContextName.SMB2_CREATE_APP_INSTANCE_VERSION, struct.pack("<HHIQQ", 24, 0, 0, high, low))


def open_file(tree, name, contexts):
    f = Open(tree, name)
    try:
        f.create(ImpersonationLevel.Impersonation, RW, FileAttributes.FILE_ATTRIBUTE_NORMAL, 0,
                 CreateDisposition.FILE_OPEN_IF, CreateOptions.FILE_NON_DIRECTORY_FILE, create_contexts=contexts or None)
        return f, "0x0"
    except SMBResponseException as e:
        return None, hex(e.status)


def read(f):
    try:
        f.read(0, 1)
        return "0x0"
    except SMBResponseException as e:
        return hex(e.status)


X, Y = uuid.uuid4().bytes, uuid.uuid4().bytes
(ca, ta), (cb, tb), (cc, tc) = client(), client(), client()
fa, s = open_file(ta, "a.txt", [app_id(X)])
print("a_open", s)
fa.write(b"held by a", 0)
fb, s = open_file(tb, "a.txt", [app_id(X)])
print("b_same_instance", s)
print("a_after", read(fa))
_, s = open_file(tc, "a.txt", [])
print("c_no_instance", s)
_, s = open_file(tc, "a.txt", [app_id(Y)])
print("c_other_instance", s)
# The same client with the same instance closes nothing of its own: its second open meets its first's share mode.
_, s = open_file(tb, "a.txt", [app_id(X)])
print("b_again_same_client", s)
# Versions (3.1.1): an older one is refused, a newer one takes over.
f5, s = open_file(ta, "v.txt", [app_id(Y), app_version(5, 0)])
print("v5_open", s)
f5.write(b"v", 0)
_, s = open_file(tb, "v.txt", [app_id(Y), app_version(4, 9)])
print("v4_open", s)
print("v5_after_v4", read(f5))
_, s = open_file(tb, "v.txt", [app_id(Y), app_version(5, 1)])
print("v51_open", s)
print("v5_after_v51", read(f5))
for c in (ca, cb, cc):
    try:
        c.disconnect()
    except Exception:
        pass
