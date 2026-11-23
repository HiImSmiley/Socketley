"""Sessions and opens across shards, for test_storage_drive_smb_cross_shard.sh (a storage with --shards 2), over
smbprotocol: clients whose ClientGuid names one shard or the other, and channels bound to a session over QUIC.

    lib_smb_cross_shard.py appinst PORT USER PASSWORD SHARE PSHARE
        application instances (SMB2_CREATE_APP_INSTANCE_ID, _VERSION) where the old open and the new one are of
        clients of different shards: a live open, a parked persistent one (on PSHARE, persistent = on), versions.
    lib_smb_cross_shard.py bind TCP_PORT QUIC_PORT USER PASSWORD SHARE N
        a session over TCP, then N further channels bound to it (SESSION_SETUP with BINDING), each a QUIC connection
        of its own through the bridge on QUIC_PORT, which lands on whichever shard its datagrams reach; on each, a
        tree connected and a file written and read back.
Each step prints "<step> <result>".
"""
import hashlib
import struct
import sys
import uuid

import spnego
from smbprotocol.connection import Connection, Dialects
from smbprotocol.create_contexts import (CreateContextName, DurableHandleFlags, SMB2CreateContextRequest,
                                         SMB2CreateDurableHandleRequestV2)
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, FilePipePrinterAccessMask,
                              ImpersonationLevel, Open)
from smbprotocol.session import Session, SMB2SessionSetupRequest, SMB2SessionSetupResponse
from smbprotocol.tree import TreeConnect

RW = FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE


def shard_of(guid, shards=2):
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


def client(port, user, password, share, guid):
    conn = Connection(guid, "127.0.0.1", port)
    conn.connect()
    sess = Session(conn, user, password, require_encryption=False)
    sess.connect()
    tree = TreeConnect(sess, rf"\\127.0.0.1\{share}")
    tree.connect()
    return conn, sess, tree


def ctx(name, data):
    c = SMB2CreateContextRequest()
    c["buffer_name"] = name
    c["buffer_data"] = data
    return c


def app_id(i):
    return ctx(CreateContextName.SMB2_CREATE_APP_INSTANCE_ID, struct.pack("<HH16s", 20, 0, i))


def app_version(high, low):
    return ctx(CreateContextName.SMB2_CREATE_APP_INSTANCE_VERSION, struct.pack("<HHIQQ", 24, 0, 0, high, low))


def persistent():
    dh = SMB2CreateDurableHandleRequestV2()
    dh["timeout"] = 120000
    dh["flags"].set_flag(DurableHandleFlags.SMB2_DHANDLE_FLAG_PERSISTENT)
    dh["create_guid"] = uuid.uuid4()
    return ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh)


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


def appinst(port, user, password, share, pshare):
    ga, gb = guid_for(0), guid_for(1)
    X, Y, Z = uuid.uuid4().bytes, uuid.uuid4().bytes, uuid.uuid4().bytes
    ca, _, ta = client(port, user, password, share, ga)
    cb, _, tb = client(port, user, password, share, gb)
    print("shards", shard_of(ga), shard_of(gb))
    fa, s = open_file(ta, "x.txt", [app_id(X)])
    print("a_open", s)
    fa.write(b"held by a", 0)
    _, s = open_file(tb, "x.txt", [app_id(X)])
    print("b_takes_over", s)
    print("a_after", read(fa))
    # Versions across the shards: an older one refused, a newer one taking over.
    f5, s = open_file(ta, "v.txt", [app_id(Y), app_version(5, 0)])
    print("v5_open", s)
    f5.write(b"v", 0)
    _, s = open_file(tb, "v.txt", [app_id(Y), app_version(4, 9)])
    print("v4_open", s)
    print("v5_after_v4", read(f5))
    _, s = open_file(tb, "v.txt", [app_id(Y), app_version(5, 1)])
    print("v51_open", s)
    print("v5_after_v51", read(f5))
    # A persistent open parked when its client's connection went (its node failed), taken over by a client of the
    # other shard under the same instance.
    cp, _, tp = client(port, user, password, pshare, ga)
    fp, s = open_file(tp, "p.txt", [persistent(), app_id(Z)])
    print("p_open", s)
    fp.write(b"parked", 0)
    cp.disconnect(close=False)
    cq, _, tq = client(port, user, password, pshare, gb)
    fq, s = open_file(tq, "p.txt", [app_id(Z)])
    print("q_takes_parked", s)
    if fq:
        print("q_reads", fq.read(0, 6).decode())
    for c in (ca, cb, cq):
        try:
            c.disconnect()
        except Exception:
            pass


def bind(conn2, primary, user, password):
    """SESSION_SETUP with BINDING for `primary` on `conn2`, signed with the session's key; the channel's own key after
    (MS-SMB2 3.2.5.3.1: derived from this binding's session key and conn2's preauth hash)."""
    conn2.session_table[primary.session_id] = primary
    context = spnego.client(user, password, service="cifs", hostname="127.0.0.1",
                            options=spnego.NegotiateOptions.session_key, protocol="ntlm")
    hashes = []
    in_token = None
    while not context.complete:
        out_token = context.step(in_token)
        if not out_token:
            break
        req = SMB2SessionSetupRequest()
        req["flags"] = 1  # SMB2_SESSION_FLAG_BINDING
        req["security_mode"] = conn2.client_security_mode
        req["buffer"] = out_token
        request = conn2.send(req, sid=primary.session_id, credit_request=64)
        mid = request.message["message_id"].get_value()
        try:
            response = conn2.receive(request)
        except SMBResponseException as e:
            if e.status != 0xC0000016:  # MORE_PROCESSING_REQUIRED
                return hex(e.status), None
            response = e.header
        hashes += conn2.preauth_integrity_session_hash_value.pop(mid)
        setup = SMB2SessionSetupResponse()
        setup.unpack(response["data"].get_value())
        in_token = setup["buffer"].get_value()
    key = context.session_key[:16].ljust(16, b"\0")
    preauth = b"\0" * 64
    for m in conn2.preauth_integrity_hash_value + hashes:
        preauth = hashlib.sha512(preauth + m).digest()
    chan = Session(conn2, user, password)
    chan.session_id = primary.session_id
    chan.session_key = key
    chan.signing_key = primary._smb3kdf(key, b"SMBSigningKey\x00", preauth)
    chan.signing_required = True
    chan.encrypt_data = False
    chan._connected = True
    conn2.session_table[primary.session_id] = chan
    return "0x0", chan


def bind_many(tcp_port, quic_port, user, password, share, n):
    g = uuid.uuid4()
    c1, primary, _ = client(tcp_port, user, password, share, g)
    print("primary_shard", shard_of(g))
    bound = worked = 0
    for i in range(n):
        conn2 = Connection(g, "127.0.0.1", quic_port)
        conn2.connect(dialect=Dialects.SMB_3_1_1)
        s, chan = bind(conn2, primary, user, password)
        if s != "0x0":
            print("bind_failed", s)
            continue
        bound += 1
        try:
            t = TreeConnect(chan, rf"\\127.0.0.1\{share}")
            t.connect()
            f, st = open_file(t, f"chan{i}.txt", [])
            if f:
                f.write(f"channel {i}".encode(), 0)
                got = f.read(0, 64).decode()
                if got == f"channel {i}":
                    worked += 1
                else:
                    print("chan_read", i, repr(got))
                f.close()
            else:
                print("chan_open", i, st)
        except SMBResponseException as e:
            print("chan_io", hex(e.status))
    print("bound", bound)
    print("worked", worked)
    c1.disconnect()


mode = sys.argv[1]
if mode == "appinst":
    appinst(int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])
else:
    bind_many(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6], int(sys.argv[7]))
