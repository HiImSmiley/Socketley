"""What the network drive tests ask of an SMB server beyond smbclient, over smbprotocol: a signed-in tree, opens with
create contexts, SET_INFO and IOCTL of raw bytes, and the status each answer had.

Only ever imported by a test's inline Python (sys.path gets this directory); run_all.sh globs test_*.sh only.
"""
import struct
import uuid

from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.ioctl import SMB2IOCTLRequest, SMB2IOCTLResponse
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, ImpersonationLevel, Open,
                              SMB2SetInfoRequest, SMB2QueryInfoRequest, SMB2QueryInfoResponse)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

READ = 0x00120089
WRITE = 0x00120116
DELETE = 0x00010000
ALL = 0x001F01FF
SHARE_ALL = 7
OK = 0


class Drive:
    def __init__(self, port, user, secret, share, client_guid=None):
        # A client's GUID is the same on all its connections (Windows, cifs): the server keeps them on one shard.
        self.conn = Connection(client_guid or uuid.uuid4(), "127.0.0.1", int(port))
        self.conn.connect()
        self.session = Session(self.conn, user, secret)
        self.session.connect()
        self.tree = TreeConnect(self.session, r"\\127.0.0.1\%s" % share)
        self.tree.connect()

    def open(self, name, access=READ, share=SHARE_ALL, disposition=CreateDisposition.FILE_OPEN,
             options=CreateOptions.FILE_NON_DIRECTORY_FILE, contexts=None, oplock=0):
        """An open of `name`, and the create contexts it answered with; raises SMBResponseException."""
        o = Open(self.tree, name)
        ctx = o.create(ImpersonationLevel.Impersonation, access, FileAttributes.FILE_ATTRIBUTE_NORMAL, share,
                       disposition, options, create_contexts=contexts, oplock_level=oplock)
        return o, ctx

    def status_of_open(self, name, **kw):
        try:
            o, _ = self.open(name, **kw)
            o.close()
            return OK
        except SMBResponseException as e:
            return e.status

    def _call(self, req):
        try:
            sent = self.conn.send(req, sid=self.session.session_id, tid=self.tree.tree_connect_id)
            return OK, self.conn.receive(sent)
        except SMBResponseException as e:
            return e.status, None

    def set_info(self, o, info_type, info_class, buffer, additional=0):
        req = SMB2SetInfoRequest()
        req["info_type"] = info_type
        req["file_info_class"] = info_class
        req["file_id"] = o.file_id
        req["additional_information"] = additional
        req["buffer"] = buffer
        return self._call(req)[0]

    def query_info(self, o, info_type, info_class, length=4096, additional=0):
        req = SMB2QueryInfoRequest()
        req["info_type"] = info_type
        req["file_info_class"] = info_class
        req["file_id"] = o.file_id
        req["output_buffer_length"] = length
        req["additional_information"] = additional
        st, resp = self._call(req)
        if st != OK:
            return st, b""
        r = SMB2QueryInfoResponse()
        r.unpack(resp["data"].get_value())
        return OK, r["buffer"].get_value()

    def ioctl(self, o, ctl_code, data=b"", max_out=65536, fsctl=True):
        req = SMB2IOCTLRequest()
        req["ctl_code"] = ctl_code
        req["file_id"] = o.file_id if o is not None else b"\xff" * 16
        req["max_input_response"] = 0
        req["max_output_response"] = max_out
        req["flags"] = 1 if fsctl else 0
        req["buffer"] = data
        st, resp = self._call(req)
        if st != OK:
            return st, b""
        r = SMB2IOCTLResponse()
        r.unpack(resp["data"].get_value())
        return OK, r["buffer"].get_value()

    def drop(self):
        """The TCP connection cut, as a client that lost its network: no LOGOFF, no CLOSE."""
        self.conn.transport.close()


def disposition(delete=True):
    return struct.pack("<B", 1 if delete else 0)


def disposition_ex(flags):
    return struct.pack("<I", flags)
