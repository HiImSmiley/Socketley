"""ChannelSequence (MS-SMB2 3.3.5.2.10) for test_storage_drive_smb_channel_sequence.sh: one open, then WRITEs and
SET_INFOs carrying the ChannelSequence a client that moved to another channel sends (smbprotocol sends 0 always; the
header class is swapped here for one that writes the number asked for). Prints "<step> <status>".

    lib_smb_channel_sequence.py PORT USER PASSWORD SHARE
"""
import sys
import uuid

import smbprotocol.connection as smbconn
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.header import SMB2HeaderRequest
from smbprotocol.open import (CreateDisposition, CreateOptions, FileAttributes, FilePipePrinterAccessMask,
                              ImpersonationLevel, Open, ShareAccess)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

port, user, password, share = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
SEQ = {"now": 0, "replay": False}


class Header(SMB2HeaderRequest):
    def __init__(self):
        super().__init__()
        self["channel_sequence"] = SEQ["now"]
        if SEQ["replay"]:
            self["flags"].set_flag(0x20000000)


smbconn.SMB2HeaderRequest = Header
conn = Connection(uuid.uuid4(), "127.0.0.1", port)
conn.connect()
sess = Session(conn, user, password, require_encryption=False)
sess.connect()
tree = TreeConnect(sess, rf"\\127.0.0.1\{share}")
tree.connect()


def write(f, seq, data, replay=False):
    SEQ["now"], SEQ["replay"] = seq, replay
    try:
        f.write(data, 0)
        return "0x0"
    except SMBResponseException as e:
        return hex(e.status)
    finally:
        SEQ["now"], SEQ["replay"] = 7, False


SEQ["now"] = 7
f = Open(tree, "seq.txt")
f.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ | FilePipePrinterAccessMask.GENERIC_WRITE,
         FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_OVERWRITE_IF,
         CreateOptions.FILE_NON_DIRECTORY_FILE)
print("current", write(f, 7, b"current"))
print("older_replay", write(f, 6, b"stale", replay=True))
print("older", write(f, 6, b"stale"))
print("newer", write(f, 8, b"newer!!"))
print("was_current_now_older", write(f, 7, b"stale"))
print("wrapped_newer", write(f, 8 + 0x7FFF, b"wrapped"))
print("far_behind", write(f, 9, b"stale"))
SEQ["now"] = 8 + 0x7FFF
print("content", f.read(0, 7).decode())
f.close()
conn.disconnect()
