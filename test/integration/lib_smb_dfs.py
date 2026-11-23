"""DFS referrals of a storage cluster's shares for test_storage_drive_smb_dfs.sh, over smbprotocol.

    lib_smb_dfs.py PORT USER PASSWORD HOST refer|follow

refer: asks HOST's IPC$ for the referral of \\HOST\\fotos (FSCTL_DFS_GET_REFERRALS) and prints whether it is a root,
its targets in order and their time to live, whether the share's tree says DFS, and what f.txt reads through
smbclient, which sends DFS paths (\\HOST\\fotos\\f.txt with SMB2_FLAGS_DFS_OPERATIONS) on a DFS share.
follow: as a client whose first target is gone does: the referral HOST gave before (from `refer`'s targets on stdin),
each target in order until one answers; prints the one that did and what f.txt reads there.
"""
import sys
import uuid

import smbclient
from smbclient._pool import dfs_request
from smbprotocol.connection import Connection
from smbprotocol.dfs import ReferralEntry
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

port, user, password, host, mode = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]


def tree(server, share):
    conn = Connection(uuid.uuid4(), server, port)
    conn.connect(timeout=5)
    sess = Session(conn, user, password)
    sess.connect()
    t = TreeConnect(sess, rf"\\{server}\{share}")
    t.connect()
    return conn, t


def read(server):
    smbclient.register_session(server, username=user, password=password, port=port)
    with smbclient.open_file(rf"\\{server}\fotos\f.txt", mode="rb", port=port) as f:
        return f.read().decode()


if mode == "refer":
    conn, ipc = tree(host, "IPC$")
    try:
        resp = dfs_request(ipc, rf"\{host}\fotos")
        entry = ReferralEntry(resp)
        print("root", entry.is_root)
        print("targets", ",".join(t.target_path for t in entry.target_list))
        print("ttl", resp["referral_entries"].get_value()[0]["time_to_live"].get_value())
    except SMBResponseException as e:
        print("refer", hex(e.status))
    conn.disconnect()
    conn, fotos = tree(host, "fotos")
    print("dfs", fotos.is_dfs_share)
    conn.disconnect()
    print("read", read(host))
else:
    for target in sys.stdin.read().strip().split(","):
        server = target.strip("\\").split("\\")[0]
        try:
            got = read(server)
            print("served", server)
            print("read", got)
            break
        except (OSError, ValueError, SMBResponseException) as e:
            print("gone", server, type(e).__name__)
