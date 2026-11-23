#!/usr/bin/env bash
# Integration test: every connection of one SMB client (one ClientGuid, as Windows and cifs give all theirs) served by
# one shard of four, so a durable open parked by a lost connection is found by the reconnect whichever shard the
# kernel's SO_REUSEPORT gave the new connection; another client may be on another shard.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * connections of one ClientGuid on more than one shard (the session ids' top byte, B36)
#   * a durable reconnect (DH2C) that lands on another shard and finds nothing, in some of twenty tries
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a client's connections on one shard of four ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbshard
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbshard --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'data' "$U/fotos/d.txt"
export HERE PS KA SA
out=$("$PY" - 2>&1 <<'PY'
import os, sys, uuid
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.create_contexts import (CreateContextName, SMB2CreateContextRequest, SMB2CreateDurableHandleRequestV2,
    SMB2CreateDurableHandleReconnectV2, SMB2CreateRequestLeaseV2)
from smbprotocol.open import RequestedOplockLevel
P, KA, SA = (os.environ[k] for k in ("PS", "KA", "SA"))
def ctx(name, data):
    c = SMB2CreateContextRequest(); c["buffer_name"] = name; c["buffer_data"] = data; return c
client = uuid.uuid4()
shards = set()
for _ in range(20):
    d = Drive(P, KA, SA, "fotos", client)
    shards.add(d.session.session_id >> 56)
print("one_client_shards=%d" % len(shards))
others = set()
for _ in range(20):
    d = Drive(P, KA, SA, "fotos")
    others.add(d.session.session_id >> 56)
print("many_clients_shards=%d" % len(others))
found = 0
for i in range(20):
    d = Drive(P, KA, SA, "fotos", client)
    g = uuid.uuid4().bytes
    dh = SMB2CreateDurableHandleRequestV2(); dh["timeout"] = 60000; dh["create_guid"] = g
    ls = SMB2CreateRequestLeaseV2(); ls["lease_key"] = uuid.uuid4().bytes; ls["lease_state"] = 7; ls["parent_lease_key"] = b"\0" * 16; ls["epoch"] = b"\x01\x00"
    o, _ = d.open("d.txt", contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh),
                                     ctx(CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2, ls)],
                  oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
    fid = o.file_id
    d.drop()
    d2 = Drive(P, KA, SA, "fotos", client)
    rc = SMB2CreateDurableHandleReconnectV2(); rc["file_id"] = fid; rc["create_guid"] = g
    l2 = SMB2CreateRequestLeaseV2(); l2["lease_key"] = ls["lease_key"].get_value(); l2["lease_state"] = 7; l2["parent_lease_key"] = b"\0" * 16; l2["epoch"] = b"\x01\x00"
    try:
        o2, _ = d2.open("d.txt", contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, rc),
                                          ctx(CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2, l2)],
                        oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
        if o2.read(0, 4) == b"data":
            found += 1
        o2.close()
    except Exception:
        pass
print("reconnects_found=%d" % found)
PY
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "twenty connections of one client are on one shard" "$(v one_client_shards)" 1
check "twenty clients spread over more than one" "$([ "$(v many_clients_shards)" -gt 1 ] && echo yes)" yes
check "and every durable reconnect of the client finds its open" "$(v reconnects_found)" 20
drive_done
