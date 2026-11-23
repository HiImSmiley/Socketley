#!/usr/bin/env bash
# Integration test: SMB persistent handles (CONTINUOUS_AVAILABILITY) over a restart of the runtime -- a share with
# `persistent = on` says CONTINUOUS_AVAILABILITY at TREE_CONNECT, a DH2Q with PERSISTENT there is granted PERSISTENT;
# the runtime stopped and started on its directory, the open is back: its ShareAccess none still holds against another
# client, a DH2C with another CreateGuid is NOT_FOUND, the one with its own gets the open with the bytes it wrote; a
# share without `persistent` grants no PERSISTENT; a persistent open whose timeout ran out across the restart is gone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * CONTINUOUS_AVAILABILITY said by a share that keeps nothing, or not said by one that does
#   * a persistent open lost by the restart (the handles file not written, or not read back)
#   * its share mode not held while it waits for its client (another client writes under it)
#   * the open given to a CreateGuid that is not its own, or bytes it wrote lost
#   * a persistent open that never expires
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, persistent handles over a restart ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbpersistx
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[vm]
bucket     = fotos
persistent = on

[plain]
bucket = fotos
SHARES
drive_start smbpersist --shares "$T/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for f in disk.img short.img plain.img; do s3 "$ANN" -o /dev/null -X PUT --data-binary 'before' "$U/fotos/$f"; done
export PS KA SA KB SB HERE T
run() {
    "$PY" - "$@" 2>&1 <<'PY'
import json, os, sys, uuid
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.create_contexts import (CreateContextName, SMB2CreateContextRequest, SMB2CreateDurableHandleRequestV2,
    SMB2CreateDurableHandleReconnectV2, SMB2CreateDurableHandleResponseV2)
P, KA, SA, KB, SB, T = (os.environ[k] for k in ("PS", "KA", "SA", "KB", "SB", "T"))
STATE = T + "/persist.json"
def ctx(name, data):
    c = SMB2CreateContextRequest()
    c["buffer_name"] = name
    c["buffer_data"] = data
    return c
def out(k, v): print("%s=%s" % (k, v), flush=True)
def dh2q(d, name, timeout, guid):
    dh = SMB2CreateDurableHandleRequestV2(); dh["timeout"] = timeout; dh["flags"] = 2; dh["create_guid"] = guid
    o, got = d.open(name, access=READ | WRITE, share=0, contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2, dh)])
    flags = -1
    for c in got or []:
        if c["buffer_name"].get_value() == b"DH2Q":
            b = c["buffer_data"].get_value()
            r = SMB2CreateDurableHandleResponseV2(); r.unpack(b if isinstance(b, bytes) else b.pack()); flags = r["flags"].get_value()
    return o, flags
def dh2c(client, guid, fid, name):
    d = Drive(P, KA, SA, "vm", client)
    rc = SMB2CreateDurableHandleReconnectV2(); rc["file_id"] = fid; rc["create_guid"] = guid; rc["flags"] = 2
    try:
        o, _ = d.open(name, access=READ | WRITE, share=0, contexts=[ctx(CreateContextName.SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2, rc)])
        return "ok", o
    except Exception as e:
        return "%x" % getattr(e, "status", 1), None
step = sys.argv[1]
if step == "before":
    client = uuid.uuid4()
    d = Drive(P, KA, SA, "vm", client)
    out("vm_ca", int(bool(d.tree.is_ca_share)))
    out("plain_ca", int(bool(Drive(P, KA, SA, "plain").tree.is_ca_share)))
    guid = uuid.uuid4().bytes
    o, flags = dh2q(d, "disk.img", 60000, guid)
    out("granted_flags", flags)
    o.write(b"written before the restart", 0)
    sguid = uuid.uuid4().bytes
    s, sflags = dh2q(d, "short.img", 2000, sguid)
    out("short_flags", sflags)
    json.dump({"client": str(client), "guid": guid.hex(), "fid": o.file_id.hex(), "sguid": sguid.hex(),
               "sfid": s.file_id.hex()}, open(STATE, "w"))
    d.drop()
elif step == "plain":
    p = Drive(P, KA, SA, "plain")
    try:
        _, flags = dh2q(p, "plain.img", 60000, uuid.uuid4().bytes)
    except Exception as e:
        flags = "%x" % getattr(e, "status", 1)
    out("plain_flags", flags)
elif step == "after":
    s = json.load(open(STATE))
    client = uuid.UUID(s["client"])
    # Another client: a connection of its own GUID.
    other = Drive(P, KA, SA, "vm")
    out("other_open", "%x" % other.status_of_open("disk.img", access=WRITE))
    out("wrong_guid", dh2c(client, uuid.uuid4().bytes, bytes.fromhex(s["fid"]), "disk.img")[0])
    r, o = dh2c(client, bytes.fromhex(s["guid"]), bytes.fromhex(s["fid"]), "disk.img")
    out("reconnected", r)
    if o:
        out("bytes", o.read(0, 26).decode())
        o.close()
    out("other_after_close", "%x" % other.status_of_open("disk.img", access=WRITE))
    out("short_back", dh2c(client, bytes.fromhex(s["sguid"]), bytes.fromhex(s["sfid"]), "short.img")[0])
    out("short_other", "%x" % other.status_of_open("short.img", access=WRITE))
PY
}
restart() {
    "$BIN" stop smbpersist >/dev/null 2>&1
    sleep "$1"
    "$BIN" start smbpersist >/dev/null 2>&1
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
}
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
out=$(run before)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -8 | sed "s/^/    | /"
check "a share with persistent = on says CONTINUOUS_AVAILABILITY" "$(v vm_ca)" 1
check "one without does not" "$(v plain_ca)" 0
check "DH2Q PERSISTENT there is granted PERSISTENT" "$(v granted_flags)" 2
check "and so with a short timeout" "$(v short_flags)" 2
sleep 1.5
check "the persistent handles are written down" "$(ls "$T"/d/.fs/handles.* >/dev/null 2>&1 && echo yes)" yes

restart 4
out=$(run after)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -8 | sed "s/^/    | /"
check "after the restart its ShareAccess none still holds against another client" "$(v other_open)" c0000043
check "a DH2C with another CreateGuid is NOT_FOUND" "$(v wrong_guid)" c0000034
check "the DH2C with its own CreateGuid gets the open back" "$(v reconnected)" ok
check "with the bytes it wrote before the restart" "$(v bytes)" "written before the restart"
check "closed, the file is free" "$(v other_after_close)" 0
check "and S3 reads what was written" "$(s3 "$ANN" "$U/fotos/disk.img" | head -c 26)" "written before the restart"
check "an open whose timeout ran out across the restart is gone" "$(v short_back)" c0000034
check "and holds the file no more" "$(v short_other)" 0
out=$(run plain)
check "a share without persistent grants no PERSISTENT" "$(v plain_flags | grep -cx 2)" 0
drive_done
