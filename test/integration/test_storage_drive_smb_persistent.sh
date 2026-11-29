#!/usr/bin/env bash
# Integration test: persistent SMB opens on a share with `persistent` outlive the worker. The share is
# continuously available (the tree says CA), a DH2Q asking for a persistent handle is granted one, and after the
# client's connection is lost and the runtime stopped and started, the open waits in .fs/handles.<shard> with its
# share modes -- another client's open for writing is a sharing violation -- until the first client reconnects it
# (DH2C) and reads what it wrote; the byte-range lock it held is held still (another client's lock of the range is
# refused) and its own to release. On a share without the setting the tree is not CA, the handle is not persistent and
# nothing is there to reconnect after the restart.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * persistent not reaching the tree (no CONTINUOUS_AVAILABILITY) or
#     reaching a share without it
#   * DH2Q's persistent flag not granted on a CA share, or granted elsewhere
#   * the open not written to the durable file on stop, or not read back at
#     the start (the reconnect OBJECT_NAME_NOT_FOUND)
#   * the restored open without its share modes (the other writer let in), or without its byte-range locks (another
#     client's lock of the same bytes granted)
#   * the open's writes lost across the restart
#   * a leased open's ClientGuid not kept across the restart: its client's DH2C OBJECT_NAME_NOT_FOUND, which cifs.ko
#     answers a FLUSH in flight at the stop with EBADF (test_storage_drive_smb_stop_drains)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, persistent opens across a restart ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbpersist
trap 'daemon_stop' EXIT
daemon_start "$BIN"
F="$SOCKETLEY_TMPD/shares"
cat > "$F" <<'SHARES'
[ca]
bucket     = fotos
prefix     = ca/
persistent
write      = ann

[plain]
bucket = fotos
prefix = plain/
write  = ann
SHARES
drive_start smbpersist --shares "$F"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
lib() { "$PY" "$HERE/lib_smb_persistent.py" "$PS" "$KA" "$SA" "$@" 2>&1; }
val() { sed -n "s/^$2 //p" <<<"$1"; }
restart() {
    "$BIN" stop smbpersist >/dev/null 2>&1
    "$BIN" start smbpersist >/dev/null 2>&1
    local _
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
    sleep 0.5
}

o=$(lib ca "$T/ca.json" open)
check "a share with persistent is continuously available" "$(val "$o" ca)" True
check "DH2Q asking for a persistent handle is granted one" "$(val "$o" granted)" 2
check "and its open locks bytes 0-9" "$(val "$o" locked)" 0x0
p=$(lib plain "$T/plain.json" open)
check "a share without it is not" "$(val "$p" ca)" False
check "and gives no persistent handle (no lease: no durable one either)" "$(val "$p" granted)" none
lo=$(lib ca "$T/lease.json" leaseopen)
check "a persistent open under a lease, as cifs makes one" "$(val "$lo" leaseopen)" 0x0
restart
check "the waiting opens are in the durable file of the worker that stopped" \
    "$(cat "$T"/d/.fs/handles.* 2>/dev/null | grep -c .)" 2
check "after the restart, another client is not given the leased open" \
    "$(val "$(lib ca "$T/lease.json" leasestranger)" leasestranger)" 0xc0000034
lr=$(lib ca "$T/lease.json" leasereconnect)
check "its own client reconnects it (a restart kept its ClientGuid)" "$(val "$lr" leasereconnect)" 0x0
check "and reads what it wrote" "$(val "$lr" leasereconnect_read)" "leased me"
check "after the restart, another client's open for writing is a sharing violation" \
    "$(val "$(lib ca "$T/x.json" other)" other)" 0xc0000043
check "after the restart, another client's lock of those bytes is refused: the lock came back" \
    "$(val "$(lib ca "$T/x.json" otherlock)" otherlock)" 0xc0000055
check "the line in the durable file keeps the lock" "$(cut -f16 "$T"/d/.fs/handles.* 2>/dev/null | grep -c '^0:10:x$')" 1
r=$(lib ca "$T/ca.json" reconnect)
check "the first client reconnects its open" "$(val "$r" reconnect)" 0x0
check "and the lock is its own to release" "$(val "$r" unlock)" 0x0
check "and reads what it wrote before the restart" "$(val "$r" read)" "persist me"
check "closed, the file is the object S3 reads" "$(s3 "$ANN" "$U/fotos/ca/p.txt")" "persist me"
# The file is written again at the listener's next sweep, within a few seconds.
kept() { cat "$T"/d/.fs/handles.* 2>/dev/null | grep -c .; }
for _ in $(seq 1 100); do [ "$(kept)" = 0 ] && break; sleep 0.1; done
check "closed, it is no longer kept for the next worker" "$(kept)" 0
check "on the share without persistent nothing is there to reconnect" \
    "$(val "$(lib plain "$T/plain.json" reconnect)" reconnect)" 0xc0000034
# A CREATE replayed on another channel (multichannel's failover, MS-SMB2 3.3.5.9.10) is answered with the open it made.
rp=$(lib ca "$T/r.json" replay)
check "a persistent open, then its CREATE replayed (REPLAY_OPERATION): answered" "$(val "$rp" replay_first) $(val "$rp" replay_again)" "0x0 0x0"
check "with the same open, not a second one" "$(val "$rp" replay_same_id)" True
check "the same CREATE without the flag is a second open, which meets the first one's share mode" \
    "$(val "$rp" replay_unflagged)" 0xc0000043
grep -q Traceback <<<"$o$p$r$rp" && { echo "  FAIL [python]: $o $p $r $rp"; FAIL=$((FAIL+1)); }

drive_done
