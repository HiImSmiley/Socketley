#!/usr/bin/env bash
# Integration test: SMB2_CREATE_APP_INSTANCE_ID and _VERSION (MS-SMB2 3.3.5.9.13, .15), what a failover cluster's
# client sends so its new node takes the files its old node had open. An open under an application instance from
# another client closes the first one of the same file and instance -- the first one's handle is FILE_CLOSED after --
# however the first one shares the file; without an instance, or under another, the share mode holds; the same client
# closes nothing of its own. With versions, an older one is FILE_FORCED_CLOSED and the open stays; a newer one takes
# over.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the context not read: the second open a SHARING_VIOLATION
#   * the first open closed in name only (its handle still reads)
#   * any instance (or none) closing another's open
#   * the client's own opens closed by itself
#   * the version ignored or compared the wrong way
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, application instances (failover) ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbappinst
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbappinst
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
o=$("$PY" "$HERE/lib_smb_app_instance.py" "$PS" "$KA" "$SA" fotos 2>&1)
val() { sed -n "s/^$1 //p" <<<"$o"; }
check "the first open under an instance" "$(val a_open)" 0x0
check "another client's open under the same instance is taken, though the first shares nothing" "$(val b_same_instance)" 0x0
check "and the first open is closed: its handle is FILE_CLOSED" "$(val a_after)" 0xc0000128
check "an open under no instance meets the share mode" "$(val c_no_instance)" 0xc0000043
check "and one under another instance too" "$(val c_other_instance)" 0xc0000043
check "the same client closes nothing of its own" "$(val b_again_same_client)" 0xc0000043
check "a versioned open" "$(val v5_open)" 0x0
check "an older version is FILE_FORCED_CLOSED" "$(val v4_open)" 0xc00000b6
check "and the open stays" "$(val v5_after_v4)" 0x0
check "a newer version takes over" "$(val v51_open)" 0x0
check "and closes the older" "$(val v5_after_v51)" 0xc0000128
check "the file written through the first open was kept when it was closed" "$(s3 "$ANN" "$U/fotos/a.txt")" "held by a"
grep -q Traceback <<<"$o" && { echo "  FAIL [python]: $o"; FAIL=$((FAIL+1)); }

drive_done
