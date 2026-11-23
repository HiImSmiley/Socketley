#!/usr/bin/env bash
# Integration test: ChannelSequence (MS-SMB2 3.3.5.2.10), what keeps a WRITE a client sent on a channel that failed,
# and sends again on another with the replay flag, from overwriting what it wrote since. An open takes the
# ChannelSequence of its CREATE; a WRITE with the same or a newer one (within half the 16-bit circle) is taken and
# moves the open on, one with an older one is STATUS_FILE_NOT_AVAILABLE, replayed or not, and writes nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no check at all: the stale replay written over the newer bytes
#   * a sequence that never moves on: the newer write's successor refused, or
#     the older one taken after a newer came
#   * arithmetic that does not wrap at 16 bits
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, ChannelSequence of replayed writes ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbchanseq
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbchanseq
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
o=$("$PY" "$HERE/lib_smb_channel_sequence.py" "$PS" "$KA" "$SA" fotos 2>&1)
val() { sed -n "s/^$1 //p" <<<"$o"; }
check "a WRITE with the open's ChannelSequence is taken" "$(val current)" 0x0
check "an older one replayed on another channel is FILE_NOT_AVAILABLE" "$(val older_replay)" 0xc0000467
check "and so without the replay flag" "$(val older)" 0xc0000467
check "a newer one is taken" "$(val newer)" 0x0
check "after which the one that was current is older, refused" "$(val was_current_now_older)" 0xc0000467
check "newer across the 16-bit wrap is taken" "$(val wrapped_newer)" 0x0
check "and what is now half a circle behind refused" "$(val far_behind)" 0xc0000467
check "the file holds the newest write, none of the stale ones" "$(val content)" wrapped
grep -q Traceback <<<"$o" && { echo "  FAIL [python]: $o"; FAIL=$((FAIL+1)); }
drive_done
