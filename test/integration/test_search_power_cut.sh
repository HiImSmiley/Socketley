#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a task acknowledged is on the disk -- a power cut, not a kill.  The index directory lies on a
# dm-flakey device over a small sparse loop image; after the writes are acknowledged the device drops every write
# from then on, the processes are killed and the filesystem unmounted (what was only in the page cache is gone, as
# in a power cut), then the device is mounted again and the runtime started on it.  A kill -9 cannot show a missing
# sync -- the page cache outlives the process -- this can.  Needs sudo without a password and dm-flakey; skipped
# without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a task reported succeeded before the journal's sync reached the disk (an fdatasync skipped or answered early)
#   * an update acknowledged before the cut found with its old value after it
#   * a journal whose tail the cut tore stopping the start
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

echo "=== Integration: acknowledged writes survive a power cut ==="
sudo -n true 2>/dev/null || { echo "  SKIP: needs sudo without a password"; exit 0; }
for t in dmsetup losetup mkfs.ext4 blockdev; do
    command -v "$t" >/dev/null 2>&1 || [ -x "/usr/sbin/$t" ] || { echo "  SKIP: $t is required"; exit 0; }
done
sudo -n modprobe dm_flakey 2>/dev/null; sudo -n dmsetup targets 2>/dev/null | grep -q '^flakey' || { echo "  SKIP: no dm-flakey"; exit 0; }

daemon_isolate search_power_cut
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1936))
DM="skl-flakey-$$"
MNT="$T/mnt"
LOOP=""
cleanup() {
    # The processes first, the mount, the device and the loop after, then the daemon's own cleanup.
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    mountpoint -q "$MNT" 2>/dev/null && sudo -n umount -l "$MNT"
    sudo -n dmsetup remove "$DM" 2>/dev/null
    [ -n "$LOOP" ] && sudo -n losetup -d "$LOOP" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT

# A sparse image of 256 MiB (a few MiB written), the device passing every write until it is told to drop them.
# Suspended with --nolockfs to change its table: a plain suspend freezes the filesystem, and the freeze syncs it --
# every write the cut should take, put on the disk first.
truncate -s 256M "$T/disk.img"
LOOP=$(sudo -n losetup -f --show "$T/disk.img") || { bad "losetup" "no loop device"; exit 1; }
SECTORS=$(sudo -n blockdev --getsz "$LOOP")
up()   { sudo -n dmsetup suspend --nolockfs "$DM" && sudo -n dmsetup reload "$DM" --table "0 $SECTORS flakey $LOOP 0 3600 0" && sudo -n dmsetup resume "$DM"; }
down() { sudo -n dmsetup suspend --nolockfs "$DM" && sudo -n dmsetup reload "$DM" --table "0 $SECTORS flakey $LOOP 0 0 3600 1 drop_writes" && sudo -n dmsetup resume "$DM"; }
sudo -n dmsetup create "$DM" --table "0 $SECTORS flakey $LOOP 0 3600 0" || { bad "dmsetup" "no flakey device"; exit 1; }
sudo -n mkfs.ext4 -q -F "/dev/mapper/$DM" >/dev/null 2>&1
mkdir -p "$MNT"
# commit=300: ext4 would otherwise write what it holds out on its own within 5 s, a sync of its own the test would see.
mnt() { sudo -n mount -o commit=300 "/dev/mapper/$DM" "$MNT" && sudo -n chown "$(id -u):$(id -g)" "$MNT"; }
mnt || { bad "mount" "the flakey device did not mount"; exit 1; }

daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$MNT/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
# The index made and settled first (its settings, its first segment), so what the cut takes is the writes after.
t=$(api "$P" POST /indexes/r/documents --data '[{"id":0,"v":"base"}]' | task_of); wait_task "$P" "$t" >/dev/null
sync
acked=()
for n in $(seq 1 30); do
    t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$n,\"v\":\"one $n\"}]" | task_of)
    [ -n "$t" ] && [ "$(wait_task "$P" "$t")" = succeeded ] && acked+=("$n")
done
t=$(api "$P" POST /indexes/r/documents --data '[{"id":30,"v":"changed"}]' | task_of)
[ "$(wait_task "$P" "$t")" = succeeded ] || bad "the update acknowledged" "task $t"

# The cut: from now on nothing reaches the disk; the processes go, and with the unmount what was only in memory.
down || bad "drop writes" "dmsetup reload"
wpid=$(ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
kill -9 "$SOCKETLEY_DPID" 2>/dev/null; [ -n "$wpid" ] && kill -9 "$wpid" 2>/dev/null
wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_sweep "$SOCKETLEY_SOCKET"
for _ in $(seq 1 50); do sudo -n umount "$MNT" 2>/dev/null && break; sleep 0.1; done
mountpoint -q "$MNT" && bad "unmount" "the mount stayed busy"
up && mnt || bad "mount again" "the device did not mount after the cut"

# Started again on what the disk holds.
rm -f "$SOCKETLEY_SOCKET"
daemon_start "$BIN"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P/health" && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done
same "the runtime starts on the disk after the cut" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "200"
missing=""
for i in "${acked[@]}"; do
    [ "$(api "$P" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] || missing="$missing $i"
done
same "every acknowledged document is there after the power cut" "$missing" ""
same "the writes acknowledged" "${#acked[@]}" "30"
same "an update acknowledged before the cut is the value found" "$(api "$P" GET /indexes/r/documents/30 | jq_py 'print(d.get("v"))')" "changed"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
