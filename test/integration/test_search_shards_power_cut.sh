#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a --shards runtime acknowledged is on the disk after a power cut.  The runtime's directory
# (the task log, indexes.json, the keys) lies on one dm-flakey device and each of the index's three partitions
# (indexes/r/p<k>, written by shard k) on its own (lib_power_cut.sh); after the writes all four drop every write at
# once, the processes are killed and the filesystems unmounted, then mounted again as the disks hold them and the
# runtime started on them.  Each partition on its own device because an fsync on ext4 commits the whole filesystem's
# journal: on one device the sync of shard 0's task log would carry a shard's segment file that missed its own.
# test_search_power_cut.sh is the one-worker case, test_search_shards_recovery.sh the kill -9 one (the page cache
# outlives the process, so it cannot see a missing sync).  Needs sudo without a password and dm-flakey.
#
# A sharded runtime keeps no journal (search_run.cpp attach_journal): a partition's batch is a segment file and its
# MANIFEST, each replaced with the data and the directory synced, and the task is answered once every shard's is.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a shard whose segment file or MANIFEST is not synced before its part of the task is answered (the sync left out
#     for one shard: its documents gone after the cut, the others' there)
#   * a task answered succeeded before every shard had its partition on the disk
#   * an update acknowledged before the cut found with its old value after it
#   * a runtime that does not start whole on the disks the cut left (a shard refusing its partition)
#   * a document found twice or one never acknowledged (a partition replayed into another)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_power_cut.sh"

echo "=== Integration: a --shards runtime's acknowledged writes survive a power cut of every shard's disk ==="
pc_need || exit 0

daemon_isolate search_shards_power_cut
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1940))
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    local k
    for k in 0 1 2; do mountpoint -q "$T/base/s/indexes/r/p$k" 2>/dev/null && sudo -n umount -l "$T/base/s/indexes/r/p$k"; done
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
search_keys "$T/keys"

# The shard workers listening on the port (each its own listener), the daemon aside.
shard_pids() { ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | sort -u; }
whole() { [ "$(shard_pids | wc -l)" -eq 3 ] && curl -s -o /dev/null "http://127.0.0.1:$P/health"; }
write() {
    local t
    t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$1,\"v\":\"$2\"}]" --max-time 10 | task_of)
    [ -n "$t" ] && [ "$(wait_task "$P" "$t")" = succeeded ] && echo "$1"
}
found() {
    local i out=""
    for i in $(seq "$1" "$2"); do
        [ "$(api "$P" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] && out="$out $i"
    done
    echo "${out# }"
}

# The base device, then one device a partition mounted where the shard will make it, before the runtime exists.
pc_make base "$T/base" || { bad "device base" "dm-flakey"; exit 1; }
for k in 0 1 2; do
    mkdir -p "$T/base/s/indexes/r/p$k"
    pc_make "p$k" "$T/base/s/indexes/r/p$k" || { bad "device p$k" "dm-flakey"; exit 1; }
done
daemon_start "$BIN"
printf 'r private partitions=3\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/base/s" --schema "$T/schema" --shards 3 --fsync always -s >/dev/null 2>&1 ||
    bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do whole && break; sleep 0.1; done
same "three shard workers listen" "$(shard_pids | wc -l | tr -d ' ')" "3"
write 0 base >/dev/null; sync   # the index made and settled, so what the cut takes is the writes after
# Each partition written where its device is: none of its files left on the base device beneath the mount.
same "each partition on its own device" "$(for k in 0 1 2; do [ -e "$T/base/s/indexes/r/p$k/MANIFEST" ] && findmnt -n -o SOURCE "$T/base/s/indexes/r/p$k" | grep -c "skl-pc-$$-p$k"; done | tr -d '\n')" "111"

manifests() { for k in 0 1 2; do md5sum < "$T/base/s/indexes/r/p$k/MANIFEST" | cut -c1-32; done; }
before=$(manifests)
acked=$(for n in $(seq 1 45); do write "$n" "one $n"; done | tr '\n' ' '); acked=${acked% }
[ -n "$(write 45 changed)" ] || bad "the update acknowledged" "not succeeded"
# How the documents fell: a test whose acknowledged ones all sat on one shard would not see the others' syncs.
spread=$(paste -d' ' <(echo "$before") <(manifests) | while read -r a b; do [ "$a" != "$b" ] && echo -n y || echo -n n; done)

pc_cut base p0 p1 p2 || bad "drop writes" "dmsetup"
mapfile -t pids < <(shard_pids)
kill -9 "$SOCKETLEY_DPID" "${pids[@]}" 2>/dev/null
wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_sweep "$SOCKETLEY_SOCKET"
for k in 0 1 2; do pc_unmount "p$k" || bad "p$k: unmount" "the mount stayed busy"; done
pc_unmount base || bad "base: unmount" "the mount stayed busy"
pc_restore base || bad "base: mount again" "the device did not mount after the cut"
for k in 0 1 2; do pc_restore "p$k" || bad "p$k: mount again" "the device did not mount after the cut"; done
rm -f "$SOCKETLEY_SOCKET"
daemon_start "$BIN"
for _ in $(seq 1 100); do whole && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done

same "the runtime starts whole on the disks after the cut" "$(shard_pids | wc -l | tr -d ' ') $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "3 200"
same "the writes acknowledged" "$(echo "$acked" | wc -w)" "45"
same "every shard wrote a partition of them" "$spread" "yyy"
same "every acknowledged document is there after the power cut" "$(found 1 45)" "$acked"
same "an update acknowledged before the cut is the value found" "$(api "$P" GET /indexes/r/documents/45 | jq_py 'print(d.get("v"))')" "changed"
same "none doubled, none never acknowledged" "$(api "$P" GET /indexes/r/stats | jq_py 'print(d["numberOfDocuments"])')" "46"
same "a search over the shards finds them all" "$(api "$P" POST /indexes/r/search --data '{"q":"","limit":1}' | jq_py 'print(d["estimatedTotalHits"])')" "46"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
