#!/usr/bin/env bash
# Integration test: a power loss while a network drive's file is written in place. The storage runs on LazyFS (a FUSE
# file system that keeps every byte not synced in a cache of its own and drops it on `lazyfs::clear-cache`, as a disk
# loses its cache when the power goes). An SMB client writes 4 KiB into a 1 MiB file and flushes, N times (each FLUSH
# is answered once its commit is made, so each is a commit the client was told of), the daemon and its workers are
# killed with the file still open, LazyFS drops what was not synced, and the runtime starts again: the file must be
# what the last answered FLUSH made it -- with N = 1 (one journal), 2 (both in turn) and 5 (each written over again).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a commit answered before its bytes were durable anywhere (the journal not synced, or the object's file written
#     unsynced with no journal behind it)
#   * a journal written over while the commit before the one it held was not yet synced into the file
#   * a start that applies the two journals out of their order, or not the one the file already reads as having reached
#   * commits that never went in place (a rename instead) and so test nothing here
#
# Needs LazyFS 0.3.1 built (LAZYFS_DIR: its lazyfs/ directory, with build/lazyfs), /dev/fuse with fusermount3, and
# Python with smbprotocol; skipped without them.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a power loss between commits in place (LazyFS) ==="
LZ="${LAZYFS_DIR:-}"
[ -n "$LZ" ] && [ -x "$LZ/build/lazyfs" ] || { echo "  SKIP: LAZYFS_DIR names no built LazyFS"; exit 0; }
[ -c /dev/fuse ] && command -v fusermount3 >/dev/null || { echo "  SKIP: no /dev/fuse or fusermount3"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }

daemon_isolate crashlz
T="$SOCKETLEY_TMPD"
ROOT="$T/lzroot"; MNT="$T/lzmnt"; FIFO="$T/faults.fifo"; DONE="$T/faults.done"
mkdir -p "$ROOT" "$MNT"
cat > "$T/lazyfs.toml" <<TOML
[faults]
fifo_path="$FIFO"
fifo_path_completed="$DONE"
[cache]
apply_eviction=false
[cache.simple]
custom_size="512mb"
blocks_per_page=1
[filesystem]
log_all_operations=false
logfile=""
TOML
# Mounted for this user alone, which the storage runs as (allow_other would need user_allow_other in /etc/fuse.conf).
# From inside $T with the config named alone: LazyFS takes a config path holding "-o" anywhere (case aside) for an
# option, which mktemp's random letters make one run in a dozen.
(cd "$T" && exec env -u SOCKETLEY_SOCKET "$LZ/build/lazyfs" "$MNT" --config-path lazyfs.toml -o modules=subdir \
    -o subdir="$ROOT" -f) > "$T/lazyfs.log" 2>&1 &
LZPID=$!
for _ in $(seq 1 100); do grep -q " $MNT fuse" /proc/mounts && [ -p "$FIFO" ] && break; sleep 0.1; done
grep -q " $MNT fuse" /proc/mounts || { echo "  FAIL [LazyFS mounts]: $(tail -3 "$T/lazyfs.log")"; exit 1; }
cleanup() {
    local p
    for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done
    fusermount3 -uz "$MNT" 2>/dev/null
    kill "$LZPID" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
# The store's files on LazyFS, the daemon's own state beside it.
mkdir -p "$MNT/d"; ln -s "$MNT/d" "$T/d"

# LazyFS takes no lease (FUSE), which a commit in place otherwise holds.
export SOCKETLEY_STORAGE_APPLY_NO_LEASE=1
daemon_start "$BIN"
# One shard, so the stats asked are those of the worker the SMB connection and its commits are on.
drive_start crashlz --fsync always --shards 1
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export HERE PS KA SA U T

# The daemon and every worker it has (socketley's processes of this socket, not LazyFS or the client), killed at
# once, then LazyFS drops what was not synced.
power_off() {
    local p
    for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done
    sleep 0.3
    echo "lazyfs::clear-cache" > "$FIFO"
    timeout 10 head -n 1 "$DONE" >/dev/null
}
power_on() {
    daemon_start "$BIN"
    "$BIN" start crashlz >/dev/null 2>&1
    local _
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
}

for N in 1 2 5; do
    head -c $((1 << 20)) /dev/urandom > "$T/base.bin"
    s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base.bin" "$U/fotos/f$N.bin"
    rm -f "$T/acked.bin" "$T/ready"
    "$PY" - "$N" <<'PY' &
import os, sys, time
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
P, KA, SA, T = (os.environ[k] for k in ("PS", "KA", "SA", "T"))
n = int(sys.argv[1])
d = Drive(P, KA, SA, "fotos")
data = bytearray(open(os.path.join(T, "base.bin"), "rb").read())
o, _ = d.open("f%d.bin" % n, access=READ | WRITE)
for k in range(n):
    chunk = os.urandom(4096)
    at = 4096 + k * 65536
    o.write(chunk, at)
    o.flush()
    data[at:at + 4096] = chunk
    # What the flush just answered for, kept off LazyFS for the check after the power loss.
    open(os.path.join(T, "acked.bin"), "wb").write(bytes(data))
open(os.path.join(T, "ready"), "w").write("ready")
time.sleep(60)
PY
    PYPID=$!
    for _ in $(seq 1 300); do [ -e "$T/ready" ] && break; sleep 0.1; done
    # Summed: stats gives a block for each of the runtime's workers.
    # A worker publishes its stats every 250 ms (worker_proto::stats_interval_ms): at N = 5 they are waited for, up
    # to 5 s, until they count the flushes.
    for _ in $(seq 1 50); do
        in_place=$("$BIN" stats crashlz 2>&1 | awk -F: '$1 == "share_commits_in_place" {n += $2} END {print n + 0}')
        [ "$N" != 5 ] || [ "${in_place:-0}" -ge 2 ] && break
        sleep 0.1
    done
    # The other commit ways, named where the flushes were not commits in place.
    ways=$("$BIN" stats crashlz 2>&1 | awk -F: '$1 ~ /^share_(commits|rename)_/ && $2 + 0 > 0 {printf "%s=%d ", $1, $2}')
    power_off
    kill "$PYPID" 2>/dev/null; wait "$PYPID" 2>/dev/null
    power_on
    # Five flushes are commits in place (a single one may be counted after the stats are asked); RED: the journal
    # slots are written over only from the third, so N = 5 is the run a defect there shows in.
    [ "$N" = 5 ] && check "N=$N: the flushes were commits in place" "$([ "${in_place:-0}" -ge 2 ] && echo yes || echo "no: ${in_place:-?} (${ways})")" yes
    check "N=$N: after the power loss the file is what the last answered flush made it" \
        "$(s3 "$ANN" "$U/fotos/f$N.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/acked.bin")"
done
drive_done
