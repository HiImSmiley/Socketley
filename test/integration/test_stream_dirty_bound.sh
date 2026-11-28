#!/usr/bin/env bash
# suite: isolated -- its own daemon in a systemd scope of its own, its own socket, state directory and port window
#
# A stream under a cgroup's memory.max (fleets' --memory, a unit's MemoryMax) writing as fast as its producers send,
# --fsync never: its writes go through the ring, which the kernel's dirty throttling does not hold back as it holds a
# write(), and the cgroup filled with dirty pages until the next charge (a socket's buffer, a page) was the OOM
# killer's. The segment log now has what it wrote written back as it goes and waits while its shard holds more than
# half the memory.max above it, split over its shards, unwritten (log_dirty_limit).
#
# The scope's MemoryMax is half the box's dirty threshold (vm.dirty_bytes, or dirty_ratio of the memory free), 256 MiB
# to 1 GiB, so the dirty pages alone could fill it; a box whose threshold is under 512 MiB cannot show the fault and
# is skipped. Two producers send 1 KiB records for 120 s.
#
# What it would catch:
#   * a stream whose cgroup fills with dirty page cache and is killed (memory.events oom_kill), or stops answering
#   * the bound never applied (no writeback run) or its limit not taken from the memory.max above the worker
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream under memory.max holds its dirty pages to its share ==="
python3 -c "import confluent_kafka" 2>/dev/null || { echo "  SKIP: confluent_kafka is required"; exit 0; }
if ! command -v systemd-run >/dev/null || ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "  SKIP: no systemd user manager that delegates a scope (systemd-run --user --scope -p Delegate=yes)"; exit 0
fi
dirty=$(cat /proc/sys/vm/dirty_bytes 2>/dev/null || echo 0)
if [ "${dirty:-0}" -eq 0 ]; then
    avail=$(awk '/^MemAvailable:/{print $2 * 1024}' /proc/meminfo)
    dirty=$(( avail * $(cat /proc/sys/vm/dirty_ratio) / 100 ))
fi
M=$(( dirty / 2 )); [ "$M" -gt $((1 << 30)) ] && M=$((1 << 30))
if [ "$M" -lt $((256 << 20)) ]; then
    echo "  SKIP: this box's dirty threshold ($((dirty >> 20)) MiB) is under 512 MiB: its dirty pages cannot fill a scope"; exit 0
fi

T=$(mktemp -d /tmp/socketley-dirty-XXXXXX)
daemon_watch "$T"
# The log on a disk: written to tmpfs it is shmem, which nothing writes back, and any stream fills the scope with it.
mkdir -p "$HOME/.cache"
DATA=$(mktemp -d "$HOME/.cache/socketley-dirty-XXXXXX")
if [ "$(stat -f -c %T "$DATA")" = tmpfs ]; then
    rmdir "$DATA"; rm -rf "$T"; echo "  SKIP: $HOME/.cache is on tmpfs, no disk to write the log to"; exit 0
fi
P=$((SL_PORT_BASE + 2050))
SOCK=$T/d.sock
SCOPE=sl-dirty-test-$$.scope
sl() { HOME=$T/home SOCKETLEY_SOCKET=$SOCK "$BIN" "$@"; }
DPID=""
cleanup() {
    set +e
    [ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
    daemon_sweep "$SOCK"
    systemctl --user stop "$SCOPE" 2>/dev/null
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T" "$DATA"; fi
}
trap cleanup EXIT
mkdir -p "$T/home"

HOME=$T/home SOCKETLEY_SOCKET=$SOCK systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=$M -p MemorySwapMax=0 \
    --unit="$SCOPE" "$BIN" daemon > "$T/d.log" 2>&1 &
DPID=$!
for _ in $(seq 1 100); do grep -q "daemon started" "$T/d.log" && break; sleep 0.1; done
CG=/sys/fs/cgroup$(cut -d: -f3 < /proc/$DPID/cgroup 2>/dev/null | sed 's|/daemon$||')
[ -f "$CG/memory.events" ] && ok || { bad "the daemon runs in the scope" "no memory.events at $CG"; exit 1; }
sl create stream s -p "$P" --shards 1 --anonymous --fsync never --dir "$DATA" -s >/dev/null 2>&1 \
    && ok || bad "a stream --fsync never in the scope (MemoryMax $((M >> 20)) MiB)" "$(tail -3 "$T/d.log")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
sl s topic create flood --partitions 4 >/dev/null 2>&1
W0=$(sl stats s 2>/dev/null | sed -n 's/^pid://p' | head -1)
limit=$(sl stats s 2>/dev/null | sed -n 's/^log_dirty_limit://p' | head -1)
[ -n "$limit" ] && [ "$limit" -gt 0 ] && [ "$limit" -le $(( M / 2 )) ] && ok \
    || bad "the shard's dirty limit comes from the scope's memory.max (half at most)" "limit '$limit', MemoryMax $M"

PIDS=()
for i in 1 2; do
    timeout 150 python3 - "$P" 120 > "$T/p$i.out" 2>&1 <<'PY' &
import sys, time
from confluent_kafka import Producer
p = Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "acks": "1", "linger.ms": 5, "batch.size": 1048576,
              "queue.buffering.max.kbytes": 262144})
v, end, n, failed = b"x" * 1024, time.time() + float(sys.argv[2]), 0, []
while time.time() < end:
    try:
        p.produce("flood", v, on_delivery=lambda e, m: e and failed.append(str(e)))
        n += 1
    except BufferError:
        p.poll(0.01)
    if n % 1000 == 0:
        p.poll(0)
left = p.flush(60)
print("sent %d left %d failed %d %s" % (n, left, len(failed), failed[:1]))
PY
    PIDS+=($!)
done
# The producers only: the daemon runs in the background as well.
wait "${PIDS[@]}"
oom=$(awk '/^oom_kill /{print $2}' "$CG/memory.events")
[ "${oom:-1}" = 0 ] && ok || bad "nothing in the scope is killed for memory" "oom_kill $oom, $(grep -E 'max|oom' "$CG/memory.events" | tr '\n' ' ')"
W1=$(sl stats s 2>/dev/null | sed -n 's/^pid://p' | head -1)
[ -n "$W1" ] && [ "$W1" = "$W0" ] && ok || bad "the same worker answers after 120 s" "worker $W0 then '$W1'"
wb=$(sl stats s 2>/dev/null | sed -n 's/^log_writebacks://p' | head -1)
[ "${wb:-0}" -gt 0 ] && ok || bad "the log had what it wrote written back as it went" "log_writebacks '$wb'"
for i in 1 2; do
    grep -qE "^sent [0-9]+ left 0 failed 0" "$T/p$i.out" && ok || bad "producer $i: every record delivered" "$(tail -2 "$T/p$i.out")"
done

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
