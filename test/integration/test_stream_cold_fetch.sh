#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A fetch of records that are no longer in the page cache: read through the ring several reads ahead, and every byte
# given back in its order. No Kafka client is needed; the records go in and come out through the test's own codec.
#
# What each part would catch:
#   * reads in flight given to the answer in the order they completed rather than the order they were asked (records
#     that read back out of place, or a batch whose CRC does not match)
#   * a read ahead of the piece's position counted twice or not at all (an answer longer or shorter than its length)
#   * the cold path not taken at all, so nothing here is what it says (copied_bytes stays 0)
#   * a last read of 16 to 29 bytes given a buffer longer than it: libstdc++ 12, the packages' library, grew the empty
#     string to 30 for it, and the 1 MiB + 20 bytes answer carried ten bytes more than its frame, which the next
#     answer on the connection was read from
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a fetch out of the disk, several reads ahead, every byte in its order ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# The log on a disk, since pages of tmpfs (where the test's own directory is) cannot leave memory; chosen before the
# daemon is isolated, which gives it a HOME of its own in that directory.
mkdir -p "${SL_DISK_TMP:-${XDG_CACHE_HOME:-$HOME/.cache}}" 2>/dev/null
DISK=$(mktemp -d "${SL_DISK_TMP:-${XDG_CACHE_HOME:-$HOME/.cache}}/socketley-coldfetch-XXXXXX" 2>/dev/null) || DISK=""
daemon_isolate streamcold
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1930))
trap 'daemon_stop; [ -n "$DISK" ] && rm -rf "$DISK"' EXIT
case "$([ -n "$DISK" ] && stat -f -c %T "$DISK")" in
    ""|tmpfs|ramfs) echo "  SKIP: no directory on a disk to put the log on (\$SL_DISK_TMP, ~/.cache)"; exit 0 ;;
esac
daemon_start "$BIN"

"$BIN" create stream cf -p "$P" --anonymous --fsync never --dir "$DISK/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" cf topic create cold --partitions 1 --config max.message.bytes=4194304 >/dev/null 2>&1 || bad "topic cold is made" ""
"$BIN" cf topic create tail --partitions 1 --config max.message.bytes=4194304 >/dev/null 2>&1 || bad "topic tail is made" ""

tally_to_end < <(timeout 240 python3 -u - "$P" "$HERE" "$DISK/d" "$BIN" 2>&1 <<'PY'
import os, subprocess, sys, time
P, D, BIN = int(sys.argv[1]), sys.argv[3], sys.argv[4]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def stat(key):
    out = subprocess.run([BIN, "stats", "cf"], capture_output=True, text=True).stdout
    return sum(int(l.split(":", 1)[1]) for l in out.splitlines() if l.split(":", 1)[0] == key)
c = k.Conn(P, timeout=60)
# 24 MiB in batches of four 256 KiB records, each record's bytes its own.
vals = [os.urandom(256 << 10) for _ in range(96)]
for i in range(0, len(vals), 4):
    _, e, _ = k.produce(c, "cold", 0, k.batch([(b"k%d" % j, vals[j], []) for j in range(i, i + 4)]), acks=1)
    if e:
        check("a batch is taken", False, e)
        sys.exit(0)
# Out of the page cache: the segments written back, then their pages dropped, which a reader of its own files may do.
logs = [os.path.join(r, f) for r, _, fs in os.walk(D) for f in fs if f.endswith(".log")]
time.sleep(1)
for f in logs:
    fd = os.open(f, os.O_RDONLY)
    os.fsync(fd)
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(fd)
check("the segments are found to drop from the page cache", len(logs) >= 1, logs)
before = stat("copied_bytes")
# Answers of 8 MiB: eight reads of 1 MiB, four of them out at once.
back, at = [], 0
while len(back) < len(vals):
    e, part = k.fetch(c, "cold", 0, at, max_bytes=8 << 20)
    recs = [r for b in k.read_batches(part[4]) for r in b[2]]
    if e or not recs:
        break
    back += [r[2] for r in recs]
    at = recs[-1][0] + 1
check("every record reads back as it was sent, in its order", back == vals,
      (len(back), [i for i, (x, y) in enumerate(zip(back, vals)) if x != y][:5]))
# stats is a snapshot each shard refreshes now and then: read until it shows the reads, or ten seconds have gone.
for _ in range(40):
    got = stat("copied_bytes") - before
    if got > 0:
        break
    time.sleep(0.25)
check("and it came out of the disk through the ring, not by sendfile", got > 0, "%d bytes read through memory" % got)
# Two batches of 1 MiB and 20 bytes together, read out of the disk as one read of 1 MiB and one of 20 bytes.
want = (1 << 20) + 20
now = int(time.time() * 1000)
def sized(n):
    return k.batch([(b"t", b"v" * n, [])], base_ts=now)
first = sized(600000)
lo, hi = 0, want
while lo < hi:
    mid = (lo + hi) // 2
    if len(first) + len(sized(mid)) < want:
        lo = mid + 1
    else:
        hi = mid
second = sized(lo)
check("two batches make 1 MiB and 20 bytes", len(first) + len(second) == want, len(first) + len(second))
for b in (first, second):
    _, e, _ = k.produce(c, "tail", 0, b, acks=1)
    check("a batch of the tail topic is taken", not e, e)
time.sleep(1)
for f in [os.path.join(r, f) for r, _, fs in os.walk(D) for f in fs if f.endswith(".log") and "tail" in r]:
    fd = os.open(f, os.O_RDONLY)
    os.fsync(fd)
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(fd)
before = stat("copied_bytes")
try:
    e, part = k.fetch(c, "tail", 0, 0, max_bytes=8 << 20)
    blob = part[4] if part else b""
    vals = [r[2] for b in k.read_batches(blob) for r in b[2]]
    check("the 1 MiB and 20 bytes read back as they were sent",
          not e and len(blob) == want and vals == [b"v" * 600000, b"v" * lo], (e, len(blob), [len(v) for v in vals]))
    e, part = k.fetch(c, "tail", 0, 2)
    check("and the next answer on the connection is its own, with nothing of the last read before it",
          not e and part is not None and part[4] == b"", (e, part and len(part[4])))
except Exception as x:
    check("and the next answer on the connection is its own, with nothing of the last read before it", False, repr(x))
for _ in range(40):
    got = stat("copied_bytes") - before
    if got >= want:
        break
    time.sleep(0.25)
check("and the tail topic too came out of the disk through the ring", got >= want, "%d bytes read through memory" % got)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
