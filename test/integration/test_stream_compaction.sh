#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A compacted topic keeps the newest record of each key: its sealed segments are written again without the older
# ones, their offsets kept, and a record without a key is refused.
#
# What each part would catch:
#   * a compaction that drops the newest value of a key, or keeps every older one
#   * offsets renumbered by the rewrite, so a consumer's committed offset points at another record
#   * a batch rewritten with a CRC that no longer matches (the fetch below checks every one)
#   * a keyless record taken into a compacted topic
#   * a compressed batch kept whole by the cleaner, so the old values in it outlive the newer ones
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

echo "=== Integration: a compacted topic keeps the newest record of each key ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamcompact
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1800))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream cs -p "$P" --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" cs topic create latest --partitions 1 --compact --config segment.bytes=16384 >/dev/null 2>&1 \
    && ok || bad "a compacted topic of small segments is made" ""

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$BIN" 2>&1 <<'PY'
import sys, time, subprocess
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); BIN = sys.argv[3]
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
c = k.Conn(port)
_, e, _ = k.produce(c, "latest", 0, k.batch([(None, b"no key", [])]))
check("a record without a key is INVALID_RECORD", e == 87, e)
newest = {}
for rnd in range(40):
    recs = [(b"k%d" % i, b"v%d-%d-" % (i, rnd) + b"x" * 100, []) for i in range(10)]
    # The first half as gzip, which the cleaner opens, filters and writes again uncompressed.
    _, e, base = k.produce(c, "latest", 0, k.batch(recs, codec=1 if rnd < 20 else 0), v=7)
    for i in range(10):
        newest[b"k%d" % i] = (base + i, recs[i][1])
check("400 records went in", e == 0 and base == 390, (e, base))
def runs():
    out = subprocess.run([BIN, "stats", "cs"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("compaction_runs:"):
            return int(line.split(":")[1])
    return 0
deadline = time.time() + 75
while time.time() < deadline and runs() < 1:
    time.sleep(1)
check("the cleaner ran within its period", runs() >= 1, runs())
got = []
off = 0
while True:
    err, p = k.fetch(c, "latest", 0, off)
    batches = k.read_batches(p[4])
    if not batches:
        break
    for b in batches:
        got += b[2]
        off = b[1] + 1
check("fewer records than were written are left", 10 <= len(got) < 400, len(got))
last = {}
for o, key, val, _ in got:
    last[key] = (o, val)
check("the newest record of every key is there at its own offset", all(last.get(k2) == v for k2, v in newest.items()),
      [(k2, last.get(k2), v) for k2, v in newest.items() if last.get(k2) != v][:3])
check("offsets only rise", all(a[0] < b[0] for a, b in zip(got, got[1:])), [g[0] for g in got[:20]])
gz = [g for g in got if int(g[2].split(b"-")[1]) < 20]
check("no record of the gzip rounds is left, each key written again after them", not gz, [g[:2] for g in gz[:3]])
e, end, _ = k.list_offsets(c, "latest", 0, -1)
check("the log's end is where it was", end == 400, end)
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
