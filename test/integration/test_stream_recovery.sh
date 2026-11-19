#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream under --fsync always loses no record it acknowledged when its worker is killed with SIGKILL mid-write,
# and every record after a restart reads back whole.
#
# What each part would catch:
#   * an answer sent before the batch was synced (a record acknowledged and then gone)
#   * a restart that appends behind what a kill left half written, so a later batch is unreadable
#   * offsets reused after a restart, so two acknowledged records claim one offset
#   * a batch the kill caught half written read back in part: every batch in the log is one send's five records,
#     whole, and the offsets run without a gap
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

echo "=== Integration: a stream keeps every record it acknowledged across a kill -9 ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamrecovery
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1780))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream rec -p "$P" --anonymous --dir "$T/data" --fsync always -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
wait_up
"$BIN" rec topic create acked --partitions 2 >/dev/null 2>&1 && ok || bad "the topic is made" ""

kill_worker() {
    local pids p
    pids=$("$BIN" stats rec 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
    [ -n "$pids" ] || return 1
    for p in $pids; do
        grep -qa 'socketley' "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null
    done
    for _ in $(seq 1 40); do
        local alive=0
        for p in $pids; do kill -0 "$p" 2>/dev/null && alive=1; done
        [ "$alive" = 0 ] && return 0
        sleep 0.25
    done
    return 1
}

# Producers write numbered records with acks=all and note every one acknowledged; the worker is killed under them.
for round in 1 2 3; do
    timeout 60 python3 - "$P" "$HERE" "$T/acked.$round" <<'PY' &
import sys, threading, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
out = open(sys.argv[3], "a")
lock = threading.Lock()
def run(part, tag):
    n = 0
    try:
        c = k.Conn(port, timeout=5)
        while True:
            vals = [b"%s-%d" % (tag, n + i) for i in range(5)]
            _, e, base = k.produce(c, "acked", part, k.batch([(None, v, []) for v in vals]))
            if e == 0:
                with lock:
                    for i, v in enumerate(vals):
                        out.write("%d %d %s\n" % (part, base + i, v.decode()))
                    out.flush()
            n += 5
    except Exception:
        pass
ts = [threading.Thread(target=run, args=(p, ("r%s-p%d-t%d" % (sys.argv[3][-1], p, i)).encode()))
      for p in (0, 1) for i in range(2)]
for t in ts: t.start()
for t in ts: t.join()
PY
    writer=$!
    sleep 1.5
    kill_worker && ok || bad "round $round: the worker is killed" ""
    wait "$writer" 2>/dev/null
    wait_up || { "$BIN" start rec >/dev/null 2>&1; wait_up; } || bad "round $round: the stream comes back" "$(tail -3 "$SOCKETLEY_DLOG")"
done

tally < <(timeout 120 python3 - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys, glob
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
acked = {}
dupes = 0
for f in glob.glob(sys.argv[3] + "/acked.*"):
    for line in open(f):
        p, off, v = line.split()
        key = (int(p), int(off))
        if key in acked and acked[key] != v:
            dupes += 1
        acked[key] = v
check("records were acknowledged at all", len(acked) > 100, len(acked))
check("no offset was acknowledged for two records", dupes == 0, dupes)
c = k.Conn(port)
have = {}
halves = []
gaps = []
for p in (0, 1):
    off = 0
    while True:
        err, part = k.fetch(c, "acked", p, off)
        if part[1] != 0:
            check("partition %d reads back without an error" % p, False, part[1])
            break
        batches = k.read_batches(part[4])
        if not batches:
            break
        for b in batches:
            if b[0] != off:
                gaps.append((p, off, b[0]))
            vals = [r[2].decode() for r in b[2]]
            tag = vals[0].rsplit("-", 1)[0] if vals else ""
            first = int(vals[0].rsplit("-", 1)[1]) if vals else -1
            if len(vals) != 5 or first % 5 or vals != ["%s-%d" % (tag, first + i) for i in range(5)]:
                halves.append((p, b[0], vals))
            for r in b[2]:
                have[(p, r[0])] = r[2].decode()
            off = b[1] + 1
lost = [kv for kv in acked.items() if have.get(kv[0]) != kv[1]]
check("every acknowledged record is there, at its offset", not lost, lost[:5])
check("every batch in the log is one send's five records, whole", not halves, halves[:3])
check("the offsets run from 0 without a gap", not gaps, gaps[:3])
print("  %d acknowledged, %d in the log, %d there whole though never acknowledged" %
      (len(acked), len(have), len([kv for kv in have if kv not in acked])))
PY
)

echo "  the restarts cut $("$BIN" stats rec 2>/dev/null | sed -n 's/.*recovered_torn_bytes[^0-9]*\([0-9]*\).*/\1/p' | head -1) torn bytes"
echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
