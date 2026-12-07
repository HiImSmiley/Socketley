#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# --fsync's three modes do what the manual says, counted by the shard's `fsyncs`: always syncs before each answer,
# interval syncs the filesystem once every --fsync-interval however many answers went out meanwhile, never leaves it
# to the kernel. Whatever the mode, a stopped and started stream gives back every record it answered.
#
# What each part would catch:
#   * always answering a produce before its batch is synced (fewer syncs than answers awaited one after another)
#   * interval syncing per answer (its whole point lost) or not at all (an answered write never made durable)
#   * never syncing per answer, paying always's cost without its promise
#   * a mode whose stop does not sync, so records answered before it are gone after a start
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

echo "=== Integration: --fsync always, interval and never ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamfsyncmodes
T=$SOCKETLEY_TMPD
PA=$((SL_PORT_BASE + 1667)); PI=$((SL_PORT_BASE + 1668)); PN=$((SL_PORT_BASE + 1669))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream sa -p "$PA" --anonymous --dir "$T/a" --fsync always -s >/dev/null 2>&1 \
    || bad "a stream under always is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream si -p "$PI" --anonymous --dir "$T/i" --fsync interval --fsync-interval 1s -s >/dev/null 2>&1 \
    || bad "a stream under interval is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream sn -p "$PN" --anonymous --dir "$T/n" --fsync never -s >/dev/null 2>&1 \
    || bad "a stream under never is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$PA" "$PI" "$PN"; do
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$p " && break; sleep 0.1; done
done
for s in sa si sn; do out=$("$BIN" "$s" topic create t --partitions 1 2>&1) || bad "topic t on $s" "$out"; done

p0=$((PASS + FAIL))
tally_to_end < <(timeout 240 python3 -u - "$PA" "$PI" "$PN" "$HERE" "$BIN" 2>&1 <<'PY'
import subprocess, sys, time
PA, PI, PN, BIN = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[5]
sys.path.insert(0, sys.argv[4])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]), flush=True)
def fsyncs(rt):
    out = subprocess.run([BIN, "stats", rt], capture_output=True, text=True).stdout
    return sum(int(l.split(":", 1)[1]) for l in out.splitlines() if l.startswith("fsyncs:"))
def settled(rt):
    """stats is a snapshot the shard refreshes now and then: read until it holds still."""
    last = fsyncs(rt)
    for _ in range(20):
        time.sleep(0.5)
        now = fsyncs(rt)
        if now == last:
            return now
        last = now
    return last
def produce(port, n, gap=0.0, tag=b""):
    c = k.Conn(port)
    errs = []
    for i in range(n):
        e = k.produce(c, "t", 0, k.batch([(None, tag + b"%d" % i, [])]), acks=-1)[1]
        if e:
            errs.append(e)
        if gap:
            time.sleep(gap)
    c.close()
    return errs

# always: twenty answers awaited one after another, each after its own sync.
before = settled("sa")
errs = produce(PA, 20, tag=b"a")
d = settled("sa") - before
check("always: twenty produces awaited one by one are answered", not errs, errs)
check("always: each answered after a sync of its own (at least twenty)", d >= 20, d)

# interval: forty answers over four seconds, the filesystem synced about once a second, not once an answer.
before = settled("si")
t0 = time.time()
errs = produce(PI, 40, gap=0.1, tag=b"i")
took = time.time() - t0
d = settled("si") - before
check("interval: forty produces over four seconds are answered", not errs, errs)
check("interval: synced about once a second while written (2 to 8 syncs), not once an answer",
      2 <= d <= 8, "%d syncs over %.1f s" % (d, took))

# never: no sync while written.
before = settled("sn")
errs = produce(PN, 20, tag=b"n")
time.sleep(2)
d = settled("sn") - before
check("never: twenty produces are answered", not errs, errs)
check("never: none of them synced", d == 0, d)
print("end", flush=True)
PY
)
[ $((PASS + FAIL - p0)) -ge 6 ] || bad "the Python checks all ran" "$((PASS + FAIL - p0)) of 6"

# Stopped and started: what each answered is all there, the stop having synced it.
for s in sa si sn; do "$BIN" stop "$s" >/dev/null 2>&1; done
for s in sa si sn; do "$BIN" start "$s" >/dev/null 2>&1 || bad "$s starts again" "$(tail -3 "$SOCKETLEY_DLOG")"; done
for p in "$PA" "$PI" "$PN"; do
    for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$p " && break; sleep 0.1; done
done
tally_to_end < <(timeout 120 python3 -u - "$PA" "$PI" "$PN" "$HERE" 2>&1 <<'PY'
import sys, time
sys.path.insert(0, sys.argv[4])
import lib_kafka as k
want = {int(sys.argv[1]): (b"a", 20), int(sys.argv[2]): (b"i", 40), int(sys.argv[3]): (b"n", 20)}
for port, (tag, n) in want.items():
    got = []
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            c = k.Conn(port)
            e, (idx, perr, hw, ls, recs) = k.fetch(c, "t", 0, 0)
            c.close()
            if perr == 0:
                got = [v for _b, _l, rs in k.read_batches(recs) for (_o, _k, v, _h) in rs]
                if len(got) >= n:
                    break
        except Exception:
            pass
        time.sleep(0.5)
    expect = [tag + b"%d" % i for i in range(n)]
    print(("ok " if got == expect else "bad ") + "after a stop and a start, %s gives back all %d records it answered" % (tag.decode(), n)
          + ("" if got == expect else " -- got %d" % len(got)), flush=True)
print("end", flush=True)
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
