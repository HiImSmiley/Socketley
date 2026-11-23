#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# An idempotent producer's sequence survives a restart, a clean one and a kill -9, even when its batches lie in sealed
# segments behind the snapshot: a retry after the restart is answered with the first try's offset and not appended,
# a gap is refused, and the next batch goes on -- with raw batches whose bytes and answers are read, and with
# librdkafka (confluent-kafka, enable.idempotence) producing across the restart without a gap error or a duplicate.
#
# What each part would catch:
#   * a producer's state rebuilt only from the active segment, so a retry of a batch in a sealed one is appended twice
#   * a producer snapshot not written at a roll, not restored, or more than the newest two kept
#   * a retry answered with a new offset; a gap (OUT_OF_ORDER_SEQUENCE_NUMBER, 45) taken
#   * a kill -9 under --fsync always losing the producer's last acknowledged sequence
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

echo "=== Integration: an idempotent producer across restarts ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamidem
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1890))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --fsync always --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_up() { for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && return 0; sleep 0.1; done; return 1; }
wait_up
"$BIN" s topic create t --config segment.bytes=1048576 >/dev/null 2>&1 && ok || bad "a topic of small segments is made" ""

kill_worker() {
    local pids p
    pids=$("$BIN" stats s 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
    [ -n "$pids" ] || return 1
    for p in $pids; do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
    for _ in $(seq 1 40); do
        local alive=0
        for p in $pids; do kill -0 "$p" 2>/dev/null && alive=1; done
        [ "$alive" = 0 ] && return 0
        sleep 0.25
    done
    return 1
}

# wire <phase>: the raw producer. "write" sends 60 batches (several segments) and keeps its id, epoch and the last
# batch; "after" retries and goes on.
wire() {
    timeout 60 python3 - "$P" "$HERE" "$T/producer" "$1" 2>&1 <<'PY'
import json, os, sys
port, state, phase = int(sys.argv[1]), sys.argv[3], sys.argv[4]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
def blob(pid, epoch, seq):
    return k.batch([(b"k", b"record %d " % seq + b"x" * 40000, [])], producer_id=pid, epoch=epoch, base_seq=seq)
if phase == "write":
    e, pid, epoch = k.init_producer_id(c)
    offs = [k.produce(c, "t", 0, blob(pid, epoch, s))[1:] for s in range(60)]
    check("60 idempotent batches are taken in order", [o for o in offs] == [(0, s) for s in range(60)], offs[:3])
    json.dump({"pid": pid, "epoch": epoch, "next": 60}, open(state, "w"))
else:
    st = json.load(open(state))
    pid, epoch, n = st["pid"], st["epoch"], st["next"]
    _, e, base = k.produce(c, "t", 0, blob(pid, epoch, n - 1))
    check("%s: a retry of the last batch is answered with its first offset" % phase, e == 0 and base == n - 1, (e, base))
    _, e, base = k.produce(c, "t", 0, blob(pid, epoch, n + 1))
    check("%s: a batch past a gap is OUT_OF_ORDER_SEQUENCE_NUMBER" % phase, e == 45, (e, base))
    _, e, base = k.produce(c, "t", 0, blob(pid, epoch, n))
    check("%s: the next batch goes on at the next offset" % phase, e == 0 and base == n, (e, base))
    vals = []
    at = 0
    while True:
        e, part = k.fetch(c, "t", 0, at, max_bytes=8 << 20)
        got = [r for b in k.read_batches(part[4]) for r in b[2]]
        if not got:
            break
        vals += [r[2].split(b" ")[1] for r in got]
        at = got[-1][0] + 1
    check("%s: the log holds each sequence once" % phase, vals == [b"%d" % s for s in range(n + 1)], (len(vals), vals[-3:]))
    st["next"] = n + 1
    json.dump(st, open(state, "w"))
PY
}
tally < <(wire write)
sealed=$(ls "$T"/d/t-0/*.log | wc -l)
[ "$sealed" -ge 2 ] && ok || bad "the batches fill more than one segment" "$sealed"
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_up
snaps=$(ls "$T"/d/t-0/*.snapshot 2>/dev/null | wc -l)
[ "$snaps" -ge 1 ] && [ "$snaps" -le 2 ] && ok || bad "producer snapshots are kept, the newest two at most" "$(ls "$T"/d/t-0/)"
tally < <(wire "after a clean restart")
kill_worker && ok || bad "the worker is killed with SIGKILL" ""
wait_up || { "$BIN" start s >/dev/null 2>&1; wait_up; } || bad "the stream comes back" "$(tail -3 "$SOCKETLEY_DLOG")"
tally < <(wire "after a kill -9")

# librdkafka with enable.idempotence across a restart: every record once, no fatal error.
"$BIN" s topic create lib --config segment.bytes=65536 >/dev/null 2>&1
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    tally_to_end < <(timeout 120 python3 -u - "$P" "$BIN" 2>&1 <<'PY'
import subprocess, sys, threading, time
import confluent_kafka as ck
port, binp = int(sys.argv[1]), sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
errors, acked = [], []
p = ck.Producer({"bootstrap.servers": "127.0.0.1:%d" % port, "enable.idempotence": True, "linger.ms": 5,
                 "message.timeout.ms": 60000, "error_cb": lambda e: errors.append(e)})
def cb(err, msg):
    if err:
        errors.append(err)
    else:
        acked.append(msg.value())
for i in range(2000):
    p.produce("lib", b"lib-%d" % i, callback=cb)
    p.poll(0)
    if i == 1000:
        p.flush(30)
        subprocess.run([binp, "stop", "s"], capture_output=True)
        subprocess.run([binp, "start", "s"], capture_output=True)
p.flush(60)
fatal = [e for e in errors if getattr(e, "fatal", lambda: False)()]
check("librdkafka's idempotent producer has no fatal error across the restart", not fatal, fatal[:3])
check("and every record is acknowledged", len(acked) == 2000, len(acked))
c = ck.Consumer({"bootstrap.servers": "127.0.0.1:%d" % port, "group.id": "idem-check", "auto.offset.reset": "earliest"})
c.subscribe(["lib"])
got, deadline = [], time.time() + 30
while len(got) < 2000 and time.time() < deadline:
    m = c.poll(1)
    if m is not None and not m.error():
        got.append(m.value())
c.close()
check("a consumer reads each record once", sorted(got) == sorted(b"lib-%d" % i for i in range(2000)), (len(got), len(set(got))))
print("end")
PY
)
else
    echo "  SKIP: librdkafka's idempotent producer across a restart -- python module confluent_kafka is not installed"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
