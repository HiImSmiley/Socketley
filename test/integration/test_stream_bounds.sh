#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: quiet -- times two hundred heartbeats against a second and waits ten seconds on a regex over 2000 topics, which a loaded machine stretches
# What a client's request may cost the shard's loop: a Produce request's compressed batches open to at most 256 times the
# bytes of records it sent, at least 1 MiB and at most 64 MiB, together (R12-S8); a KIP-848 regex is matched within a
# budget of its program's size times the topics' names, and not again at every heartbeat (R12-S15).
#
# What each part would catch:
#   * a few KiB of gzip opening to megabytes on the loop, or a request of many batches opening past 64 MiB together
#   * a batch of data that compresses well (padded records, about 60x) refused, as a cap on each batch's ratio would
#   * a regex near the program cap matched against thousands of long topic names at a heartbeat
#   * a cheap regex refused, or not matched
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

echo "=== Integration: what a request may cost a stream's loop ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streambounds
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1880))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream ev -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create big --partitions 1 --config max.message.bytes=2097152 >/dev/null 2>&1 || bad "topic big is made" ""

tally_to_end < <(timeout 300 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import os, struct, sys, time
P = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
c = k.Conn(P)
# 4 MiB of zeros in gzip is about 4 KiB: the request may open 1 MiB.
bomb = k.batch([(None, bytes(4 << 20), [])], codec=1)
_, e, _ = k.produce(c, "big", 0, bomb, v=7)
check("a gzip batch of 4 KiB opening to 4 MiB is refused", e == 2, e)
# 1 KiB random in each 64 KiB: about 60 times, as padded records compress.
def ratio(n, every):
    return b"".join(os.urandom(1024) + bytes(every - 1024) for _ in range(n // every))
_, e, _ = k.produce(c, "big", 0, k.batch([(None, ratio(1 << 20, 64 * 1024), [])], codec=1), v=7)
check("a batch opening to about 60 times its size is taken", e == 0, e)
# Five batches of 15 MiB at about 15 times in one request open to 75 MiB together, past the request's 64.
blobs = b"".join(k.batch([(None, ratio(15 << 20, 16 * 1024), [])], codec=1) for _ in range(5))
_, e, _ = k.produce(c, "big", 0, blobs, v=7)
check("a request whose batches open past 64 MiB together is refused", e == 2, e)
# R12-S15: 2000 topics of 200-byte names, and a regex of a few hundred instructions.
names = ["t%04d-" % i + "x" * 194 for i in range(2000)]
for i in range(0, len(names), 100):
    w = k.W(False); w.i32(len(names[i:i + 100]))
    for n in names[i:i + 100]:
        w.string(n).i32(1).i16(1).i32(0).i32(0)
    w.i32(10000); w.i8(0)
    c.call(19, 4, w.b)
err, msg, mid, ep, _, _ = k.consumer_heartbeat(c, "g-heavy", "heavy-1", 0, regex="(ab|cd){150}.*", owned=[])
check("a regex costing more than the budget against the topics is refused", err == 128, (err, msg))
start = time.time()
err, msg, mid, ep, _, _ = k.consumer_heartbeat(c, "g-light", "light-1", 0, regex="t000[0-4]-.*", owned=[])
check("a cheap regex is taken", err == 0, (err, msg))
for _ in range(200):
    err, msg, mid, ep, _, a = k.consumer_heartbeat(c, "g-light", mid, ep)
check("two hundred heartbeats of a member with a regex, the topics unchanged, take under a second",
      err == 0 and time.time() - start < 1.0, (err, time.time() - start))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
