#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A compacted topic's cleaner and transactions: a record of an aborted transaction, or of one still open, is not its
# key's newest, so the committed value before it stays; the aborted one goes.
#
# What each part would catch:
#   * a cleaner that takes an aborted record for its key's newest and lets the committed value go (read_committed
#     then finds no value of the key at all)
#   * a cleaner that counts a record of an open transaction, which may yet abort
#   * a cleaner that keeps aborted records for ever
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

echo "=== Integration: a compacted topic's cleaner leaves what transactions have not committed out of its count ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streamcompacttxn
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1810))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ct -p "$P" --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ct topic create kv --partitions 1 --compact --config segment.bytes=16384 >/dev/null 2>&1 \
    && ok || bad "a compacted topic of small segments is made" ""

tally_to_end < <(timeout 240 python3 -u - "$P" "$BIN" 2>&1 <<'PY'
import sys, time, subprocess, uuid
import confluent_kafka as ck
port, BIN = int(sys.argv[1]), sys.argv[2]
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
plain = ck.Producer({"bootstrap.servers": B, "linger.ms": 0})
def put(key, value):
    plain.produce("kv", key=key, value=value, partition=0)
    plain.flush(10)
def fill(tag):
    for rnd in range(30):
        for i in range(10):
            plain.produce("kv", key=b"f%d" % i, value=b"%s-%d-" % (tag, rnd) + b"x" * 100, partition=0)
        plain.flush(10)
def txn(tid):
    p = ck.Producer({"bootstrap.servers": B, "transactional.id": tid, "transaction.timeout.ms": 600000})
    p.init_transactions(30)
    return p
def runs():
    out = subprocess.run([BIN, "stats", "ct"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("compaction_runs:"):
            return int(line.split(":")[1])
    return 0
def read(iso):
    c = ck.Consumer({"bootstrap.servers": B, "group.id": "r-" + uuid.uuid4().hex, "auto.offset.reset": "earliest",
                     "isolation.level": iso, "enable.auto.commit": False})
    c.assign([ck.TopicPartition("kv", 0, 0)])
    got, quiet = [], 0
    while quiet < 10:
        m = c.poll(0.3)
        if m is None or m.error():
            quiet += 1
            continue
        quiet = 0
        got.append((m.key(), m.value()))
    c.close()
    return got

put(b"a", b"a-committed")
put(b"b", b"b-committed")
t1 = txn("ct-aborts")
t1.begin_transaction()
t1.produce("kv", key=b"a", value=b"a-aborted", partition=0)
t1.flush(10)
t1.abort_transaction(30)
fill(b"one")
t2 = txn("ct-open")
t2.begin_transaction()
t2.produce("kv", key=b"b", value=b"b-open", partition=0)
t2.flush(10)
fill(b"two")
deadline = time.time() + 90
while time.time() < deadline and runs() < 1:
    time.sleep(1)
check("the cleaner ran while a transaction was open", runs() >= 1, runs())
t2.abort_transaction(30)
got = read("read_committed")
last = {}
for key, value in got:
    last[key] = value
check("fewer records than were written are left", 10 <= len(got) < 600, len(got))
check("the value committed before an aborted transaction's is still its key's", last.get(b"a") == b"a-committed", last.get(b"a"))
check("the value committed before an open transaction's is still its key's", last.get(b"b") == b"b-committed", last.get(b"b"))
everything = [v for _, v in read("read_uncommitted")]
check("the aborted record itself was let go by the cleaner", b"a-aborted" not in everything, len(everything))
check("the newest fill of every key is there", all(last.get(b"f%d" % i, b"").startswith(b"two-29-") for i in range(10)),
      [last.get(b"f%d" % i, b"")[:9] for i in range(10)])
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
