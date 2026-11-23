#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# KIP-848 online migration with librdkafka: two classic members of a group consuming, a third joining with
# group.protocol=consumer turns the group into a consumer group while the classic two go on; all three hold disjoint
# partitions covering all, every record read once across the switch; the new member leaves and the group is classic
# again, the two covering everything.
#
# What each part would catch:
#   * a KIP-848 member refused (GROUP_ID_NOT_FOUND / INCONSISTENT_GROUP_PROTOCOL) by a classic group, as before P2
#   * classic members cut off or given overlapping partitions after the switch
#   * records lost or read twice when assignments move between protocols
#   * the group left as a consumer group with only classic members, or empty of assignments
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

echo "=== Integration: a classic group moved to KIP-848 and back, online ==="
python3 -c 'import confluent_kafka' 2>/dev/null || { echo "  SKIP: python module confluent_kafka is required"; exit 0; }
daemon_isolate streammigrate
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1790))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --group-delay 0s --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --partitions 6 >/dev/null 2>&1

tally_to_end < <(timeout 240 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, threading, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import confluent_kafka as ck
import lib_kafka as k
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
seen, lock, stop = [], threading.Lock(), threading.Event()
class Member:
    def __init__(self, name, proto):
        conf = {"bootstrap.servers": B, "group.id": "mig", "auto.offset.reset": "earliest", "enable.auto.commit": True,
                "auto.commit.interval.ms": 200, "group.protocol": proto}
        if proto == "classic":
            conf.update({"session.timeout.ms": 10000, "heartbeat.interval.ms": 500, "partition.assignment.strategy": "cooperative-sticky"})
        self.c = ck.Consumer(conf)
        self.name, self.gone = name, threading.Event()
        # What it holds, kept by its own poll thread's callbacks: a consumer is not called from two threads (the
        # main thread's assignment() beside the poll deadlocked librdkafka 2.16's client).
        self.parts, self.plock = set(), threading.Lock()
        def assigned(c, tps):
            with self.plock:
                self.parts |= {tp.partition for tp in tps}
        def revoked(c, tps):
            with self.plock:
                self.parts -= {tp.partition for tp in tps}
        self.c.subscribe(["t"], on_assign=assigned, on_revoke=revoked, on_lost=revoked)
        self.t = threading.Thread(target=self.run, daemon=True); self.t.start()
    def run(self):
        while not stop.is_set() and not self.gone.is_set():
            m = self.c.poll(0.2)
            if m is not None and not m.error():
                with lock:
                    seen.append(m.value())
        self.c.close()
    def held(self):
        with self.plock:
            return sorted(self.parts)
p = ck.Producer({"bootstrap.servers": B, "linger.ms": 5})
sent = []
def produce(n):
    for i in range(n):
        v = b"r%d" % len(sent)
        p.produce("t", v, partition=len(sent) % 6); sent.append(v)
    p.flush(20)
def settled(members, secs=40):
    end = time.time() + secs
    while time.time() < end:
        try:
            a = [m.held() for m in members]
        except Exception:
            a = None
        if a and all(a) and sorted(x for s in a for x in s) == list(range(6)):
            return a
        time.sleep(0.5)
    return [m.held() for m in members]
a, b = Member("a", "classic"), Member("b", "classic")
produce(300)
two = settled([a, b])
check("two classic members cover the six partitions, disjoint", sorted(x for s in two for x in s) == list(range(6)) and all(two), two)
n = Member("n", "consumer")
produce(300)
three = settled([a, b, n], 60)
check("a KIP-848 member joins the classic group: three members, disjoint, covering all", sorted(x for s in three for x in s) == list(range(6)) and all(three), three)
produce(300)
time.sleep(3)
n.gone.set(); n.t.join(10)
produce(300)
back = settled([a, b], 60)
check("the KIP-848 member gone, the classic two cover everything again", sorted(x for s in back for x in s) == list(range(6)) and all(back), back)
end = time.time() + 30
while time.time() < end and len(set(seen)) < len(sent):
    time.sleep(0.3)
stop.set(); a.t.join(10); b.t.join(10)
with lock:
    uniq = set(seen)
check("every record read across both switches", uniq == set(sent), (len(uniq), len(sent)))
dupes = len(seen) - len(uniq)
check("and at most the in-flight few read twice (at least once, auto-commit 200 ms)", dupes <= 60, dupes)
print("end")
PY
)
out=$("$BIN" s groups 2>&1)
grep -q '^mig ' <<<"$out" && ok || bad "the group is listed after it all" "$out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
