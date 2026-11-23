#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Other runtimes hand records to a stream: an mqtt broker's stream:// rule keeps each message as a record.
#
# What each part would catch:
#   * a rule's record in the wrong topic, or keyed by something other than the level its key names
#   * the headers that say where a record came from not carried
#   * a message to a topic the stream does not have taken, or retried for ever, rather than refused and counted
#   * a stream:// rule the broker's parser does not take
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

echo "=== Integration: other runtimes hand a stream their records ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streambridges
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 1740))
PM=$((SL_PORT_BASE + 1741))
PV=$((SL_PORT_BASE + 1742))
trap 'daemon_stop' EXIT
# The daemon's own events kept by the stream, named before it exists: they wait in the outbox until it runs.
cat > "$T/daemon.lua" <<CFG
daemon = { events = "stream://events" }
CFG
export SOCKETLEY_CONFIG="$T/daemon.lua"
daemon_start "$BIN"

"$BIN" create stream events -p "$PS" --anonymous --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PS " && break; sleep 0.1; done
"$BIN" events topic create sensors --partitions 3 >/dev/null 2>&1 && ok || bad "the topic is made" ""
cat > "$T/routes" <<RT
sensor/+/temp    stream://events/sensors?key=%1
nowhere/#        stream://events/missing
RT
out=$("$BIN" create mqtt broker -p "$PM" --anonymous --routes "$T/routes" -s 2>&1) && ok \
    || bad "a broker with stream:// rules is made" "$out"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PM " && break; sleep 0.1; done

for room in kitchen hall kitchen; do
    "$BIN" mqtt-pub broker "sensor/$room/temp" "21.$RANDOM" >/dev/null 2>&1
done
"$BIN" mqtt-pub broker nowhere/x "lost" >/dev/null 2>&1

tally_to_end < <(timeout 60 python3 -u - "$PS" "$HERE" 2>&1 <<'PY'
import sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
c = k.Conn(port)
recs = []
deadline = time.time() + 15
while time.time() < deadline:
    recs = []
    for p in range(3):
        err, part = k.fetch(c, "sensors", p, 0)
        for b in k.read_batches(part[4]):
            recs += [(p,) + r for r in b[2]]
    if len(recs) >= 3:
        break
    time.sleep(0.2)
check("every message of the rule is a record", len(recs) == 3, recs)
keys = sorted(r[2] for r in recs)
check("keyed by the level %1 names", keys == [b"hall", b"kitchen", b"kitchen"], keys)
kitchen = {r[0] for r in recs if r[2] == b"kitchen"}
check("one key, one partition", len(kitchen) == 1, kitchen)
heads = dict(recs[0][4]) if recs else {}
check("the record says the topic it was published on", heads.get(b"mqtt.topic", b"").startswith(b"sensor/"), heads)
check("and carries the CloudEvents attributes", heads.get(b"ce_specversion") == b"1.0" and b"ce_id" in heads, heads)
check("its value is the payload", recs and recs[0][3].startswith(b"21."), recs[:1])
print("end")
PY
)

"$BIN" events topics 2>&1 | grep -q '^missing ' && bad "a rule to a topic the stream lacks does not make it" "it was made" || ok

# A runtime's state is a record of socketley.runtimes, compacted and keyed by its name; its removal a tombstone.
"$BIN" create server watched -p "$PV" -s >/dev/null 2>&1
runtimes() {
    timeout 60 python3 - "$PS" "$HERE" "$1" 2>&1 <<'PY'
import sys, time, json
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
phase = sys.argv[3]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
c = k.Conn(port)
def records():
    out = []
    brokers, topics = k.metadata(c, ["socketley.runtimes"], 1)
    e, parts = topics.get("socketley.runtimes", (3, []))
    for p, _, _ in parts:
        err, part = k.fetch(c, "socketley.runtimes", p, 0)
        if part[1] == 0:
            for b in k.read_batches(part[4]):
                out += [(r[1], r[2]) for r in b[2]]
    return out
def wait(cond):
    deadline = time.time() + 20
    while True:
        rs = records()
        if cond(rs) or time.time() > deadline:
            return rs
        time.sleep(0.3)
if phase == "made":
    rs = wait(lambda rs: any(key == b"watched" and v for key, v in rs))
    mine = [v for key, v in rs if key == b"watched" and v]
    check("a runtime's state is a record of socketley.runtimes, made on first use, keyed by its name", mine, rs[:8])
    state = json.loads(mine[-1]) if mine else {}
    check("the value is the state's JSON", state.get("name") == "watched" and state.get("state"), state)
    brokers, topics = k.metadata(c, ["socketley.events"], 1)
    seen = []
    for p, _, _ in topics.get("socketley.events", (3, []))[1]:
        err, part = k.fetch(c, "socketley.events", p, 0)
        if part[1] == 0:
            seen += [r[1] for b in k.read_batches(part[4]) for r in b[2]]
    check("and is no longer written to socketley.events", b"runtimes/watched/state" not in seen, seen[:8])
else:
    rs = wait(lambda rs: rs and rs[-1] == (b"watched", None))
    check("a removed runtime's last record is a tombstone of its name", rs and rs[-1] == (b"watched", None), rs[-3:])
PY
}
tally < <(runtimes made)
out=$("$BIN" events topic show socketley.runtimes 2>&1)
grep -qx '  cleanup.policy=compact' <<<"$out" && ok || bad "socketley.runtimes is made compacted" "$out"
"$BIN" stop watched >/dev/null 2>&1; "$BIN" remove watched >/dev/null 2>&1
tally < <(runtimes removed)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
