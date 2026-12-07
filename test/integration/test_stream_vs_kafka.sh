#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The same requests to a stream and to a real Kafka 4.4 broker, and their answers compared field by field.
#
# What is masked, because it is a clock or an identity: the cluster id, broker ids and ports, topic ids, timestamps,
# producer ids, throttle times. Everything else -- error codes, offsets, records, partition counts, group generations,
# what a refusal says in its code -- must be the same.
#
# What each part would catch:
#   * an error code another than Kafka's for the same mistake (clients branch on them)
#   * an offset, a record or a watermark that differs for the same writes
#   * a group protocol step that answers in another state than Kafka's
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream answers as Kafka 4.4 answers ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0"; exit 0; }
daemon_isolate streamvskafka
PS=$((SL_PORT_BASE + 1900))
PK=$((SL_PORT_BASE + 1902))
trap 'kafka_stop; daemon_stop' EXIT
if ! kafka_start "$PK"; then
    echo "  SKIP: no Kafka at $KAFKA_HOME (with java) to compare against"
    echo "  Results: 0/0"
    exit 0
fi
echo "  Kafka $(kafka_version) on $PK"
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$SOCKETLEY_TMPD/keys"; chmod 600 "$SOCKETLEY_TMPD/keys"
"$BIN" create stream vs -p "$PS" --anonymous --keys "$SOCKETLEY_TMPD/keys" --dir "$SOCKETLEY_TMPD/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PS " && break; sleep 0.1; done

tally_to_end < <(timeout 240 python3 -u - "$PS" "$PK" "$HERE" 2>&1 <<'PY'
import sys, time
ps, pk = int(sys.argv[1]), int(sys.argv[2]); sys.path.insert(0, sys.argv[3])
import lib_kafka as k
def check(name, a, b):
    print(("ok " if a == b else "bad ") + name + ("" if a == b else " -- stream %r, kafka %r" % (a, b)))
# A broker just started answers its first requests LEADER_NOT_AVAILABLE, NOT_LEADER_OR_FOLLOWER,
# COORDINATOR_LOAD_IN_PROGRESS or COORDINATOR_NOT_AVAILABLE until it is ready, and clients ask again; so does this.
RETRIABLE = {5, 6, 14, 15}
def ready(call, error_of):
    for _ in range(100):
        r = call()
        if error_of(r) not in RETRIABLE:
            return r
        time.sleep(0.2)
    return r
def scenario(port):
    c = k.Conn(port)
    out = {}
    out["create"] = [(n, e) for n, e, _ in k.create_topics(c, "vs", 3)]
    out["create twice"] = [(n, e) for n, e, _ in k.create_topics(c, "vs", 3)]
    out["create bad name"] = [(n, e) for n, e, _ in k.create_topics(c, "a/b", 1)]
    for _ in range(50):
        _, t = k.metadata(c, ["vs"], 1)
        if t.get("vs", (3,))[0] == 0 and t["vs"][1]:
            break
        time.sleep(0.1)
    out["metadata partitions"] = sorted(p for p, _, _ in t["vs"][1])
    out["metadata unknown"] = k.metadata(c, ["nosuch"], 1)[1]["nosuch"][0]
    out["produce"] = [ready(lambda i=i: k.produce(c, "vs", 0, k.batch([(b"k%d" % i, b"v%d" % i, [])])), lambda r: r[1])[1:]
                      for i in range(3)]
    out["produce bad partition"] = k.produce(c, "vs", 9, k.batch([(None, b"x", [])]))[1]
    bad = bytearray(k.batch([(None, b"x", [])]))
    bad[-1] ^= 1
    out["produce bad crc"] = k.produce(c, "vs", 0, bytes(bad))[1]
    err, p = k.fetch(c, "vs", 0, 0)
    out["fetch"] = (p[1], p[2], [(r[0], r[1], r[2]) for b in k.read_batches(p[4]) for r in b[2]])
    out["fetch past end"] = k.fetch(c, "vs", 0, 99)[1][1]
    out["list earliest"] = k.list_offsets(c, "vs", 0, -2)[:2]
    out["list latest"] = k.list_offsets(c, "vs", 0, -1)[:2]
    e, pid, epoch = ready(lambda: k.init_producer_id(c), lambda r: r[0])
    out["init producer"] = (e, epoch)
    ib = k.batch([(b"i", b"once", [])], producer_id=pid, epoch=0, base_seq=0)
    a = k.produce(c, "vs", 1, ib)[1:]
    b = k.produce(c, "vs", 1, ib)[1:]
    out["idempotent retry"] = (a, b)
    out["out of order"] = k.produce(c, "vs", 1, k.batch([(None, b"g", [])], producer_id=pid, epoch=0, base_seq=7))[1]
    # A broker just started has no coordinator until its offsets topic is made, and says so (15), then is still loading
    # the group's partition (14) or names another (16) for a while; clients find it again and retry, as this does.  A
    # JVM broker beside a loaded machine takes longer than 20 s to make its offsets topic: the bound is the whole wait.
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        e, node, host, cp = k.find_coordinator(c, "g1")
        if e == 0:
            cc = k.Conn(cp)
            e1, _, _, _, mid, _ = k.join_group(cc, "g1", "")
            if e1 not in RETRIABLE | {16}:
                break
        time.sleep(0.2)
    out["join without id"] = e1
    e2, gen, proto, leader, mid2, members = ready(lambda: k.join_group(cc, "g1", mid), lambda r: r[0])
    out["join"] = (e2, gen, proto, leader == mid2, len(members))
    out["sync"] = k.sync_group(cc, "g1", gen, mid2, [(mid2, b"assign")])
    out["heartbeat"] = k.heartbeat(cc, "g1", gen, mid2)
    out["heartbeat old"] = k.heartbeat(cc, "g1", gen - 1, mid2)
    out["commit"] = k.offset_commit(cc, "g1", gen, mid2, "vs", 0, 2)
    out["commit old gen"] = k.offset_commit(cc, "g1", gen + 5, mid2, "vs", 0, 2)
    out["offset fetch"] = k.offset_fetch(cc, "g1", "vs", 0)
    out["offset fetch none"] = k.offset_fetch(cc, "g1", "vs", 2)
    # The stream's administration is an admin's; Kafka without an authorizer takes anyone's.
    adm = c
    if port == ps:
        adm = k.Conn(port)
        k.sign_in_plain(adm, "ops", "opsadminkey0123456789")
    out["delete records"] = k.delete_records(adm, "vs", 0, 1)
    out["earliest after delete"] = k.list_offsets(c, "vs", 0, -2)[:2]
    return out
s = scenario(ps)
kk = scenario(pk)
for key in kk:
    check(key, s.get(key), kk.get(key))
print("compared %d %d" % (len(s), len(kk)))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
