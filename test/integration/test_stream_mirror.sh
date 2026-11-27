#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Mirrors between sites: a topic of another cluster (here another stream, signed in with SCRAM) copied with the same
# offsets and the same batch bytes -- compressed and transactional batches too --, grown when the source grows, its
# groups' offsets carried while the local group has no members, refused to producers until promoted, resumed after the
# source restarts.
#
# What each part would catch:
#   * a batch re-encoded on the way (other bytes, other CRC) or an offset shifted
#   * a mirror that does not follow the source's new partitions
#   * group offsets not carried, or carried over a local group with members
#   * a produce to a mirror taken, or a promoted topic still refusing
#   * a mirror that stops for good when its source goes away for a while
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

echo "=== Integration: mirrors between sites ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streammirror
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 1720))
PH=$((SL_PORT_BASE + 1730))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
printf 'mirror-pencil-long\n' | "$BIN" stream passwd "$T/src.users" hq >/dev/null 2>&1
"$BIN" create stream src -p "$PS" --users "$T/src.users" --anonymous --dir "$T/s" -s >/dev/null 2>&1 && ok || bad "the source is made" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'branch mechanism=SCRAM-SHA-512 user=hq password=mirror-pencil-long\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream hq -p "$PH" --anonymous --replicate "branch=127.0.0.1:$PS" --replicate-key "$T/keys" --dir "$T/h" -s >/dev/null 2>&1 \
    && ok || bad "the mirroring stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PS" "$PH"
"$BIN" src topic create orders --partitions 3 >/dev/null 2>&1

tally_to_end < <(timeout 60 python3 -u - "$PS" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
errs = []
for p in range(3):
    for i in range(20):
        errs.append(k.produce(c, "orders", p, k.batch([(b"k%d" % i, b"plain %d %d" % (p, i), [(b"h", b"v")])]))[1])
    errs.append(k.produce(c, "orders", p, k.batch([(None, b"zipped %d" % j, []) for j in range(10)], codec=1))[1])
    # lz4 where this Python has the module (lib_kafka.batch gives None without it: a suite's namespace hides a
    # user's site-packages, and a batch of None was sent as null records and refused, CORRUPT_MESSAGE).
    z = k.batch([(None, b"lz4 %d" % j, []) for j in range(10)], codec=3)
    if z is not None:
        errs.append(k.produce(c, "orders", p, z)[1])
check("the source takes plain, gzip and lz4 batches on three partitions", all(e == 0 for e in errs), errs)
if z is None:
    print("SKIP: python module lz4 is not installed, no lz4 batch is mirrored")
print("end")
PY
)
"$BIN" hq mirror add orders --from branch >/dev/null 2>&1 && ok || bad "mirror add answers ok" "$(tail -3 "$SOCKETLEY_DLOG")"
out=$("$BIN" hq mirror list 2>&1)
grep -q 'orders' <<<"$out" && grep -q 'branch' <<<"$out" && ok || bad "mirror list names it and its source" "$out"

same_bytes() {  # <label>: every batch of every partition of orders, byte for byte, at the same offsets
    timeout 90 python3 - "$PS" "$PH" "$HERE" "$1" "${2:-3}" 2>&1 <<'PY'
import sys, time
ps, ph, label, parts = int(sys.argv[1]), int(sys.argv[2]), sys.argv[4], int(sys.argv[5]); sys.path.insert(0, sys.argv[3])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + label + ": " + name + ("" if cond else " -- " + str(detail)[:300]))
def everything(port, p):
    c = k.Conn(port)
    e, part = k.fetch(c, "orders", p, 0, max_bytes=16 << 20)
    return part[4] if e == 0 and part[1] == 0 else b"", part[2] if e == 0 else -1
diff = None
for _ in range(60):
    diff = []
    for p in range(parts):
        a, ha = everything(ps, p); b, hb = everything(ph, p)
        if a != b or ha != hb:
            diff.append((p, len(a), len(b), ha, hb))
    if not diff:
        break
    time.sleep(0.5)
check("every partition's batches are byte for byte the source's, at the same offsets", not diff, diff)
PY
}
tally < <(same_bytes "first copy")

# Transactional batches and their markers come across as they are.
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    timeout 60 python3 - "$PS" >/dev/null 2>&1 <<'PY'
import sys, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "transactional.id": "mirror-tx"})
p.init_transactions(20); p.begin_transaction()
for i in range(9): p.produce("orders", b"tx %d" % i, partition=i % 3)
p.commit_transaction(20)
p.begin_transaction(); p.produce("orders", b"aborted", partition=0); p.abort_transaction(20)
PY
    tally < <(same_bytes "transactional batches and markers")
fi

# A produce to the mirror is refused.
tally_to_end < <(timeout 30 python3 -u - "$PH" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
_, e, _ = k.produce(k.Conn(port), "orders", 0, k.batch([(None, b"local", [])]))
print(("ok " if e == 44 else "bad ") + "a produce to a mirror is POLICY_VIOLATION (44) -- %d" % e)
print("end")
PY
)

# The source grows: the mirror grows.
"$BIN" src topic alter orders --partitions 5 >/dev/null 2>&1
"$BIN" src produce orders --partition 4 "on the new partition" >/dev/null 2>&1
for _ in $(seq 1 700); do "$BIN" hq topics 2>/dev/null | grep -q '^orders partitions=5 ' && break; sleep 0.1; done
"$BIN" hq topics 2>/dev/null | grep -q '^orders partitions=5 ' && ok || bad "the mirror grows to the source's five partitions within a minute" "$("$BIN" hq topics | grep orders)"
tally < <(same_bytes "after the source grew" 5)

# A group's offsets: carried while the local group has no members.
tally_to_end < <(timeout 30 python3 -u - "$PS" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
e, node, host, cport = k.find_coordinator(k.Conn(port), "billing")
c = k.Conn(cport)
errs = [k.offset_commit(c, "billing", -1, "", "orders", p, 7 + p) for p in range(3)]
print(("ok " if all(x == 0 for x in errs) else "bad ") + "a group commits at the source -- %r" % errs)
print("end")
PY
)
for _ in $(seq 1 700); do "$BIN" hq lag billing 2>/dev/null | grep -q '^billing orders/2 committed 9 ' && break; sleep 0.1; done
out=$("$BIN" hq lag billing 2>&1)
grep -q '^billing orders/0 committed 7 ' <<<"$out" && grep -q '^billing orders/2 committed 9 ' <<<"$out" && ok \
    || bad "the group's offsets are carried to the mirror (every 60 s)" "$out"

# The source away for a while, then back: the mirror goes on.
"$BIN" stop src >/dev/null 2>&1; sleep 3; "$BIN" start src >/dev/null 2>&1; up "$PS"
"$BIN" src produce orders --partition 1 "after the source came back" >/dev/null 2>&1
for _ in $(seq 1 600); do "$BIN" hq consume orders --partition 1 --from earliest --count 1000 2>/dev/null | grep -q 'after the source came back' && break; sleep 0.1; done
"$BIN" hq consume orders --partition 1 --from earliest --count 1000 2>/dev/null | grep -q 'after the source came back' && ok \
    || bad "the mirror resumes after its source restarts" "$("$BIN" hq mirror list 2>&1 | tr '\n' ';') $(grep -iE 'mirror|branch' "$SOCKETLEY_DLOG" | tail -3)"

# Promote: a topic of its own, writable at the next offset.
end=$("$BIN" hq consume orders --partition 0 --from earliest --count 10000 --format json --print offset 2>/dev/null | tail -1 | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["offset"])' 2>/dev/null)
"$BIN" hq mirror promote orders >/dev/null 2>&1 && ok || bad "mirror promote answers ok" ""
"$BIN" hq produce orders --partition 0 "local after promote" >/dev/null 2>&1
last=$("$BIN" hq consume orders --partition 0 --from earliest --count 10000 --format json --print offset 2>/dev/null | tail -1)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["value"] == "local after promote" and int(sys.argv[2]) < d["offset"] <= int(sys.argv[2]) + 2, d' \
    "$last" "$end" 2>/dev/null && ok || bad "a promoted topic takes a record at its next offset" "$last (end $end)"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
