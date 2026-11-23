#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A move from MirrorMaker 2 to a stream's own mirrors (P4): MM2's checkpoints topic <source>.checkpoints.internal on
# this stream, in MM2's Checkpoint format, is read when the topic is mirrored, and each group starts on the mirror
# (whose offsets are the source's) at its upstream offset, unless it has an offset of its own there.
#
# MM2 keys a checkpoint by the partition's name on the target: "<source>.<topic>" under its default replication
# policy (as connect-mirror-maker.sh writes them), the bare topic under IdentityReplicationPolicy.
#
# What each part would catch:
#   * the checkpoint's key or value read in another layout (a wrong group, topic or offset)
#   * a checkpoint named as MM2's default policy names it ("src.orders") not matched to the mirror of "orders"
#   * a checkpoint of another source's name ("other.orders") taken for this one's
#   * a checkpoint committed over a group's own later offset
#   * checkpoints of a topic no mirror copies committed anywhere
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: MirrorMaker 2's checkpoints taken over by a mirror ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streammm2
T=$SOCKETLEY_TMPD
KA=$((SL_PORT_BASE + 1790)); KB=$((SL_PORT_BASE + 1795))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream a -p "$KA" --anonymous --dir "$T/a" -s >/dev/null 2>&1 && ok || bad "a is made" ""
"$BIN" create stream b -p "$KB" --anonymous --dir "$T/b" --replicate "src=127.0.0.1:$KA" -s >/dev/null 2>&1 \
    && ok || bad "b is made mirroring src" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$KA" "$KB"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" a topic create orders --partitions 1 >/dev/null 2>&1
"$BIN" b topic create src.checkpoints.internal --partitions 1 >/dev/null 2>&1
"$BIN" b topic create elsewhere --partitions 1 >/dev/null 2>&1
py() { timeout 60 python3 - "$@" 2>&1; }
py "$KA" "$KB" "$HERE" <<'PY' >/dev/null
import sys, struct; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
ka, kb = int(sys.argv[1]), int(sys.argv[2])
k.produce(k.Conn(ka), "orders", 0, k.batch([(None, b"o%d" % i, []) for i in range(20)]))
PY
out=$("$BIN" b mirror add orders --from src 2>&1)
grep -q mirroring <<<"$out" && ok || bad "b mirrors orders from src" "$out"
out=$("$BIN" b commit g2 orders 0 12 2>&1 || py "$KB" "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
print(k.offset_commit(k.Conn(int(sys.argv[1])), "g2", -1, "", "orders", 0, 12))
PY
)
# MM2's checkpoints land only now, after g2 committed an offset of its own on the mirror: the first look at them
# comes after it.
py "$KB" "$HERE" <<'PY' >/dev/null
import sys, struct; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def s(x): x = x.encode(); return struct.pack(">h", len(x)) + x
recs = []
for g, topic, up in (("g1", "src.orders", 7), ("g2", "src.orders", 3), ("g3", "src.nosuch", 5), ("g4", "orders", 9),
                     ("g5", "other.orders", 4)):
    recs.append((s(g) + s(topic) + struct.pack(">i", 0), struct.pack(">hqq", 0, up, up - 2) + s(""), []))
k.produce(k.Conn(int(sys.argv[1])), "src.checkpoints.internal", 0, k.batch(recs))
PY
committed() {
    py "$KB" "$HERE" "$1" "$2" <<'PY'
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
print(k.offset_fetch(k.Conn(int(sys.argv[1])), sys.argv[3], sys.argv[4], 0))
PY
}
for _ in $(seq 1 75); do grep -qw 9 <<<"$(committed g4 orders)" && break; sleep 2; done
c1=$(committed g1 orders); c2=$(committed g2 orders); c3=$(committed g3 nosuch); c4=$(committed g4 orders)
c5=$(committed g5 orders)
grep -qw 7 <<<"$c1" && ok || bad "g1 (checkpoint of src.orders) starts on the mirror at its upstream offset 7" "$c1"
grep -qw 9 <<<"$c4" && ok || bad "g4 (checkpoint of orders, identity policy) starts at 9" "$c4"
! grep -qw 4 <<<"$c5" && ok || bad "a checkpoint of other.orders is not this source's" "$c5"
grep -qw 12 <<<"$c2" && ok || bad "g2 keeps its own offset 12" "$c2"
! grep -qw 5 <<<"$c3" && ok || bad "a checkpoint of a topic no mirror copies is committed nowhere" "$c3"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
