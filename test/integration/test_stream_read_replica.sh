#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A read replica (P4): stream a tiers a topic into a storage runtime's bucket; stream b, on the same bucket, serves it
# read-only by `tier replica <a's cluster id>`, its records read from the bucket alone, new ones seen as a uploads them.
#
# What each part would catch:
#   * `tier replica` finding no manifest (another cluster's prefix not listed), or making the topic with another id
#   * the replica's records not those of the origin at the same offsets, or not from offset 0
#   * a produce to the replica taken
#   * the replica's manifest not read again (records a uploads later never seen)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a read replica of another cluster's tiered topic ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamreplica
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 1780)); KA=$((SL_PORT_BASE + 1781)); KB=$((SL_PORT_BASE + 1785))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
echo "AKIAH1TESTKEY0000000:h1secretsecretsecretsecretsecret00" > "$T/creds"; chmod 600 "$T/creds"
mkdir -p "$T/st/tier"
"$BIN" create storage st -p "$PS" --dir "$T/st" --credentials "$T/creds" -s >/dev/null 2>&1 \
    && ok || bad "the storage is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for s in a:$KA b:$KB; do
    "$BIN" create stream "${s%%:*}" -p "${s#*:}" --anonymous --dir "$T/${s%%:*}" --storage st/tier \
        --credentials "$T/creds" -s >/dev/null 2>&1 && ok || bad "stream ${s%%:*} is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for q in "$KA" "$KB"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" a topic create t --partitions 1 --config remote.storage.enable=true --config segment.bytes=1048576 >/dev/null 2>&1
produce() {
    timeout 60 python3 - "$KA" "$HERE" "$1" "$2" <<'PY' >/dev/null 2>&1
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
first, n = int(sys.argv[3]), int(sys.argv[4])
for b in range(first, first + n, 100):
    k.produce(c, "t", 0, k.batch([(None, b"record-%06d-" % i + b"x" * 80, []) for i in range(b, min(b + 100, first + n))]))
PY
}
# Every sealed segment in the bucket from offset 0, nothing waiting, the same over two polls.
uploaded() {
    local prev="" cur
    for _ in $(seq 1 90); do
        cur=$("$BIN" a tier status 2>/dev/null | awk 'NR>1 && $7==0 && $6 ~ /^0-/ {print $4, $6}')
        [ -n "$cur" ] && [ "$cur" = "$prev" ] && { echo "$cur"; return 0; }
        prev=$cur; sleep 1
    done
    return 1
}
records() {
    timeout 60 python3 - "$1" "$HERE" <<'PY' 2>/dev/null
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
import time
c = k.Conn(int(sys.argv[1]))
off, out = 0, []
deadline = time.time() + 40
# A read below the disk's start waits for its piece of the bucket: asked again until the high watermark is reached.
while time.time() < deadline:
    err, p = k.fetch(c, "t", 0, off, max_wait=500, max_bytes=1 << 20)
    recs = [(x[0], x[2]) for b in k.read_batches(p[4]) for x in b[2]]
    out += [r for r in recs if r[0] >= off]
    if recs:
        off = recs[-1][0] + 1
    if p[2] >= 0 and off >= p[2]:
        break
for o, v in out:
    print(o, v.decode())
PY
}
produce 0 30000
st=$(uploaded) && ok || bad "a uploads its sealed segments" "$("$BIN" a tier status 2>&1)"
cluster=$(timeout 30 python3 - "$KA" "$HERE" <<'PY' 2>/dev/null
import sys, struct; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
# DescribeCluster v0 (flexible): the origin's cluster id, whose prefix its tiered objects have in the bucket.
w = k.W(True)
w.i8(0).tags()
r = k.Conn(int(sys.argv[1])).call(60, 0, w.b, flexible=True)
r.i32(); r.i16(); r.string(); print(r.string())
PY
)
out=$("$BIN" b tier replica "$cluster" t 2>&1)
grep -q '1 read replicas made' <<<"$out" && ok || bad "tier replica makes the topic of cluster $cluster" "$out"
sleep 12
records "$KB" > "$T/b.out"; n=$(wc -l < "$T/b.out")
records "$KA" | head -n "$n" > "$T/a.out"
[ "$n" -gt 1000 ] && [ "$(head -1 "$T/b.out" | cut -d' ' -f1)" = 0 ] && cmp -s "$T/a.out" "$T/b.out" && ok \
    || bad "b reads a's records from the bucket, from offset 0, at the same offsets" "n=$n $(cmp "$T/a.out" "$T/b.out" 2>&1)"
e=$(timeout 30 python3 - "$KB" "$HERE" <<'PY' 2>&1
import sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
print(k.produce(k.Conn(int(sys.argv[1])), "t", 0, k.batch([(None, b"replica-write", [])]))[1])
PY
)
[ "$e" = 44 ] && ok || bad "a produce to the read replica is POLICY_VIOLATION" "$e"
produce 30000 20000
uploaded >/dev/null
sleep 15
n2=$(records "$KB" | wc -l)
[ "$n2" -gt "$n" ] && ok || bad "what a uploads later reaches the replica" "$n then $n2"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
