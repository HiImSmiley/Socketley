#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Tiered storage (KIP-405) on a storage runtime's bucket: sealed segments of a topic with remote.storage.enable go up
# with their indexes and a manifest, local retention lets go only of what the bucket holds, a consumer from the
# earliest reads every record back through the cache, ListOffsets gives the bucket's start (-2), the local start (-4)
# and the tiered end (-5), `tier status` reports it, and `tier restore` on a fresh stream over the same bucket makes
# the topic again with every record readable.
#
# What each part would catch:
#   * a segment let go locally before its upload, so its records are gone
#   * a read below the local start answered OFFSET_OUT_OF_RANGE instead of from the bucket, or with other bytes
#   * a manifest that does not name every uploaded segment, so a restore loses records
#   * ListOffsets earliest giving the local start for a tiered topic
#   * a topic written faster than the tier first looks at it losing its first segments to local retention, never
#     uploaded (seen in W17: earliest 64-129k of retention -1)
#   * an answer from the bucket that begins at the index's entry before the offset and is cut at the partition's
#     limit, so it holds no whole batch at the offset: librdkafka's MESSAGE_TOO_LARGE, asked again without end (W17)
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

echo "=== Integration: tiered storage on a storage runtime ==="
command -v python3 >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 || { echo "  SKIP: python3 and curl are required"; exit 0; }
daemon_isolate streamtier
T=$SOCKETLEY_TMPD
PB=$((SL_PORT_BASE + 1740))
P=$((SL_PORT_BASE + 1745))
P2=$((SL_PORT_BASE + 1750))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
KEY=AKIASTREAMTIER000000
SEC=streamtiersecretstreamtiersecret
"$BIN" create storage files -p "$PB" --dir "$T/stg" --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1 && ok || bad "the storage is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PB/" && break; sleep 0.1; done
S() { curl -s --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
S -o /dev/null -X PUT "http://127.0.0.1:$PB/tier"
printf 'access_key = %s\nsecret_key = %s\n' "$KEY" "$SEC" > "$T/creds"; chmod 600 "$T/creds"
"$BIN" create stream s -p "$P" --anonymous --storage "files/tier" --credentials "$T/creds" --cache 64M --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream on the bucket is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --config remote.storage.enable=true --config segment.bytes=1048576 --config local.retention.bytes=2097152 \
    --config retention.ms=-1 >/dev/null 2>&1 && ok || bad "a tiered topic is made" ""

# 12 MiB in records of 4 KiB: a dozen sealed segments, most of them to go from the disk once uploaded.
python3 - "$P" "$HERE" <<'PY' >/dev/null 2>&1
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(port)
for i in range(3072):
    k.produce(c, "t", 0, k.batch([(b"%d" % i, (b"%06d" % i) * 682, [])]))
PY
objs=""
for _ in $(seq 1 300); do
    objs=$(S "http://127.0.0.1:$PB/tier?list-type=2" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g')
    [ "$(grep -c '\.log$' <<<"$objs")" -ge 8 ] && [ "$(ls "$T"/d/t-0/*.log 2>/dev/null | wc -l)" -le 4 ] && break
    sleep 0.2
done
[ "$(grep -c '\.log$' <<<"$objs")" -ge 8 ] && ok || bad "sealed segments go up as .log objects" "$objs"
grep -q '\.index$' <<<"$objs" && grep -q '\.timeindex$' <<<"$objs" && grep -q 'manifest.json$' <<<"$objs" && ok \
    || bad "with their indexes and a manifest" "$objs"
local_logs=$(ls "$T"/d/t-0/*.log 2>/dev/null | wc -l)
[ "$local_logs" -le 4 ] && ok || bad "local retention lets the uploaded segments go from the disk" "$local_logs on disk"
out=$("$BIN" s tier status 2>&1)
grep -q 't' <<<"$out" && ok || bad "tier status reports the topic" "$out"

check_all() {  # <port> <label>: every record from the earliest, in order, byte for byte; and ListOffsets -2/-4/-5
    timeout 180 python3 - "$1" "$HERE" "$2" 2>&1 <<'PY'
import sys
port, label = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + label + ": " + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
def lo(ts, v=9):
    w = k.W(True); w.i32(-1).i8(0).count(1).string("t").count(1).i32(0).i32(-1).i64(ts).tags().tags().tags()
    r = c.call(2, v, w.b, flexible=True); r.i32(); r.uv(); r.string(); r.uv(); r.i32(); e = r.i16(); r.i64(); off = r.i64()
    return e, off
e2, earliest = lo(-2); e4, local = lo(-4); e5, tiered = lo(-5); e1, latest = lo(-1)
check("ListOffsets: earliest 0 from the bucket, the local start past it, the tiered end between", e2 == e4 == e5 == 0 and earliest == 0 and 0 < local <= tiered + 1 <= latest, (earliest, local, tiered, latest))
got, at = [], 0
for _ in range(20000):
    e, part = k.fetch(c, "t", 0, at, max_wait=2000, max_bytes=4 << 20)
    if e or part[1]:
        break
    recs = [r for b in k.read_batches(part[4]) for r in b[2] if r[0] >= at]
    if not recs:
        if at >= latest:
            break
        continue
    got += [(r[0], r[2]) for r in recs]
    at = recs[-1][0] + 1
# A restored stream has what the bucket holds (to the tiered end); the stream that wrote it has every record.
want = tiered + 1 if label.startswith("a fresh") else 3072
check("every record from offset 0 to %s reads back in order, byte for byte" % ("the tiered end" if want != 3072 else "the last"),
      want > 2048 and [g[0] for g in got] == list(range(want)) and all(v == (b"%06d" % o) * 682 for o, v in got), (want, len(got), got[-1][0] if got else None))
PY
}
tally < <(check_all "$P" "the stream that wrote it")

# A new stream over the same bucket: tier restore makes the topic and its records read from the bucket.
"$BIN" create stream fresh -p "$P2" --anonymous --storage "files/tier" --credentials "$T/creds" --dir "$T/f" -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P2 " && break; sleep 0.1; done
"$BIN" stop s >/dev/null 2>&1
out=$("$BIN" fresh tier restore 2>&1)
grep -q '^1 topics restored from the bucket' <<<"$out" && ok || bad "tier restore makes the topic from its manifest" "$out"
sleep 2
tally < <(check_all "$P2" "a fresh stream restored from the bucket")

# A tiered topic filled at once, faster than the tier's look (every five seconds): local retention lets go of nothing
# the bucket does not hold, from the first segment on, so the earliest stays 0. A second, filled once the tier has
# looked, is read back through the bucket with a partition limit of 64 KiB, a quarter of a batch: each answer begins
# with the whole batch that holds the offset.
for tp in fast big; do
    "$BIN" fresh topic create "$tp" --config remote.storage.enable=true --config segment.bytes=1048576 \
        --config local.retention.bytes=1048576 --config retention.ms=-1 >/dev/null 2>&1 && ok || bad "the tiered topic $tp is made" ""
done
fill() {   # <topic>: 64 batches of 16 records of 16 KiB, 16 MiB, a 1 MiB segment every four batches, in well under a second
    python3 - "$P2" "$HERE" "$1" <<'PY' >/dev/null 2>&1
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(port)
for i in range(64):
    k.produce(c, sys.argv[3], 0, k.batch([(None, (b"%06d" % (i * 16 + j)) * 2730, []) for j in range(16)]))
PY
}
fill fast
sleep 6
fill big
for _ in $(seq 1 300); do
    n=$(S "http://127.0.0.1:$PB/tier?list-type=2" | grep -o '<Key>[^<]*/big-[^<]*\.log</Key>' | wc -l)
    [ "$n" -ge 12 ] && [ "$(ls "$T"/f/big-0/*.log 2>/dev/null | wc -l)" -le 3 ] && break
    sleep 0.2
done
[ "$n" -ge 12 ] && ok || bad "the second topic's segments go up and leave the disk" "$n .log objects"
tally < <(timeout 180 python3 - "$P2" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
e, earliest, _ = k.list_offsets(c, "fast", 0, -2)
check("a topic filled faster than the tier looks keeps its first segments: earliest 0", e == 0 and earliest == 0, (e, earliest))
got, at, stuck = [], 0, 0
while at < 1024 and stuck < 20:
    e, part = k.fetch(c, "big", 0, at, max_wait=2000, max_bytes=64 << 10)
    if e or part[1]:
        break
    recs = [r for b in k.read_batches(part[4]) for r in b[2] if r[0] >= at]
    if not recs:
        stuck += 1
        continue
    got += [(r[0], r[2]) for r in recs]
    at = recs[-1][0] + 1
check("read through the bucket at 64 KiB a partition, each answer begins with the whole batch: every record in order",
      [g[0] for g in got] == list(range(1024)) and all(v == (b"%06d" % o) * 2730 for o, v in got),
      (len(got), got[-1][0] if got else None, at, stuck))
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
