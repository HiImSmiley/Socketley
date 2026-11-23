#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# KIP-937 on produce: under CreateTime a record's timestamp must lie within message.timestamp.before.max.ms before now
# and message.timestamp.after.max.ms (1 h by default) after it, else INVALID_TIMESTAMP (32) naming the record; a
# compressed batch is checked as well; a LogAppendTime topic takes any; and librdkafka's producer is told 32.
#
# What each part would catch:
#   * a record two hours ahead stored (the window a consumer's time index then reads wrong)
#   * the before bound not held where a topic sets it, or held where it does not
#   * a compressed batch passed unchecked (its records are opened only for the check)
#   * a LogAppendTime topic refusing what it stamps itself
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

echo "=== Integration: KIP-937, a record's timestamp held to the topic's window ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamts
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1730))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create t --config retention.ms=-1 >/dev/null 2>&1
"$BIN" s topic create old --config message.timestamp.before.max.ms=60000 >/dev/null 2>&1
"$BIN" s topic create stamped --config message.timestamp.type=LogAppendTime >/dev/null 2>&1

tally_to_end < <(timeout 90 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
c = k.Conn(port)
now = int(time.time() * 1000)
H = 3600 * 1000
def put(topic, ts, codec=0):
    b = k.batch([(b"k", b"v", []), (b"k2", b"v2", [])], base_ts=ts, codec=codec)
    if b is None:
        return None
    return k.produce(c, topic, 0, b, v=9)[1]
check("a record two hours ahead is refused (INVALID_TIMESTAMP, 32)", put("t", now + 2 * H) == 32)
check("one half an hour ahead is taken (within the hour)", put("t", now + H // 2) == 0)
check("one from a year ago is taken where no before bound is set", put("t", now - 365 * 24 * H) == 0)
check("a topic with message.timestamp.before.max.ms=60000 refuses a record from yesterday", put("old", now - 24 * H) == 32)
check("and takes one ten seconds old", put("old", now - 10000) == 0)
check("a LogAppendTime topic takes a record two hours ahead (it stamps its own)", put("stamped", now + 2 * H) == 0)
for codec, name in ((1, "gzip"), (3, "lz4"), (4, "zstd")):
    e = put("t", now + 2 * H, codec)
    if e is not None:
        check("a %s batch two hours ahead is refused too" % name, e == 32, e)
print("end")
PY
)

if python3 -c 'import confluent_kafka' 2>/dev/null; then
    out=$(timeout 60 python3 - "$P" 2>&1 <<'PY'
import sys, time, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "retries": 0})
errs = []
p.produce("t", b"ahead", timestamp=int(time.time() * 1000) + 2 * 3600 * 1000, on_delivery=lambda e, m: errs.append(e))
p.flush(20)
print(errs[0].code() if errs and errs[0] else "taken")
PY
)
    [ "$out" = 32 ] && ok || bad "librdkafka's producer is refused a record two hours ahead with 32" "$out"
fi
n=$("$BIN" s consume t --from earliest --count 100 2>/dev/null | wc -l)
[ "$n" = 4 ] && ok || bad "only the taken records are in t (two batches of two)" "$n records"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
