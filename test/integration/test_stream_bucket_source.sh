#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A topic written from a storage bucket's objects (source=storage://<runtime>/<bucket>/<prefix>): shard 0 lists the
# prefix after the last key it took, reads each new object over the request channel, and publishes an NDJSON object
# a record a line (as `export` writes them) and any other object as one record keyed by its name.
#
# What each part would catch:
#   * an object under the prefix not taken, one outside it taken, or one taken twice
#   * NDJSON lines out of their order, a line's key, value or headers lost, a plain JSON line not taken whole
#   * an object that is not NDJSON split into lines instead of kept as one record
#   * a restart that takes the objects again, or misses one put while the stream was stopped
#   * an object past 1 MiB that stops the topic rather than being passed over and named
#   * a source that is not storage:// in the right form taken, or one set by a Kafka client
#   * `topic show` not saying where it stands, stats not counting it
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
. "$HERE/lib_stream.sh"

echo "=== Integration: a topic written from a bucket's objects ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
curl --help all 2>/dev/null | grep -q aws-sigv4 || { echo "  SKIP: curl with --aws-sigv4 is required"; exit 0; }
daemon_isolate streambucket
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1802))
PS=$((SL_PORT_BASE + 1803))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

KEY=AKIASTREAMBUCKETSRC0
SEC=streambucketsourcesecretstream00
printf 'access_key = %s\nsecret_key = %s\n' "$KEY" "$SEC" > "$T/creds"
chmod 600 "$T/creds"
"$BIN" create storage files -p "$PS" --dir "$T/s" --credentials "$T/creds" -s >/dev/null 2>&1 || bad "a storage runtime is made" ""
"$BIN" create stream ev -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "a stream is made" ""
for q in "$P" "$PS"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
S() { curl -s --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
put() { S -o /dev/null -w '%{http_code}' -X PUT --data-binary "@$2" "http://127.0.0.1:$PS/drop/$1"; }
S -X PUT "http://127.0.0.1:$PS/drop" >/dev/null

# The topic's records, as (partition, offset, key, value, headers) by key order of arrival.
read_all() {
    timeout 120 python3 - "$P" "$HERE" "$1" imports 2>&1 <<'PY'
import json, sys, time
port, want, topic = int(sys.argv[1]), int(sys.argv[3]), sys.argv[4]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(port)
deadline = time.time() + 40
recs = []
while time.time() < deadline:
    _, topics = k.metadata(c, [topic], 1)
    recs = []
    for p, _, leader in topics.get(topic, (3, []))[1]:
        _, part = k.fetch(k.Conn(port), topic, p, 0)
        recs += [(p, x[0], x[1], x[2], x[3] if len(x) > 3 else []) for b in k.read_batches(part[4]) for x in b[2]]
    if len(recs) >= want:
        break
    time.sleep(0.5)
out = []
for p, o, key, v, h in sorted(recs, key=lambda r: (r[0], r[1])):
    out.append([p, o, None if key is None else key.decode(), None if v is None else v.decode(errors="replace"),
                [[a.decode() if isinstance(a, bytes) else a, b.decode() if isinstance(b, bytes) else b] for a, b in h]])
print(json.dumps(out))
PY
}

# ── refusals ────────────────────────────────────────────────────────────────
out=$("$BIN" ev topic create bad --config source=storage://files 2>&1)
grep -q 'storage://' <<<"$out" && ok || bad "a storage source without a bucket is refused" "$out"

# ── NDJSON and a plain object ───────────────────────────────────────────────
printf '{"key":"a","value":{"n":1}}\n{"key":"b","value":{"n":2},"headers":{"from":"crm"}}\n{"n":3}\n' > "$T/o1"
printf 'just text, not JSON\nsecond line\n' > "$T/o2"
printf '{"key":"x","value":"outside"}\n' > "$T/o3"
[ "$(put in/0001.ndjson "$T/o1")" = 200 ] && ok || bad "an NDJSON object is put" ""
put in/0002.txt "$T/o2" >/dev/null
put out/0001.ndjson "$T/o3" >/dev/null
"$BIN" ev topic create imports --partitions 1 --config source=storage://files/drop/in/ >/dev/null 2>&1 && ok \
    || bad "a topic following the bucket's in/ is made" ""
got=$(read_all 4)
tally < <(python3 - "$got" <<'PY'
import json, sys
recs = json.loads(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]))
check("four records: three lines of the NDJSON object and the plain object whole", len(recs) == 4, recs)
keys = [r[2] for r in recs]
check("in key order, each line in its order", keys[:3] == ["a", "b", "in/0001.ndjson"] and keys[3:] == ["in/0002.txt"], keys)
check("a line's value as export writes it", len(recs) > 0 and json.loads(recs[0][3]) == {"n": 1}, recs[:1])
check("a line's headers kept", len(recs) > 1 and ["from", "crm"] in recs[1][4], recs[1:2])
check("a JSON line without value is the value whole, keyed by the object", len(recs) > 2 and json.loads(recs[2][3]) == {"n": 3}, recs[2:3])
check("a plain object is one record, its text whole", len(recs) > 3 and recs[3][3] == "just text, not JSON\nsecond line\n", recs[3:])
check("nothing outside the prefix", "x" not in keys, keys)
PY
)
show=$("$BIN" ev topic show imports 2>&1)
grep -q 'source state: following, 2 objects, 4 records, after in/0002.txt' <<<"$show" && ok \
    || bad "topic show says where it stands" "$show"
grep -q '^bucket_source_topics:1' <<<"$("$BIN" stats ev 2>&1)" && ok || bad "stats counts the topic" "$("$BIN" stats ev 2>&1 | grep bucket)"

# ── a restart ───────────────────────────────────────────────────────────────
"$BIN" stop ev >/dev/null 2>&1
printf '{"key":"c","value":3}\n' > "$T/o4"
put in/0003.ndjson "$T/o4" >/dev/null
"$BIN" start ev >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
got=$(read_all 5)
tally < <(python3 - "$got" <<'PY'
import json, sys
recs = json.loads(sys.argv[1])
keys = [r[2] for r in recs]
ok = keys == ["a", "b", "in/0001.ndjson", "in/0002.txt", "c"]
print(("ok " if ok else "bad ") + "started again: what came while stopped taken, nothing taken twice" + ("" if ok else " -- " + str(keys)))
PY
)

# ── an object past 1 MiB ────────────────────────────────────────────────────
head -c $((1100 * 1024)) /dev/zero | tr '\0' 'z' > "$T/big"
printf '{"key":"d","value":4}\n' > "$T/o5"
put in/0004.big "$T/big" >/dev/null
put in/0005.ndjson "$T/o5" >/dev/null
got=$(read_all 6)
tally < <(python3 - "$got" <<'PY'
import json, sys
recs = json.loads(sys.argv[1])
keys = [r[2] for r in recs]
ok = keys[-1:] == ["d"] and "in/0004.big" not in keys
print(("ok " if ok else "bad ") + "an object past 1 MiB is passed over, the one after it taken" + ("" if ok else " -- " + str(keys)))
PY
)
grep -q 'passed over in/0004.big (past 1 MiB)' <<<"$("$BIN" ev topic show imports 2>&1)" && ok \
    || bad "and named in where it stands" "$("$BIN" ev topic show imports 2>&1 | grep source)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
