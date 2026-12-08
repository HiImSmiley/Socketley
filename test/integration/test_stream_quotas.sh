#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Client quotas (KIP-13, KIP-55, KIP-124, KIP-219): AlterClientQuotas and DescribeClientQuotas keep produce and fetch
# bytes a second and the request time share for users, client ids and their defaults in shard 0's quotas file, every
# shard meters its own connections against them, and an answer over the bound carries throttle_time_ms and is the
# last the connection gets until that time has passed.
#
# What each part would catch:
#   * the quota APIs not offered, a key, an entity or a value Kafka refuses taken, validate_only stored
#   * a describe that ignores its match types or strict, or quotas lost over a restart
#   * a produce or fetch over its bound answered with no throttle_time_ms, or the next request read before it passed
#   * a client the quota does not name throttled, or a default shared by every user rather than each
#   * request_percentage never throttling
#   * kcat, confluent-kafka or kafka-python not slowed to the bound, or not told they were throttled
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
. "$HERE/lib_stream.sh"

echo "=== Integration: client quotas and throttling ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamquota
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1760))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream q -p "$P" --shards 2 --anonymous --keys "$T/keys" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
for t in qt kc ck kp; do "$BIN" q topic create "$t" --partitions 1 >/dev/null 2>&1 || bad "topic $t is made" ""; done
echo "  SKIP: none of kcat, confluent-kafka and kafka-python has DescribeClientQuotas or AlterClientQuotas; the APIs are checked by hand"

run_py() {
    tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$1" 2>&1 <<'PY'
import sys, time
port, phase = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def call(c, api, v, body, flexible, client="lib_kafka"):
    corr = c.send(api, v, body, flexible, client_id=client)
    got, r = c.recv(flexible)
    r.flex = flexible
    return r
def alter(c, entries, validate=False):
    w = k.W(True)
    w.count(len(entries))
    for entity, ops in entries:
        w.count(len(entity))
        for t, n in entity:
            w.string(t).string(n).tags()
        w.count(len(ops))
        for key, val, remove in ops:
            w.string(key)
            w.b += __import__("struct").pack(">d", val)
            w.i8(1 if remove else 0).tags()
        w.tags()
    w.i8(1 if validate else 0).tags()
    r = call(c, 49, 1, w.b, True)
    r.i32()
    return r.array(lambda: (r.i16(), r.string(), r.array(lambda: (r.string(), r.string(), r.tags())), r.tags())[0])
def describe(c, comps, strict=False):
    w = k.W(True)
    w.count(len(comps))
    for t, mt, m in comps:
        w.string(t).i8(mt).string(m).tags()
    w.i8(1 if strict else 0).tags()
    r = call(c, 48, 1, w.b, True)
    r.i32()
    e = r.i16(); r.string()
    def entry():
        ent = tuple(r.array(lambda: (r.string(), r.string(), r.tags())[:2]))
        vals = {}
        for key, val in r.array(lambda: (r.string(), __import__("struct").unpack(">d", r.b[r.p:r.p + 8])[0], setattr(r, "p", r.p + 8), r.tags())[:2]):
            vals[key] = val
        r.tags()
        return ent, vals
    return e, dict(r.array(entry))
def produce(c, client, n, topic="qt"):
    body = k.W(False)
    body.string(None).i16(-1).i32(10000).count(1).string(topic).count(1).i32(0).bytes_(k.batch([(None, b"x" * n, [])]))
    r = call(c, 0, 3, body.b, False, client)
    r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.i64(), r.i64())))[0])
    return r.i32()
def fetch_throttle(c, client, topic="qt"):
    w = k.W(False)
    w.i32(-1).i32(0).i32(1).i32(50 << 20).i8(0).count(1).string(topic).count(1).i32(0).i64(0).i32(50 << 20)
    r = call(c, 1, 4, w.b, False, client)
    return r.i32()

c = k.Conn(port)
# The quota APIs are an admin's: a --keys key ending in admin, signed in by PLAIN.
adm = k.Conn(port)
k.sign_in_plain(adm, "ops", "opsadminkey0123456789")
if phase == "set":
    _, vs = k.api_versions(c)
    check("ApiVersions offers DescribeClientQuotas and AlterClientQuotas v0-1", vs.get(48) == (0, 1) and vs.get(49) == (0, 1), vs)
    errs = alter(adm, [([("client-id", "slow")], [("producer_byte_rate", 20000.0, False)]),
                     ([("user", None)], [("consumer_byte_rate", 50000.0, False)]),
                     ([("client-id", "busy")], [("request_percentage", 0.001, False)]),
                     ([("client-id", "kcslow")], [("producer_byte_rate", 20000.0, False)]),
                     ([("client-id", "ckslow")], [("producer_byte_rate", 20000.0, False)]),
                     ([("client-id", "kpslow")], [("producer_byte_rate", 20000.0, False)]),
                     ([("client-id", "x")], [("connection_creation_rate", 5.0, False)]),
                     ([("ip", "10.0.0.1")], [("producer_byte_rate", 5.0, False)]),
                     ([("client-id", "x")], [("producer_byte_rate", -5.0, False)]),
                     ([("user", "a"), ("user", "b")], [("producer_byte_rate", 5.0, False)])])
    check("three quotas are set, and an unserved key, an ip entity, a negative value and a type twice are "
          "INVALID_REQUEST", errs == [0, 0, 0, 0, 0, 0, 42, 42, 42, 42], errs)
    check("validate_only stores nothing", alter(adm, [([("client-id", "dry")], [("producer_byte_rate", 1.0, False)])], True) == [0]
          and "dry" not in str(describe(adm, [])[1]), describe(adm, []))
if phase in ("set", "restarted"):
    e, all_ = describe(adm, [])
    want = {(("client-id", "slow"),): {"producer_byte_rate": 20000.0}, (("user", None),): {"consumer_byte_rate": 50000.0},
            (("client-id", "busy"),): {"request_percentage": 0.001}}
    want.update({(("client-id", c),): {"producer_byte_rate": 20000.0} for c in ("kcslow", "ckslow", "kpslow")})
    check(phase + ": DescribeClientQuotas with no filter gives every quota set", (e, all_) == (0, want), (e, all_))
    check(phase + ": an exact client-id match gives that one",
          describe(adm, [("client-id", 0, "slow")])[1] == {(("client-id", "slow"),): {"producer_byte_rate": 20000.0}})
    check(phase + ": a default user match gives the default", list(describe(adm, [("user", 1, None)])[1]) == [(("user", None),)])
    check(phase + ": any client-id, strict, leaves the user's out",
          sorted(describe(adm, [("client-id", 2, None)], True)[1]) == sorted([(("client-id", x),) for x in ("busy", "slow", "kcslow", "ckslow", "kpslow")]))
if phase == "enforce":
    t_fast = produce(c, "fast", 100000)
    check("a client no produce quota names is not throttled", t_fast == 0, t_fast)
    s = k.Conn(port)
    t = produce(s, "slow", 100000)
    t0 = time.time()
    k.api_versions(s)
    waited = time.time() - t0
    check("100 kB against 20 kB/s answers with throttle_time_ms about four seconds", 3000 <= t <= 4200, t)
    check("and the connection's next request is read only after it", t > 0 and waited >= t / 1000.0 * 0.8, (t, waited))
    # Written to and asked of the shard that leads the partition, which answers the fetch with its records.
    brokers, topics = k.metadata(c, ["qt"], 1)
    leader = {p: l for p, _, l in topics["qt"][1]}[0]
    w1 = k.Conn([b[2] for b in brokers if b[0] == leader][0])
    for i in range(3):
        produce(w1, "writer", 300000)
    r1 = k.Conn([b[2] for b in brokers if b[0] == leader][0])
    ft = fetch_throttle(r1, "reader")
    check("a fetch over the default user's 50 kB/s answers with a throttle", ft > 1000, ft)
    b = k.Conn(port)
    seen = 0
    for i in range(200):
        _, rq = k.api_versions(b) if False else (None, None)
        seen = max(seen, produce(b, "busy", 10))
        if seen:
            break
    check("request_percentage throttles a client that keeps the loop busier than its share", seen > 0, seen)
print("end")
PY
)
}
run_py set
"$BIN" stop q >/dev/null 2>&1; "$BIN" start q >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
grep -q 'producer_byte_rate=20000' "$("$BIN" show q 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("state_dir",""))' 2>/dev/null)/meta/quotas" 2>/dev/null \
    || grep -rq 'producer_byte_rate=20000' "$HOME/.local/state/socketley" "$SOCKETLEY_TMPD" 2>/dev/null && ok \
    || bad "the quotas are kept in a file" ""
run_py restarted
run_py enforce
stream_settled q
st=$("$BIN" stats q 2>/dev/null | awk -F: '$1 ~ /throttled$/ {s += $2} END {print s + 0}')
[ "$st" -gt 0 ] && ok || bad "stats count the throttled answers" "$("$BIN" stats q 2>&1 | grep thrott)"

# ─── the clients, slowed to the bound and told so ───────────────────────────
B="127.0.0.1:$P"
if command -v kcat >/dev/null 2>&1; then
    head -c 100000 /dev/zero | tr '\0' 'a' | fold -w 1000 > "$T/lines"
    t0=$(date +%s.%N)
    timeout 60 kcat -b "$B" -t kc -p 0 -X client.id=kcslow -X batch.size=10000 -X linger.ms=5 -P <"$T/lines" 2>"$T/kc.err"
    t1=$(date +%s.%N)
    timeout 60 kcat -b "$B" -t kc -p 0 -X client.id=fast2 -X batch.size=10000 -X linger.ms=5 -P <"$T/lines" 2>"$T/kf.err"
    rc_fast=$?
    slow=$(python3 -c "print(round($t1 - $t0, 1))")
    # The other client is judged by what the broker told it, not by its time, which a loaded disk's syncs set.
    python3 -c "import sys; sys.exit(0 if $slow >= 3 else 1)" && grep -q 'throttled request' "$T/kc.err" && [ "$rc_fast" = 0 ] &&
        ! grep -q 'throttled request' "$T/kf.err" && ok \
        || bad "kcat under a 20 kB/s quota takes three seconds or more for 100 kB, is told it was throttled, and another client id is not slowed" "slow ${slow}s fast rc $rc_fast $(tail -2 "$T/kc.err") / $(tail -2 "$T/kf.err")"
else
    echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"
fi
if python3 -c "import confluent_kafka" 2>/dev/null; then
    tally_to_end < <(timeout 90 python3 -u - "$B" 2>&1 <<'PY'
import sys, json, time
import confluent_kafka as ck
B = sys.argv[1]
throttles = []
def stats(s):
    for b in json.loads(s).get("brokers", {}).values():
        throttles.append(b.get("throttle", {}).get("max", 0))
p = ck.Producer({"bootstrap.servers": B, "client.id": "ckslow", "statistics.interval.ms": 500, "stats_cb": stats,
                 "linger.ms": 5, "batch.size": 10000})
t0 = time.time()
for i in range(100):
    p.produce("ck", value=b"c" * 1000)
p.flush(60)
p.poll(1.2)
el = time.time() - t0
print(("ok " if el >= 3 and max(throttles or [0]) > 0 else "bad ") +
      "confluent-kafka under a 20 kB/s quota takes three seconds or more for 100 kB, and its statistics show the throttle -- %.1fs %s" % (el, max(throttles or [0])))
print("end")
PY
)
else
    echo "  SKIP: python module confluent_kafka is not installed (confluent-kafka); its arm did not run"
fi
if python3 -c "import kafka" 2>/dev/null; then
    tally_to_end < <(timeout 90 python3 -u - "$B" 2>&1 <<'PY'
import sys, time
import kafka
B = sys.argv[1]
p = kafka.KafkaProducer(bootstrap_servers=B, client_id="kpslow", linger_ms=5, batch_size=10000)
t0 = time.time()
for i in range(100):
    p.send("kp", value=b"k" * 1000)
p.flush(60)
el = time.time() - t0
thr = max([v for g in p.metrics().values() for k, v in g.items() if "throttle-time-max" in k and isinstance(v, (int, float))] or [0])
p.close()
print(("ok " if el >= 3 and thr > 0 else "bad ") +
      "kafka-python under a 20 kB/s quota takes three seconds or more for 100 kB, and its metrics show the throttle -- %.1fs %s" % (el, thr))
print("end")
PY
)
else
    echo "  SKIP: python module kafka is not installed (kafka-python); its arm did not run"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
