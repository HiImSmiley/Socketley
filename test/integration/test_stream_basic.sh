#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream speaks the Kafka protocol: what a client sends lands in Kafka's own segment files, comes back by fetch,
# survives a restart and a torn end, and the consumer-group and idempotent-producer protocols hold.
#
# What each part would catch:
#   * ApiVersions not answered, or a too-new version answered in a format the client cannot read (v0 is the rule)
#   * a produce whose offsets are not assigned in place, or that comes back with another batch's bytes
#   * a fetch that is not the batch byte for byte (CRC checked here), or that waits past its deadline when records
#     arrive, or answers at once at the end of the log instead of waiting
#   * an idempotent producer's retry appended twice, or a gap in its sequence taken
#   * a group whose second member is never given the leader's assignment, or a commit lost across a restart
#   * a start that appends behind a torn end, so the next batch is unreadable to every consumer
#   * the CLI's verbs not reaching the shard that leads the partition
#   * a compressed batch taken without its records read, or read back other than sent by the CLI or the dump
#   * kcat, kafka-python and confluent-kafka (where installed) failing against it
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

echo "=== Integration: a stream speaks the Kafka protocol ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streambasic
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1700))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

# What a create without who may connect is told, and what is refused outright.
out=$("$BIN" create stream closed -p "$P" 2>&1) && bad "a stream that says nobody may connect is refused" "it was made" \
    || { grep -q -- "--anonymous" <<<"$out" && ok || bad "the refusal names --anonymous" "$out"; }
# A stream runs a script of its own (on_auth, on_topic, on_group); test_stream_lua drives its hooks.
"$BIN" create stream lua -p "$P" --anonymous --lua /dev/null >/dev/null 2>&1 && ok || bad "--lua is taken" "it was refused"
"$BIN" remove lua >/dev/null 2>&1

printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream events -p "$P" --anonymous --keys "$T/keys" --dir "$T/data" --partitions 2 -s >/dev/null 2>&1 \
    && ok || bad "the stream is made and started" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

wire() {
    timeout 120 python3 - "$P" "$HERE" "$@" 2>&1 <<'PY'
import sys, os, time, threading, struct
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
phase = sys.argv[3]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))

c = k.Conn(port)
if phase == "first":
    err, keys = k.api_versions(c, 3)
    check("ApiVersions v3 answers", err == 0, err)
    check("Produce, Fetch and Metadata are offered", all(x in keys for x in (0, 1, 3, 19)), keys)
    lo, hi = keys.get(1, (0, 0))
    check("Fetch is offered from v4", lo == 4 and hi >= 11, keys.get(1))
    # A version past what it serves is answered as v0 with UNSUPPORTED_VERSION and the versions to ask in.
    c2 = k.Conn(port)
    c2.send(18, 99, b"", False)
    _, r = c2.recv(False)
    e = r.i16()
    n = r.i32()
    check("a too-new ApiVersions is answered as v0 with UNSUPPORTED_VERSION", e == 35 and n > 10, (e, n))
    c2.close()

    res = k.create_topics(c, "orders", 3, [("retention.ms", "86400000")])
    check("CreateTopics makes a topic", res and res[0][1] == 0, res)
    res = k.create_topics(c, "orders", 3)
    check("a second CreateTopics of the name is TOPIC_ALREADY_EXISTS", res and res[0][1] == 36, res)
    res = k.create_topics(c, "bad/name", 1)
    check("a name Kafka refuses is INVALID_TOPIC_EXCEPTION", res and res[0][1] == 17, res)
    res = k.create_topics(c, "twice", -1, v=5)
    check("CreateTopics v5 (flexible) with the default partitions", res and res[0][1] == 0, res)

    brokers, topics = k.metadata(c, ["orders", "nosuch"], 1)
    check("Metadata names one broker at the port", len(brokers) == 1 and brokers[0][2] == port, brokers)
    check("orders has three partitions, all led by broker 0",
          topics.get("orders", (1, []))[0] == 0 and len(topics["orders"][1]) == 3 and
          all(l == 0 for _, _, l in topics["orders"][1]), topics.get("orders"))
    check("an unknown topic is UNKNOWN_TOPIC_OR_PARTITION", topics.get("nosuch", (0,))[0] == 3, topics.get("nosuch"))
    b9, t9 = k.metadata(c, None, 9)
    check("Metadata v9 (flexible) lists every topic", "orders" in t9 and "twice" in t9 and len(t9["twice"][1]) == 2, t9)

    # Three batches to partition 0, in v3, v9 and v11, each with offsets assigned in place.
    b1 = k.batch([(b"k1", b"v1", [(b"h", b"x")]), (None, b"v2", []), (b"k3", b"v3", [])])
    idx, e, base = k.produce(c, "orders", 0, b1, v=3)
    check("the first produce is offset 0", e == 0 and base == 0, (e, base))
    idx, e, base = k.produce(c, "orders", 0, k.batch([(b"k4", b"v4", [])]), v=9)
    check("a flexible produce follows at 3", e == 0 and base == 3, (e, base))
    idx, e, base = k.produce(c, "orders", 0, k.batch([(None, b"v5", []), (None, b"v6", [])]), v=11)
    check("a v11 produce follows at 4", e == 0 and base == 4, (e, base))
    bad_batch = bytearray(k.batch([(None, b"zz", [])]))
    bad_batch[-1] ^= 1
    idx, e, base = k.produce(c, "orders", 0, bytes(bad_batch), v=3)
    check("a batch whose CRC does not match is CORRUPT_MESSAGE", e == 2, e)
    idx, e, base = k.produce(c, "orders", 7, b1, v=3)
    check("a partition the topic does not have is UNKNOWN_TOPIC_OR_PARTITION", e == 3, e)
    idx, e, base = k.produce(c, "__consumer_offsets", 0, b1, v=3)
    check("the broker's own topics take no produce", e in (3, 29), e)

    for v in (4, 12):
        err, p = k.fetch(c, "orders", 0, 0, v=v)
        recs = [r for b in k.read_batches(p[4]) for r in b[2]]
        check("Fetch v%d brings back every record, CRCs whole" % v,
              [x[2] for x in recs] == [b"v1", b"v2", b"v3", b"v4", b"v5", b"v6"] and p[2] == 6, (p[:4], recs))
        check("Fetch v%d gives the keys and headers back" % v,
              recs[0][1] == b"k1" and recs[0][3] == [(b"h", b"x")] and recs[1][1] is None, recs[:2])
    err, p = k.fetch(c, "orders", 0, 4)
    recs = [r for b in k.read_batches(p[4]) for r in b[2]]
    check("a fetch from 4 starts at the batch holding 4", recs and recs[0][0] == 4, recs)
    err, p = k.fetch(c, "orders", 0, 99)
    check("a fetch past the end is OFFSET_OUT_OF_RANGE", p[1] == 1, p[:4])

    # At the end of the log a fetch waits; a produce on another connection answers it before its deadline.
    t0 = time.monotonic()
    err, p = k.fetch(c, "orders", 1, 0, max_wait=400)
    waited = time.monotonic() - t0
    check("a fetch at the end waits for max_wait_ms", 0.3 < waited < 3 and p[4] == b"", (waited, p[:4]))
    def later():
        time.sleep(0.3)
        c3 = k.Conn(port)
        k.produce(c3, "orders", 1, k.batch([(None, b"woke", [])]))
        c3.close()
    th = threading.Thread(target=later)
    th.start()
    t0 = time.monotonic()
    err, p = k.fetch(c, "orders", 1, 0, max_wait=5000)
    waited = time.monotonic() - t0
    th.join()
    recs = [r for b in k.read_batches(p[4]) for r in b[2]]
    check("a waiting fetch is answered when records arrive", waited < 3 and [x[2] for x in recs] == [b"woke"],
          (waited, recs))

    e, off, ts = k.list_offsets(c, "orders", 0, -2)
    check("ListOffsets earliest is 0", e == 0 and off == 0, (e, off))
    e, off, ts = k.list_offsets(c, "orders", 0, -1)
    check("ListOffsets latest is 6", e == 0 and off == 6, (e, off))
    e, off, ts = k.list_offsets(c, "orders", 0, 0)
    check("ListOffsets by a time before every record is the first offset", e == 0 and off == 0, (e, off))

    # The idempotent producer: a retry is answered with the first try's offsets, a gap is refused.
    e, pid, epoch = k.init_producer_id(c)
    check("InitProducerId gives an id", e == 0 and pid >= 0 and epoch == 0, (e, pid, epoch))
    ib = k.batch([(None, b"once", [])], producer_id=pid, epoch=0, base_seq=0)
    idx, e, base1 = k.produce(c, "orders", 2, ib)
    idx, e2, base2 = k.produce(c, "orders", 2, ib)
    check("a retried batch is answered with the offset it took", e == 0 and e2 == 0 and base1 == base2, (base1, base2))
    err, p = k.fetch(c, "orders", 2, 0)
    check("and is in the log once", [r[2] for b in k.read_batches(p[4]) for r in b[2]] == [b"once"], p[4])
    idx, e, _ = k.produce(c, "orders", 2, k.batch([(None, b"gap", [])], producer_id=pid, epoch=0, base_seq=5))
    check("a batch that skips sequences is OUT_OF_ORDER_SEQUENCE_NUMBER", e == 45, e)
    idx, e, b3 = k.produce(c, "orders", 2, k.batch([(None, b"next", [])], producer_id=pid, epoch=0, base_seq=1))
    check("the next sequence is taken", e == 0 and b3 == base1 + 1, (e, b3))

    # A group of two: the leader is given both members and its assignment reaches the other.
    e, node, host, cport = k.find_coordinator(c, "billing")
    check("FindCoordinator names this broker", e == 0 and node == 0 and cport == port, (e, node, host, cport))
    e, gen, proto, leader, mid, members = k.join_group(c, "billing", "")
    check("a first join without an id is MEMBER_ID_REQUIRED with one", e == 79 and mid, (e, mid))
    out = {}
    def join_other():
        c4 = k.Conn(port)
        time.sleep(0.2)
        e2, g2, _, l2, m2, ms2 = k.join_group(c4, "billing", "")
        e2, g2, _, l2, m2, ms2 = k.join_group(c4, "billing", m2)
        out["b"] = (e2, g2, l2, m2, ms2)
        out["conn"] = c4
    th = threading.Thread(target=join_other)
    th.start()
    e, gen, proto, leader, mid2, members = k.join_group(c, "billing", mid)
    th.join()
    b = out["b"]
    check("both members are in generation 1 with one leader", e == 0 and b[0] == 0 and gen == b[1] == 1 and leader == b[2],
          (e, gen, leader, b[:3]))
    lead_members = members if leader == mid else b[4]
    check("the leader is given both members", len(lead_members) == 2, lead_members)
    c4 = out["conn"]
    res = {}
    follower_conn, follower_id = (c4, b[3]) if leader == mid else (c, mid)
    leader_conn, leader_id = (c, mid) if leader == mid else (c4, b[3])
    th = threading.Thread(target=lambda: res.setdefault("f", k.sync_group(follower_conn, "billing", 1, follower_id)))
    th.start()
    time.sleep(0.2)
    le, la = k.sync_group(leader_conn, "billing", 1, leader_id,
                          [(leader_id, b"to-leader"), (follower_id, b"to-follower")])
    th.join()
    check("the leader's sync gives each member its assignment",
          le == 0 and la == b"to-leader" and res["f"] == (0, b"to-follower"), (le, la, res))
    check("a heartbeat in the generation is NONE", k.heartbeat(c, "billing", 1, mid) == 0)
    check("one from an old generation is ILLEGAL_GENERATION", k.heartbeat(c, "billing", 0, mid) == 22)
    check("an offset commit is taken", k.offset_commit(c, "billing", 1, mid, "orders", 0, 5) == 0)
    check("one from another generation is not", k.offset_commit(c, "billing", 7, mid, "orders", 0, 9) == 22)
    off, e = k.offset_fetch(c, "billing", "orders", 0)
    check("OffsetFetch reads the committed offset", off == 5 and e == 0, (off, e))
    off, e = k.offset_fetch(c, "billing", "orders", 1)
    check("a partition never committed reads -1", off == -1 and e == 0, (off, e))
    c4.close()

    # DeleteRecords moves the start; what lies before it is out of range. It is an admin's: a key ending in admin.
    adm = k.Conn(port)
    k.sign_in_plain(adm, "ops", "opsadminkey0123456789")
    lw, e = k.delete_records(adm, "twice", 0, 0)
    check("DeleteRecords to 0 is a no-op that answers 0", e == 0 and lw == 0, (lw, e))
    k.produce(c, "twice", 1, k.batch([(None, b"a", []), (None, b"b", []), (None, b"c", [])]))
    lw, e = k.delete_records(adm, "twice", 1, 2)
    check("DeleteRecords moves the low watermark", e == 0 and lw == 2, (lw, e))
    err, p = k.fetch(c, "twice", 1, 0)
    check("a fetch below it is OFFSET_OUT_OF_RANGE", p[1] == 1, p[:4])
    e, off, ts = k.list_offsets(c, "twice", 1, -2)
    check("ListOffsets earliest follows it", off == 2, off)

elif phase == "again":
    off, e = k.offset_fetch(c, "billing", "orders", 0)
    check("a committed offset survives a restart", off == 5 and e == 0, (off, e))
    err, p = k.fetch(c, "orders", 0, 0)
    recs = [r for b in k.read_batches(p[4]) for r in b[2]]
    check("every record survives a restart", [x[2] for x in recs] == [b"v1", b"v2", b"v3", b"v4", b"v5", b"v6"],
          recs)
    e, pid, epoch = k.init_producer_id(c)
    check("a producer id after a restart is a new one", e == 0 and pid > 0, (e, pid))
    idx, e, base = k.produce(c, "orders", 0, k.batch([(None, b"v7", [])]))
    check("a produce after a restart follows at 6", e == 0 and base == 6, (e, base))
    e, off, ts = k.list_offsets(c, "twice", 1, -2)
    check("the low watermark DeleteRecords set survives a restart", off == 2, off)

elif phase == "torn":
    idx, e, base = k.produce(c, "orders", 0, k.batch([(None, b"after-tear", [])]))
    check("a produce after a torn end follows the last whole batch", e == 0 and base == 7, (e, base))
    err, p = k.fetch(c, "orders", 0, 0)
    recs = [r for b in k.read_batches(p[4]) for r in b[2]]
    check("and every whole batch reads back, the new one last",
          [x[2] for x in recs][-2:] == [b"v7", b"after-tear"] and len(recs) == 8, [x[2] for x in recs])

c.close()
print("done", phase)
PY
}

tally < <(wire first)

# The CLI reaches the shard that leads the partition, and reads what a client wrote.
out=$("$BIN" events topics 2>&1)
grep -q '^orders partitions=3' <<<"$out" && ok || bad "socketley <stream> topics lists the topic" "$out"
"$BIN" events produce orders --key 7 --partition 1 "from the cli" >/dev/null 2>&1 && ok || bad "produce from the CLI" "$("$BIN" events produce orders --partition 1 x 2>&1)"
out=$("$BIN" events consume orders --partition 1 --from earliest --count 10 2>&1)
[ "$(printf '%s\n' "$out" | tail -1)" = "from the cli" ] && ok || bad "consume from the CLI reads it back" "$out"
out=$("$BIN" events consume orders --partition 1 --format json --count 1 2>&1)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["partition"]==1 and d["offset"]==0 and d["value"]=="woke"' "$out" \
    && ok || bad "consume --format json gives partition, offset and value" "$out"
out=$("$BIN" events lag billing 2>&1)
grep -q '^billing orders/0 committed 5 end 6 lag 1$' <<<"$out" && ok || bad "lag gives committed, end and lag" "$out"
out=$("$BIN" events group show billing 2>&1)
grep -q 'orders/0 committed 5' <<<"$out" && ok || bad "group show names the committed offset" "$out"
"$BIN" events topic create cli-made --partitions 4 --keep 1y >/dev/null 2>&1 && ok || bad "topic create from the CLI" ""
out=$("$BIN" events topic show cli-made 2>&1)
grep -q 'partitions 4' <<<"$out" && grep -q 'retention.ms=31536000000' <<<"$out" && ok \
    || bad "topic show gives the partitions and the retention --keep 1y asked for" "$out"

out=$("$BIN" events check 2>&1) && grep -q "bootstrap at 127.0.0.1:$P: answers Kafka" <<<"$out" && ok \
    || bad "check dials the advertised address and is answered Kafka" "$out"

# Kafka's own files: a segment per partition directory, named by its base offset.
[ -f "$T/data/orders-0/00000000000000000000.log" ] && ok || bad "the segment is Kafka's file" "$(ls -la "$T/data" 2>&1)"
out=$("$BIN" stream dump "$T/data/orders-0/00000000000000000000.log" --records 2>&1)
grep -q '^baseOffset: 0 lastOffset: 2 count: 3 .* isvalid: true$' <<<"$out" && grep -q '^| offset: 0 .* key: k1 payload: v1$' <<<"$out" \
    && ok || bad "stream dump reads the segment without a daemon, batches and records" "$out"

# Compressed batches: each codec taken and read back; a broken one, a count it does not hold, zstd before Produce v7.
"$BIN" events topic create packed >/dev/null 2>&1
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys, struct
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def reseal(b):
    b = bytearray(b)
    struct.pack_into(">i", b, 8, len(b) - 12)
    struct.pack_into(">I", b, 17, k.crc32c(bytes(b[21:])))
    return bytes(b)
c = k.Conn(port)
names = {1: "gzip", 2: "snappy", 3: "lz4", 4: "zstd"}
want = []
for codec in (1, 2, 3, 4):
    recs = [(b"k%d" % i, (names[codec] + "-%d " % i).encode() * 20, []) for i in range(5)]
    blob = k.batch(recs, codec=codec)
    if blob is None:
        print("  SKIP: python module for %s is not installed" % names[codec])
        continue
    _, e, base = k.produce(c, "packed", 0, blob, v=7)
    check("a %s batch is taken" % names[codec], e == 0, e)
    want += [r[1] for r in recs]
got = []
off = 0
while True:
    err, part = k.fetch(c, "packed", 0, off)
    bs = k.read_batches(part[4])
    if not bs:
        break
    for b in bs:
        got += [r[2] for r in b[2]]
        off = b[1] + 1
check("every compressed batch reads back, its records in order", got == want, (len(got), len(want)))
good = k.batch([(b"x", b"y" * 300, [])] * 3, codec=1)
_, e, _ = k.produce(c, "packed", 0, reseal(good[:-5]), v=7)
check("a gzip batch cut short is CORRUPT_MESSAGE", e == 2, e)
one = k.batch([(b"x", b"y" * 300, [])], codec=1)
lie = bytearray(one)
# Its header consistent with two records, the last delta 1 and the count 2, and only one record inside.
struct.pack_into(">i", lie, 23, 1)
struct.pack_into(">i", lie, 57, 2)
_, e, _ = k.produce(c, "packed", 0, reseal(lie), v=7)
check("a batch whose count its records do not hold is CORRUPT_MESSAGE", e == 2, e)
z = k.batch([(b"x", b"zstd before v7", [])], codec=4)
if z is not None:
    _, e, _ = k.produce(c, "packed", 0, z, v=3)
    check("zstd in Produce v3 is UNSUPPORTED_COMPRESSION_TYPE", e == 76, e)
print("end")
PY
)
out=$("$BIN" events consume packed --partition 0 --from earliest --count 20 2>&1)
[ "$(printf '%s\n' "$out" | head -1)" = "$(python3 -c 'print("gzip-0 " * 20, end="")')" ] && ok \
    || bad "consume from the CLI opens a gzip batch" "$(printf '%s\n' "$out" | head -2)"
out=$("$BIN" stream dump "$T/data/packed-0/00000000000000000000.log" --records 2>&1)
grep -q 'compresscodec: gzip .* isvalid: true$' <<<"$out" && grep -q '^| offset: 0 .* key: k0 payload: gzip-0 ' <<<"$out" \
    && ok || bad "stream dump opens a compressed batch's records" "$(head -4 <<<"$out")"

"$BIN" stop events >/dev/null 2>&1
"$BIN" start events >/dev/null 2>&1 || bad "the stream starts again" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
tally < <(wire again)

# A torn end: half a batch appended as a crash would leave it, then a start. The stop answers once the worker is
# gone: one still closing its logs behind the answer sealed the segment again over what was written into it after the
# stop, and the start found nothing to cut (in a suite namespace every run).
wpid=$("$BIN" stats events 2>/dev/null | sed -n 's/^pid://p' | head -1)
"$BIN" stop events >/dev/null 2>&1
[ -n "$wpid" ] && ! kill -0 "$wpid" 2>/dev/null && ok || bad "the stream's worker is gone when the stop answers" "pid $wpid still there"
SEG="$T/data/orders-0/00000000000000000000.log"
python3 -c 'import sys; open(sys.argv[1],"ab").write(b"\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00\x40garbage")' "$SEG"
"$BIN" start events >/dev/null 2>&1 || bad "the stream starts after a torn end" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
grep -q 'were cut off' "$SOCKETLEY_DLOG" && ok || bad "the start says what it cut off" "$(tail -5 "$SOCKETLEY_DLOG")"
tally < <(wire torn)

# Real clients, where installed.
if command -v kcat >/dev/null 2>&1; then
    echo "  kcat: $(kcat -V 2>&1 | head -1)"
    printf 'one\ntwo\nthree\n' | timeout 20 kcat -b "127.0.0.1:$P" -t kc -P -X topic.request.required.acks=-1 \
        -X api.version.request=true -X allow.auto.create.topics=false 2>"$T/kcat.err" \
        || true
    "$BIN" events topic create kc >/dev/null 2>&1
    printf 'one\ntwo\nthree\n' | timeout 20 kcat -b "127.0.0.1:$P" -t kc -P -p 0 2>"$T/kcat.err" \
        && ok || bad "kcat produces" "$(cat "$T/kcat.err")"
    got=$(timeout 20 kcat -b "127.0.0.1:$P" -t kc -C -p 0 -o beginning -e -q 2>"$T/kcat.err")
    [ "$got" = $'one\ntwo\nthree' ] && ok || bad "kcat consumes what it produced" "$got $(cat "$T/kcat.err")"
    got=$(timeout 20 kcat -b "127.0.0.1:$P" -L 2>&1)
    grep -q 'topic "kc" with 2 partitions' <<<"$got" && ok || bad "kcat -L lists the topic" "$got"
else
    echo "  SKIP: kcat is not installed; the librdkafka arm did not run"
fi
for mod in kafka confluent_kafka; do
    if python3 -c "import $mod" 2>/dev/null; then
        tally_to_end < <(timeout 120 python3 -u - "$P" "$mod" 2>&1 <<'PY'
import sys, time
port, mod = int(sys.argv[1]), sys.argv[2]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
bootstrap = "127.0.0.1:%d" % port
if mod == "kafka":
    import kafka
    from kafka.admin import KafkaAdminClient, NewTopic
    print("  kafka-python", kafka.__version__)
    admin = KafkaAdminClient(bootstrap_servers=bootstrap)
    admin.create_topics([NewTopic("py", num_partitions=2, replication_factor=1)])
    check("kafka-python creates a topic", "py" in admin.list_topics())
    p = kafka.KafkaProducer(bootstrap_servers=bootstrap, acks="all")
    for i in range(20):
        p.send("py", key=str(i).encode(), value=("m%d" % i).encode())
    p.flush()
    c = kafka.KafkaConsumer("py", bootstrap_servers=bootstrap, group_id="pyg", auto_offset_reset="earliest",
                            consumer_timeout_ms=8000)
    got = sorted(m.value for m in c)
    check("kafka-python's group consumer reads all twenty", got == sorted(("m%d" % i).encode() for i in range(20)), got)
    c.commit()
    c.close()
else:
    import confluent_kafka as ck
    from confluent_kafka.admin import AdminClient, NewTopic
    print("  confluent-kafka", ck.version(), "librdkafka", ck.libversion())
    a = AdminClient({"bootstrap.servers": bootstrap})
    for f in a.create_topics([NewTopic("ck", num_partitions=3, replication_factor=1)]).values():
        f.result()
    check("confluent-kafka creates a topic", "ck" in a.list_topics(timeout=10).topics)
    p = ck.Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True, "compression.type": "none"})
    for i in range(30):
        p.produce("ck", key=str(i), value="c%d" % i)
    check("an idempotent librdkafka producer delivers everything", p.flush(15) == 0)
    c = ck.Consumer({"bootstrap.servers": bootstrap, "group.id": "ckg", "auto.offset.reset": "earliest"})
    c.subscribe(["ck"])
    got = []
    deadline = time.time() + 20
    while len(got) < 30 and time.time() < deadline:
        m = c.poll(0.5)
        if m is not None and not m.error():
            got.append(m.value())
    check("librdkafka's group consumer reads all thirty", sorted(got) == sorted(("c%d" % i).encode() for i in range(30)),
          len(got))
    c.close()
print("end")
PY
)
    else
        echo "  SKIP: python module $mod is not installed"
    fi
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
