#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A topic written from a db's changes (CDC): its settings name the db, a collection and a key, and shard 0 follows the
# db's /_replicate, writing each change as Debezium's envelope -- a snapshot (op r) of what was there, then c, u and
# d, a tombstone after a delete -- and goes on from the db's change number after a restart.
#
# What each part would catch:
#   * a change of another collection written, or one of this collection missed
#   * an op that is not Debezium's (r for a snapshot, c for a first version, u after it, d for a delete), a key not
#     {"id": ...}, a delete without its tombstone
#   * a restart that writes the changes again, or misses the ones made while the stream was stopped
#   * a topic restarted after its snapshot and before a change of its own, which reads the db's history again
#   * a snapshot that never ends where the db has nothing to copy, so every change after it reads as op r
#   * a source setting Kafka does not know refused, a wrong one taken
#   * kcat, kafka-python and confluent-kafka unable to read the envelopes
#   * a db of this daemon named (db://<runtime>/<collection>) not followed over the request channel, lost when it
#     restarts on another port, or a missing one not said so in `topic show`
#   * a page of changes that ends inside a write of several documents, which loses the rest of the write
#   * a follower whose place does not move past another collection's changes, so each call reads them again
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
# Before daemon_isolate gives the test a HOME of its own.
DEBEZIUM_DIR="${DEBEZIUM_DIR:-$HOME/socketley-perf/stream/compet/debezium-3.7.1}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
. "$HERE/lib_stream.sh"

echo "=== Integration: a topic written from a db's changes, as Debezium writes them ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamcdc
# The dbs here are this machine's: an http(s) source is dialled only at a public address, unless a test says where.
export SOCKETLEY_STREAM_CDC_CONNECT=127.0.0.1
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1830))
PD=$((SL_PORT_BASE + 1838))
PE=$((SL_PORT_BASE + 1839))
PD2=$((SL_PORT_BASE + 1837))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'orders private\nnotes private\n' > "$T/schema"
printf 'backend dbbackendsecret0123456789\n' > "$T/keys"
printf 'dbbackendsecret0123456789\n' > "$T/dbkey"
chmod 600 "$T/keys" "$T/dbkey"
"$BIN" create db shop -p "$PD" --schema "$T/schema" --keys "$T/keys" -s >/dev/null 2>&1 || bad "a db is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create db empty -p "$PE" --schema "$T/schema" --keys "$T/keys" -s >/dev/null 2>&1 || bad "an empty db is made" ""
"$BIN" create stream ev -p "$P" --shards 2 --anonymous --dir "$T/d" -s >/dev/null 2>&1 || bad "a stream of two shards is made" ""
for q in "$P" "$PD" "$PE"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done

db() { curl -s -o /dev/null -w '%{http_code}' -X "$1" -H 'Authorization: Bearer dbbackendsecret0123456789' \
           -H 'Content-Type: application/json' ${3:+--data "$3"} "http://127.0.0.1:${DBPORT:-$PD}$2"; }
read_all() {
    timeout 120 python3 - "$P" "$HERE" "$1" "${2:-orders.cdc}" 2>&1 <<'PY'
import json, sys, time
port, want, topic = int(sys.argv[1]), int(sys.argv[3]), sys.argv[4]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(port)
brokers, _ = k.metadata(c, None, 1)
port_of = {b[0]: b[2] for b in brokers}
deadline = time.time() + 30
recs = []
while time.time() < deadline:
    _, topics = k.metadata(c, [topic], 1)
    recs = []
    for p, _, leader in topics.get(topic, (3, []))[1]:
        _, part = k.fetch(k.Conn(port_of[leader]), topic, p, 0)
        recs += [(p, x[0], x[1], x[2]) for b in k.read_batches(part[4]) for x in b[2]]
    if len(recs) >= want:
        break
    time.sleep(0.5)
print(json.dumps([[p, o, (key or b"").decode(), None if v is None else json.loads(v)] for p, o, key, v in recs]))
PY
}
# What is there before the topic follows the db comes as its snapshot.
[ "$(db PUT /c/orders/o1 '{"total":10}')" = 201 ] && ok || bad "a first order is written to the db" ""
db PUT /c/orders/o2 '{"total":20}' >/dev/null
db PUT /c/notes/n1 '{"text":"not an order"}' >/dev/null

out=$("$BIN" ev topic create orders.cdc --partitions 3 --config source=ftp://shop 2>&1)
grep -q 'http:// or https://' <<<"$out" && ok || bad "a source that is no address and no db is refused" "$out"
"$BIN" ev topic create orders.cdc --partitions 3 --config "source=http://127.0.0.1:$PD" --config source.collection=orders \
    --config "source.key=$T/dbkey" >/dev/null 2>&1 && ok || bad "a topic following the db's orders is made" ""
# The snapshot is in before the changes after it are made, so each is in one or the other.
got=$(read_all 2)
python3 -c 'import json, sys; sys.exit(0 if len(json.loads(sys.argv[1])) == 2 else 1)' "$got" && ok \
    || bad "the topic begins with a snapshot of the two orders there" "$got"
db PUT /c/orders/o3 '{"total":30}' >/dev/null
db PUT /c/orders/o1 '{"total":11}' >/dev/null
db DELETE /c/orders/o2 >/dev/null

got=$(read_all 6)
tally < <(python3 - "$got" <<'PY'
import json, sys
recs = json.loads(sys.argv[1])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]))
by_key = {}
for p, o, key, v in sorted(recs, key=lambda r: (r[0], r[1])):
    by_key.setdefault(key, []).append(v)
ops = {k: [None if v is None else v["op"] for v in vs] for k, vs in by_key.items()}
check("o1: its snapshot, then its update", ops.get('{"id":"o1"}') == ["r", "u"], ops)
check("o2: its snapshot, its delete and the tombstone after it", ops.get('{"id":"o2"}') == ["r", "d", None], ops)
check("o3: its creation", ops.get('{"id":"o3"}') == ["c"], ops)
check("nothing of another collection", all(json.loads(k)["id"].startswith("o") for k in by_key), list(by_key))
o1 = by_key.get('{"id":"o1"}', [None, None])[1] or {}
check("an envelope as Debezium's: after the document, before the version it replaced, source naming the db and collection",
      o1.get("after", {}).get("total") == 11 and (o1.get("before") or {}).get("total") == 10 and o1.get("source", {}).get("connector") == "socketley-db"
      and o1["source"].get("collection") == "orders" and o1["source"].get("snapshot") == "false" and isinstance(o1.get("ts_ms"), int), o1)
snap = by_key.get('{"id":"o1"}', [{}])[0] or {}
check("a snapshot's envelope says so", snap.get("source", {}).get("snapshot") == "true", snap)
check("and has no before", snap.get("before") is None, snap)
gone = (by_key.get('{"id":"o2"}', [None, None]) + [None])[1] or {}
check("a delete's envelope: before the document it removed, after null",
      (gone.get("before") or {}).get("total") == 20 and gone.get("after") is None, gone)
made = (by_key.get('{"id":"o3"}', [None]) or [None])[0] or {}
check("a first version has no before", made.get("before") is None, made)
PY
)

# The clients read the envelopes.
B="127.0.0.1:$P"
if command -v kcat >/dev/null 2>&1; then
    n=$(for p in 0 1 2; do timeout 20 kcat -b "$B" -t orders.cdc -C -p "$p" -o beginning -e -q -f '%k %s\n' 2>/dev/null; done | grep -c '"op"')
    [ "$n" = 5 ] && ok || bad "kcat reads the five envelopes (the tombstone has no value)" "$n"
else echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"; fi
for mod in kafka confluent_kafka; do
    python3 -c "import $mod" 2>/dev/null || { echo "  SKIP: python module $mod is not installed"; continue; }
    tally_to_end < <(timeout 60 python3 -u - "$mod" "$B" 2>&1 <<'PY'
import json, sys, time
mod, B = sys.argv[1], sys.argv[2]
ops = []
if mod == "kafka":
    import kafka
    c = kafka.KafkaConsumer("orders.cdc", bootstrap_servers=B, auto_offset_reset="earliest", consumer_timeout_ms=6000)
    ops = [None if m.value is None else json.loads(m.value)["op"] for m in c]
    c.close()
else:
    import confluent_kafka as ck
    c = ck.Consumer({"bootstrap.servers": B, "group.id": "cdc-ck", "auto.offset.reset": "earliest"})
    c.subscribe(["orders.cdc"])
    end = time.time() + 20
    while len(ops) < 6 and time.time() < end:
        m = c.poll(0.5)
        if m is not None and not m.error():
            ops.append(None if m.value() is None else json.loads(m.value())["op"])
    c.close()
print(("ok " if sorted(o or "-" for o in ops) == sorted(["r", "r", "c", "u", "d", "-"]) else "bad ")
      + mod + " reads the envelopes and the tombstone -- " + str(ops))
print("end")
PY
)
done

# A topic whose collection does not change after its snapshot: where it stands is the snapshot's end all the same.
"$BIN" ev topic create notes.cdc --config "source=http://127.0.0.1:$PD" --config source.collection=notes \
    --config "source.key=$T/dbkey" >/dev/null 2>&1 || bad "a topic following the db's notes is made" ""
got=$(read_all 1 notes.cdc)
python3 -c 'import json, sys; sys.exit(0 if len(json.loads(sys.argv[1])) == 1 else 1)' "$got" && ok \
    || bad "the notes topic begins with its snapshot" "$got"

# Stopped, then a change made meanwhile: it comes once, and nothing before it comes again.
"$BIN" stop ev >/dev/null 2>&1
db PUT /c/orders/o4 '{"total":40}' >/dev/null
"$BIN" start ev >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
got=$(read_all 7)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
keys = [r[2] for r in recs]
sys.exit(0 if len(recs) == 7 and keys.count("{\"id\":\"o4\"}") == 1 and keys.count("{\"id\":\"o1\"}") == 2 else 1)' "$got" && ok \
    || bad "after a restart the change made while stopped comes once, and nothing again" "$got"
db PUT /c/notes/n2 '{"text":"after the restart"}' >/dev/null
got=$(read_all 2 notes.cdc)
python3 -c '
import json, sys
recs = sorted(json.loads(sys.argv[1]), key=lambda r: (r[0], r[1]))
sys.exit(0 if [(r[2], r[3]["op"]) for r in recs if r[2] == "{\"id\":\"n1\"}"] == [("{\"id\":\"n1\"}", "r")]
         and len(recs) == 2 else 1)' "$got" && ok || bad "the notes topic reads no history again after its restart" "$got"
# A db with nothing to copy sends no end of its copy: its first document is a creation, not part of a snapshot.
"$BIN" ev topic create empty.cdc --config "source=http://127.0.0.1:$PE" --config source.collection=orders \
    --config "source.key=$T/dbkey" >/dev/null 2>&1 || bad "a topic following the empty db is made" ""
sleep 2
DBPORT=$PE db PUT /c/orders/e1 '{"total":1}' >/dev/null
got=$(read_all 1 empty.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
sys.exit(0 if [r[3]["op"] for r in recs] == ["c"] else 1)' "$got" && ok \
    || bad "the empty db's first document comes as op c" "$got"
stream_settled ev
c=$("$BIN" stats ev 2>/dev/null | awk -F: '$1 ~ /cdc_topics$/ {s += $2} END {print s + 0}')
[ "$c" = 3 ] && ok || bad "stats count the three topics followed" "$("$BIN" stats ev 2>&1 | grep cdc)"
# A db of this daemon by name: no address and no key, its collection in the source, asked over the request channel.
for bad in "db://shop" "db://shop/orders/o1"; do
    out=$("$BIN" ev topic create bad.cdc --config "source=$bad" 2>&1)
    grep -q 'db://<runtime>/<collection>' <<<"$out" && ok || bad "a source $bad is refused, naming the form" "$out"
done
"$BIN" ev topic create named.cdc --config source=db://shop/orders >/dev/null 2>&1 && ok || bad "a topic following db://shop/orders is made" ""
got=$(read_all 3 named.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
sys.exit(0 if sorted((r[2], r[3]["op"]) for r in recs if r[3]) == [("{\"id\":\"o1\"}", "r"), ("{\"id\":\"o3\"}", "r"), ("{\"id\":\"o4\"}", "r")] else 1)' "$got" \
    && ok || bad "the named db's orders come as its snapshot, o1, o3 and o4" "$got"
db PUT /c/orders/o5 '{"total":50}' >/dev/null
got=$(read_all 4 named.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
sys.exit(0 if [r[3]["op"] for r in recs if r[2] == "{\"id\":\"o5\"}"] == ["c"] and len(recs) == 4 else 1)' "$got" \
    && ok || bad "a change of the named db comes after its snapshot, once" "$got"
grep -q 'source state: following shop/orders' <<<"$("$BIN" ev topic show named.cdc 2>&1)" && ok \
    || bad "topic show says the named db is followed" "$("$BIN" ev topic show named.cdc 2>&1)"
# source.schemas: key and value as Kafka Connect's JsonConverter writes them with schemas.enable, so Debezium's
# ExtractNewRecordState unwraps them: the same snapshot, each {"schema","payload"}, the documents strings of JSON.
"$BIN" ev topic create named-s.cdc --config source=db://shop/orders --config source.schemas=true >/dev/null 2>&1 \
    && ok || bad "a topic following db://shop/orders with source.schemas is made" ""
got=$(read_all 4 named-s.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
good = len(recs) == 4
ids = []
for p, o, key, v in recs:
    k = json.loads(key)
    pay = v and v.get("payload") or {}
    after = pay.get("after")
    good = good and k.get("schema", {}).get("name") == "shop.orders.Key" and v["schema"]["name"] == "shop.orders.Envelope" \
        and pay.get("op") == "r" and isinstance(after, str) and isinstance(json.loads(after), dict) \
        and [f["field"] for f in v["schema"]["fields"]] == ["before", "after", "updateDescription", "source", "op", "ts_ms"] \
        and "updateDescription" in pay and pay["updateDescription"] is None
    # The id as JSON text, as Debezium MongoDB connector writes a key: "\"o1\"".
    ids.append(json.loads(k.get("payload", {}).get("id") or "null"))
sys.exit(0 if good and sorted(ids) == ["o1", "o3", "o4", "o5"] else 1)' "$got" \
    && ok || bad "with source.schemas the snapshot comes as schema and payload, the documents strings of JSON" "$got"
# source.name: the db's logical name (Debezium's topic.prefix) in the schemas' names and the envelope's source.name.
"$BIN" ev topic create named-n.cdc --config source=db://shop/orders --config source.schemas=true --config source.name=shop-prod \
    >/dev/null 2>&1 && ok || bad "a topic with source.name is made" ""
got=$(read_all 4 named-n.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
good = len(recs) == 4
for p, o, key, v in recs:
    pay = v and v.get("payload") or {}
    good = good and json.loads(key)["schema"]["name"] == "shop-prod.orders.Key" and v["schema"]["name"] == "shop-prod.orders.Envelope" \
        and pay.get("source", {}).get("name") == "shop-prod"
sys.exit(0 if good else 1)' "$got" \
    && ok || bad "source.name names the schemas and the envelope's source" "$got"
# The db stopped, moved to another port and started: its name is what the topic follows, so it goes on.
"$BIN" stop shop >/dev/null 2>&1
st=""; for _ in $(seq 1 50); do st=$("$BIN" ev topic show named.cdc 2>&1); grep -q 'no runtime called shop' <<<"$st" && break; sleep 0.2; done
grep -q 'source state: no runtime called shop' <<<"$st" && ok || bad "topic show says the stopped db is not there" "$st"
"$BIN" edit shop -p "$PD2" >/dev/null 2>&1 || bad "the db is moved to another port" ""
"$BIN" start shop >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PD2 " && break; sleep 0.1; done
DBPORT=$PD2 db PUT /c/orders/o6 '{"total":60}' >/dev/null
got=$(read_all 5 named.cdc)
python3 -c '
import json, sys
recs = json.loads(sys.argv[1])
keys = [r[2] for r in recs]
sys.exit(0 if len(recs) == 5 and keys.count("{\"id\":\"o6\"}") == 1 and keys.count("{\"id\":\"o1\"}") == 1 else 1)' "$got" \
    && ok || bad "after the db moved, its next change comes once and its snapshot not again" "$got"
# Writes of seven documents each, 90 of them: 630 changes, so every page of 500 meets a write it must not cut.
txs() { python3 - "$PD2" "$1" "$2" "$3" <<'PY'
import json, sys, urllib.request
port, coll, n, size = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
for t in range(n):
    ops = [{"op": "put", "c": coll, "id": "%s%d-%d" % (coll[0], t, j), "doc": {"t": t, "j": j}} for j in range(size)]
    rq = urllib.request.Request("http://127.0.0.1:%d/tx" % port, json.dumps({"ops": ops}).encode(), method="POST",
                                headers={"Authorization": "Bearer dbbackendsecret0123456789", "Content-Type": "application/json"})
    urllib.request.urlopen(rq).read()
PY
}
txs orders 90 7
got=$(read_all 635 named.cdc)
# On stdin: 635 records are more than one argument may hold.
python3 -c '
import json, sys, collections
recs = [r for r in json.loads(sys.stdin.read()) if r[3] and r[3]["after"] and "t" in r[3]["after"]]
by_seq = collections.defaultdict(set)
for r in recs:
    by_seq[r[3]["source"]["seq"]].add(json.loads(r[2])["id"])
whole = len(by_seq) == 90 and all(len(ids) == 7 and len({i.split("-")[0] for i in ids}) == 1 for ids in by_seq.values())
sys.exit(0 if len(recs) == 630 and whole else 1)' <<<"$got" && ok \
    || bad "every write of seven documents comes whole, across pages of 500" "$(python3 -c '
import json, sys, collections
recs = json.loads(sys.stdin.read())
w = [r for r in recs if r[3] and r[3]["after"] and "t" in r[3]["after"]]
sizes = collections.Counter(collections.Counter(r[3]["source"]["seq"] for r in w).values())
print(len(recs), "records,", len(w), "of the writes, writes by size", dict(sizes))' <<<"$got")"

# Thousands of another collection's changes around a few of the followed one: each is read once, not at every call.
DBPORT=$PD2 db PUT /c/orders/o7 '{"total":70}' >/dev/null
txs notes 30 100
got=$(read_all 636 named.cdc)
scanned() { "$BIN" stats shop 2>/dev/null | awk -F: '$1 == "cdc_scanned" {print $2 + 0}'; }
for _ in $(seq 1 50); do [ "$(scanned)" -ge 3000 ] 2>/dev/null && break; sleep 0.1; done
sleep 1; s0=$(scanned); sleep 2; s1=$(scanned)
[ "${s0:-0}" -ge 3000 ] && [ $((s1 - s0)) -lt 100 ] && ok \
    || bad "a quiet follower reads no change twice" "cdc_scanned $s0, two seconds later $s1"

# A name no runtime has: the topic says so, and the stream goes on.
"$BIN" ev topic create nobody.cdc --config source=db://nosuchdb/orders >/dev/null 2>&1 || bad "a topic naming a missing db is made" ""
st=""; for _ in $(seq 1 50); do st=$("$BIN" ev topic show nobody.cdc 2>&1); grep -q 'no runtime called nosuchdb' <<<"$st" && break; sleep 0.2; done
grep -q 'source state: no runtime called nosuchdb is running' <<<"$st" && ok || bad "topic show says no runtime has the name" "$st"

# ─── Kafka Connect with Debezium's SMT ──────────────────────────────────────
# Kafka 4.4's connect-standalone reads a topic of the same collection with Connect's schemas (source.schemas=true:
# JsonConverter's {"schema", "payload"}, the value schema <db>.<collection>.Envelope, as Debezium writes them by
# default) with a FileStreamSink and Debezium 3.7's SMT (DEBEZIUM_DIR;
# ~/socketley-perf/stream/compet/debezium-3.7.1/fetch.sh puts the jars there, checked against Maven Central): what it
# writes must be the documents themselves, unwrapped from the envelope. The documents are io.debezium.data.Json strings,
# as Debezium's MongoDB connector writes them, so its ExtractNewDocumentState unwraps them (debezium-connector-mongodb
# and the bson library it parses with, fetched by fetch.sh too); ExtractNewRecordState needs a Struct after.
KAFKA_HOME="${KAFKA_HOME:-$COMPAT/../kafka}"
if [ -x "$KAFKA_HOME/bin/connect-standalone.sh" ] && command -v java >/dev/null 2>&1 \
   && ls "$DEBEZIUM_DIR"/debezium-connect-plugins-*.jar >/dev/null 2>&1; then
    # The db answers on $PD2 since it was moved above.
    "$BIN" ev topic create orders_s.cdc --partitions 3 --config "source=http://127.0.0.1:$PD2" --config source.collection=orders \
        --config "source.key=$T/dbkey" --config source.schemas=true --config source.name=shop-prod >/dev/null 2>&1 && ok \
        || bad "a topic of the orders with Connect's schemas is made" ""
    # Its snapshot holds the orders as they are now (o1 11, o3 30, o4 40, o5 50, o6 60, o7 70); a change after it, o8.
    sleep 2; DBPORT=$PD2 db PUT /c/orders/o8 '{"total":80}' >/dev/null
    # Its schemas named by source.name, as Debezium's topic.prefix names them; the key's id the document id as JSON text.
    first=$(timeout 20 kcat -b "$B" -t orders_s.cdc -C -o beginning -e -q -c 1 -f '%k\n%s\n' 2>/dev/null)
    python3 -c '
import json, sys
k, v = (json.loads(x) for x in sys.argv[1].split("\n")[:2])
ok = k["schema"]["name"] == "shop-prod.orders.Key" and v["schema"]["name"] == "shop-prod.orders.Envelope" \
    and isinstance(json.loads(k["payload"]["id"]), str) and v["payload"]["source"]["name"] == "shop-prod"
sys.exit(0 if ok else 1)' "$first" && ok || bad "source.name names the schemas and the source, the key id JSON text" "$(head -c 400 <<<"$first")"
    mkdir -p "$T/plugins/file" && cp "$KAFKA_HOME"/libs/connect-file-*.jar "$T/plugins/file/"
    # One plugin of Debezium's jars together: a jar directly in plugin.path is a plugin of its own, its own class
    # loader, and the SMT's classes in the other jars (debezium-connector-common's) would not be found.
    mkdir -p "$T/plugins/debezium" && cp "$DEBEZIUM_DIR"/*.jar "$T/plugins/debezium/"
    cat > "$T/worker.properties" <<CONF
bootstrap.servers=127.0.0.1:$P
key.converter=org.apache.kafka.connect.json.JsonConverter
value.converter=org.apache.kafka.connect.json.JsonConverter
key.converter.schemas.enable=true
value.converter.schemas.enable=true
offset.storage.file.filename=$T/connect.offsets
listeners=http://127.0.0.1:$((SL_PORT_BASE + 1834))
plugin.path=$T/plugins
CONF
    cat > "$T/sink.properties" <<CONF
name=orders-unwrapped
connector.class=org.apache.kafka.connect.file.FileStreamSinkConnector
tasks.max=1
topics=orders_s.cdc
file=$T/sink.out
consumer.override.auto.offset.reset=earliest
transforms=unwrap
transforms.unwrap.type=io.debezium.connector.mongodb.transforms.ExtractNewDocumentState
CONF
    KAFKA_LOG4J_OPTS="-Dlog4j2.configurationFile=$KAFKA_HOME/config/connect-log4j2.yaml" LOG_DIR="$T/connect-logs" \
        timeout 150 "$KAFKA_HOME/bin/connect-standalone.sh" "$T/worker.properties" "$T/sink.properties" > "$T/connect.log" 2>&1 &
    cpid=$!
    # The collection holds the seven orders and the 630 documents of the writes above: waited for until the seven with
    # a total are out, whichever order the snapshot gives them in.
    for _ in $(seq 1 240); do [ "$(grep -c 'total' "$T/sink.out" 2>/dev/null)" -ge 7 ] && break; sleep 0.5; done
    sleep 2; kill "$cpid" 2>/dev/null; wait "$cpid" 2>/dev/null
    sink=$(cat "$T/sink.out" 2>/dev/null)
    tally < <(python3 - "$sink" "$(grep -E 'ERROR|Exception' "$T/connect.log" | head -5)" <<'PY'
import re, sys
lines = [l for l in sys.argv[1].splitlines() if l.strip()]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]))
# The document as the envelope's after held it: a Struct's toString (total=10) or, after being an io.debezium.data.Json
# string, the JSON itself ("total":10).
totals = sorted(int(m) for l in lines for m in re.findall(r'"?total"?[=:](\d+)', l))
check("Kafka Connect's sink, through Debezium's ExtractNewDocumentState, writes the orders' documents",
      totals == [11, 30, 40, 50, 60, 70, 80], (lines[:8], sys.argv[2]))
check("unwrapped: no envelope field left", lines and not any(re.search(r'\b(before|after|op|source)("?[=:])', l) for l in lines),
      lines[:4])
PY
)
else
    echo "  SKIP: no Kafka Connect arm (connect-standalone.sh of KAFKA_HOME, java, and Debezium's jars in $DEBEZIUM_DIR)"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
