#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a stream topic written from a sql runtime's changes (source=sql://<runtime>/<database>[/<tables>],
# plan sqldb_P61 db_changes) beside Debezium 3.7's Postgres connector over Postgres 18 doing the same writes: each
# record read with kcat must be the one Debezium writes -- key, before, after, op, the schemas Kafka Connect's
# JsonConverter carries, the source block's fields -- and Kafka Connect's sink through Debezium's
# ExtractNewRecordState must read our topic as it reads Debezium's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a snapshot (op r) missing or doubled, a change missing, doubled or out of commit order
#   * a key change written as an update instead of the old key's delete, its tombstone and the new key's create
#   * an update's before where REPLICA IDENTITY DEFAULT has none, a delete's before that is not the key with nulls
#   * a delete without its tombstone, a keyless table's records with a key
#   * a value not as the connector writes it: numeric as Decimal's two's complement bytes (and VariableScaleDecimal
#     without a scale), timestamp and time as epoch micros or millis by precision, timestamptz as UTC text, date as
#     days, interval as MicroDuration, bytea as base64, jsonb as its text, arrays of their element's form
#   * a Key, Value or Envelope schema that differs from the connector's, a column's optional wrong for NOT NULL
#   * a truncate missing or with a key
#   * REPLICA IDENTITY FULL not kept, or a FULL table's update or delete without its whole old row
#   * a table filter that lets another table's changes through
#   * a restart of the stream that writes changes again or misses the ones made while it was stopped
#   * a sql:// source refused, or a malformed one taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
# Before daemon_isolate gives the test a HOME of its own.
DEBEZIUM_PG_DIR="${DEBEZIUM_PG_DIR:-$HOME/socketley-perf/sql/debezium-3.7.1-pg}"
KAFKA_HOME="${KAFKA_HOME:-$HOME/kafka_2.13-4.4.0}"
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_stream
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2061)); PS=$((SL_PORT_BASE+2062)); PGP=$((SL_PORT_BASE+2063)); CP=$((SL_PORT_BASE+2064))
PY=${SQL_PYTHON:-python3}
cpid=""
trap '[ -n "$cpid" ] && kill $cpid 2>/dev/null; pg_stop; daemon_stop' EXIT
export PATH="$COMPAT:$PATH"

echo "=== Integration: a stream topic from a sql runtime's changes, as Debezium's Postgres connector writes them ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
command -v kcat >/dev/null 2>&1 || { echo "  SKIP: kcat is required"; exit 0; }
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
"$BIN" create sql db -p "$PS" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
"$BIN" create stream ev -p "$P" --anonymous --dir "$T/ev" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create stream: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$PS" || { echo "  FATAL: sql does not answer"; exit 2; }
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
for _ in $(seq 1 50); do [ "$(sql_psql "$PS" app app-pw postgres 'CREATE DATABASE shop')" = "" ] && break; sleep 0.2; done

# The tables and the row the snapshot finds, the same on both sides.
DDL=$(cat <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, name text NOT NULL DEFAULT '', n numeric(10,2), v numeric, n0 numeric(5,0),
  b bool, f8 float8, f4 real, i2 smallint, i8 bigint, ts timestamp, ts3 timestamp(3), tz timestamptz, d date, tm time,
  tm3 time(3), j jsonb, js json, u uuid, by bytea, arr int[], tarr text[], vc varchar(20), iv interval, ch char(3),
  od int DEFAULT 7, req text NOT NULL, dn numeric(6,2) DEFAULT 1.5, dt timestamptz DEFAULT now(),
  dvc varchar(5) DEFAULT 'x'::character varying, db bool NOT NULL DEFAULT false);
CREATE TABLE k2 (a int, b text, x text, PRIMARY KEY (a, b));
CREATE TABLE nokey (x int, y text);
ALTER TABLE nokey REPLICA IDENTITY FULL;
CREATE TABLE fu (id int PRIMARY KEY, v text);
ALTER TABLE fu REPLICA IDENTITY FULL;
INSERT INTO t VALUES (1, 'snap', 1.50, 2.125, 12345, true, 1.5, 2.5, 3, 4, '2026-01-02 03:04:05.123456',
  '2026-01-02 03:04:05.5', '2026-01-02 03:04:05.25+02', '1969-12-31', '03:04:05.000007', '23:59:59.999',
  '{"b": [1, 2.5, "x"], "a": {"c": null}}', '{"z": 1}', 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', '\x01ff', '{1,NULL,3}',
  '{"a b","é"}', 'vc', '1 year 2 mons -3 days 04:05:06.5', 'ab', NULL, 'r1');
SQL
)
DML=$(cat <<'SQL'
INSERT INTO t (id, name, n, v, req) VALUES (2, 'two', -3.00, -0.000123, 'r2');
UPDATE t SET name = 'TWO', n = 99999999.99, by = '\x' WHERE id = 2;
UPDATE t SET id = 3 WHERE id = 2;
DELETE FROM t WHERE id = 3;
INSERT INTO k2 VALUES (1, 'x', 'y');
UPDATE k2 SET x = 'z';
DELETE FROM k2;
INSERT INTO nokey VALUES (1, 'a');
UPDATE nokey SET y = 'b';
DELETE FROM nokey;
INSERT INTO fu VALUES (1, 'a');
UPDATE fu SET v = 'b';
DELETE FROM fu;
BEGIN; INSERT INTO t (id, name, req) VALUES (4, 'four', 'r4'); INSERT INTO k2 VALUES (2, 'q', NULL); COMMIT;
TRUNCATE t;
SQL
)
sql_psql "$PS" app app-pw shop "$DDL" >/dev/null || bad "the tables are made on the sql runtime" "$(sql_psql "$PS" app app-pw shop "$DDL" 2>&1 | tail -2)"

[ "$(sql_psql "$PS" app app-pw shop "SELECT relname || relreplident FROM pg_class WHERE relname IN ('fu', 'k2') ORDER BY 1")" = "fuf
k2d" ] && ok || bad "pg_class.relreplident says FULL for fu, DEFAULT for k2" ""

# ─── a source that is no sql database is refused ──────────────────────────────
for src in 'sql://db' 'sql://db/shop/a.b.c' 'sql:///shop' 'sql://db/shop/,x'; do
    out=$("$BIN" ev topic create bad.sql --config "source=$src" 2>&1)
    [ $? -ne 0 ] && ok || bad "source=$src is refused" "$out"
done

# ─── our topics: one per table with Connect's schemas, one of every table without ─
for tb in t k2 nokey fu; do
    out=$("$BIN" ev topic create "sq.$tb" --config "source=sql://db/shop/public.$tb" --config source.schemas=true \
        --config source.name=pgp 2>&1) && ok || bad "a topic of public.$tb is made" "$out"
done
out=$("$BIN" ev topic create sq.all --config "source=sql://db/shop" 2>&1) && ok || bad "a topic of every table is made" "$out; $(tail -3 "$SOCKETLEY_DLOG")"

# ─── Debezium's Postgres connector over Postgres 18, beside it ───────────────
DBZ=0
if [ -x "$KAFKA_HOME/bin/connect-standalone.sh" ] && command -v java >/dev/null 2>&1 \
   && ls "$DEBEZIUM_PG_DIR"/debezium-connector-postgres-*.jar >/dev/null 2>&1 && pg_start "$PGP"; then
    pg_sql "ALTER SYSTEM SET wal_level = logical" >/dev/null
    pg_stop; "$(pg_bin)/postgres" -D "$T/pg" >>"$T/pg.log" 2>&1 & PG_PID=$!
    for _ in $(seq 1 100); do "$(pg_bin)/pg_isready" -q -h "$PG_SOCK" -p "$PGP" && break; sleep 0.1; done
    pg_sql "CREATE DATABASE shop" >/dev/null && pg_sql "$DDL" shop >/dev/null && DBZ=1
fi
if [ "$DBZ" = 1 ]; then
    for tb in t k2 nokey fu; do "$BIN" ev topic create "pgp.public.$tb" >/dev/null 2>&1; done
    mkdir -p "$T/plugins/dbz" "$T/plugins/file"
    cp "$DEBEZIUM_PG_DIR"/*.jar "$T/plugins/dbz/"; cp "$KAFKA_HOME"/libs/connect-file-*.jar "$T/plugins/file/"
    cat > "$T/worker.properties" <<CONF
bootstrap.servers=127.0.0.1:$P
key.converter=org.apache.kafka.connect.json.JsonConverter
value.converter=org.apache.kafka.connect.json.JsonConverter
key.converter.schemas.enable=true
value.converter.schemas.enable=true
offset.storage.file.filename=$T/connect.offsets
listeners=http://127.0.0.1:$CP
plugin.path=$T/plugins
CONF
    cat > "$T/source.properties" <<CONF
name=pg
connector.class=io.debezium.connector.postgresql.PostgresConnector
tasks.max=1
database.hostname=127.0.0.1
database.port=$PGP
database.user=postgres
database.password=postgres
database.dbname=shop
topic.prefix=pgp
plugin.name=pgoutput
slot.name=dbz
publication.autocreate.mode=all_tables
snapshot.mode=initial
skipped.operations=none
CONF
    # Our topic of k2 through the SMT Debezium's consumers use: the rows themselves, unwrapped from the envelope.
    cat > "$T/sink.properties" <<CONF
name=unwrapped
connector.class=org.apache.kafka.connect.file.FileStreamSinkConnector
tasks.max=1
topics=sq.k2
file=$T/sink.out
consumer.override.auto.offset.reset=earliest
transforms=unwrap
transforms.unwrap.type=io.debezium.transforms.ExtractNewRecordState
CONF
    KAFKA_LOG4J_OPTS="-Dlog4j2.configurationFile=$KAFKA_HOME/config/connect-log4j2.yaml" LOG_DIR="$T/connect-logs" \
        timeout 300 "$KAFKA_HOME/bin/connect-standalone.sh" "$T/worker.properties" "$T/source.properties" \
        "$T/sink.properties" > "$T/connect.log" 2>&1 &
    cpid=$!
    for _ in $(seq 1 240); do grep -qi 'snapshot completed' "$T/connect.log" && break; sleep 0.5; done
    grep -qi 'snapshot completed' "$T/connect.log" || { DBZ=0; echo "  NOTE: Debezium's snapshot never completed"; }
fi

# Our side's snapshot is read before the writes, so the r records are the row as it was.
for tp in sq.t sq.k2 sq.nokey sq.fu sq.all; do
    for _ in $(seq 1 100); do
        grep -q 'source state: following' <<<"$("$BIN" ev topic show "$tp" 2>&1)" && break; sleep 0.1
    done
done
for _ in $(seq 1 100); do
    [ "$(timeout 5 kcat -b "127.0.0.1:$P" -t sq.t -C -o beginning -e -q 2>/dev/null | grep -c .)" -ge 1 ] && break; sleep 0.2
done
sql_psql "$PS" app app-pw shop "$DML" >/dev/null || bad "the writes run on the sql runtime" ""
[ "$DBZ" = 1 ] && { pg_sql "$DML" shop >/dev/null || bad "the writes run on Postgres" ""; }

# t: r, c, u, d + tombstone, c, d + tombstone, c, t; k2: c, u, d + tombstone, c; nokey: c, u, d + tombstone.
declare -A WANT=([t]=10 [k2]=5 [nokey]=4 [fu]=4)
dump() {  # dump <topic> <count>: the records as kcat's JSON envelope, waited for until there are <count>
    local n=0
    for _ in $(seq 1 150); do
        timeout 10 kcat -b "127.0.0.1:$P" -t "$1" -C -o beginning -e -q -J > "$T/$1.json" 2>/dev/null
        n=$(grep -c . "$T/$1.json"); [ "$n" -ge "$2" ] && break; sleep 0.2
    done
}
for tb in t k2 nokey fu; do
    dump "sq.$tb" "${WANT[$tb]}"
    [ "$DBZ" = 1 ] && dump "pgp.public.$tb" "${WANT[$tb]}"
done
dump sq.all 23

( "$PY" - "$T" "$DBZ" <<'PY'
import json, sys, os
T, dbz = sys.argv[1], sys.argv[2] == "1"
PASS = FAIL = 0
def check(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print("  PASS: " + name)
    else:
        FAIL += 1; print("  FAIL [%s]:\n    got  %s\n    want %s" % (name, str(got)[:3000], str(want)[:3000]))

def records(topic):
    out = []
    p = os.path.join(T, topic + ".json")
    for line in open(p) if os.path.exists(p) else []:
        r = json.loads(line)
        k = json.loads(r["key"]) if r.get("key") else None
        v = json.loads(r["payload"]) if r.get("payload") else None
        out.append((k, v))
    return out

def shape(recs, schemas=True):
    # (op, key, before, after) per record, a tombstone as ("tomb", key).
    out = []
    for k, v in recs:
        kp = (k["payload"] if schemas else k) if k is not None else None
        if v is None:
            out.append(("tomb", kp)); continue
        p = v["payload"] if schemas else v
        out.append((p["op"], kp, p["before"], p["after"]))
    return out

ours = {tb: records("sq." + tb) for tb in ("t", "k2", "nokey", "fu")}
want_ops = {"t": ["r", "c", "u", "d", "tomb", "c", "d", "tomb", "c", "t"], "k2": ["c", "u", "d", "tomb", "c"],
            "nokey": ["c", "u", "d", "tomb"], "fu": ["c", "u", "d", "tomb"]}
for tb, recs in ours.items():
    check("public.%s: the ops in commit order, a moved key as d, tombstone, c" % tb, [s[0] for s in shape(recs)], want_ops[tb])
    check("public.%s: only its own table's records" % tb,
          sorted({v["payload"]["source"]["table"] for k, v in recs if v}), [tb])

t = shape(ours["t"])
if len(t) >= 4:
    check("an update's before is null under REPLICA IDENTITY DEFAULT", t[2][2], None)
    # The key, and for the rest JsonConverter's default where a column has one, the connector's zero where it is NOT
    # NULL, null otherwise.
    check("a delete's before is the key, the columns' defaults and NOT NULL columns' zeros",
          {c: x for c, x in (t[3][2] or {}).items() if x is not None},
          {"id": 2, "name": "", "od": 7, "req": "", "dn": "AJY=", "dt": "1970-01-01T00:00:00.000000Z", "dvc": "x",
           "db": False})
nk = shape(ours["nokey"])
if len(nk) >= 4:
    check("a keyless table's records have no key, its tombstone neither", [s[1] for s in nk], [None, None, None, None])
    check("a keyless table's update has the whole old row", nk[1][2], {"x": 1, "y": "a"})
fu = shape(ours["fu"])
if len(fu) >= 3:
    check("REPLICA IDENTITY FULL: an update's and a delete's before are the whole old row", [fu[1][2], fu[2][2]],
          [{"id": 1, "v": "a"}, {"id": 1, "v": "b"}])

# The snapshot row's values, as the connector writes each type (Postgres 18 and Debezium 3.7.1 gave these).
if t:
    snap = {c: x for c, x in (t[0][3] or {}).items() if c != "dt"}
    check("the values of every type as Debezium writes them", snap, {
        "id": 1, "name": "snap", "n": "AJY=", "v": {"scale": 3, "value": "CE0="}, "n0": "MDk=", "b": True, "f8": 1.5,
        "f4": 2.5, "i2": 3, "i8": 4, "ts": 1767323045123456, "ts3": 1767323045500, "tz": "2026-01-02T01:04:05.250000Z",
        "d": -1, "tm": 11045000007, "tm3": 86399999, "j": "{\"a\": {\"c\": null}, \"b\": [1, 2.5, \"x\"]}",
        "js": "{\"z\":1}", "u": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", "by": "Af8=", "arr": [1, None, 3],
        "tarr": ["a b", "é"], "vc": "vc", "iv": 36572706500000, "ch": "ab ", "od": 7, "req": "r1", "dn": "AJY=",
        "dvc": "x", "db": False})
    check("a negative numeric of a fixed scale", (t[1][3] or {}).get("n"), "/tQ=")
    check("a negative numeric of any scale", (t[1][3] or {}).get("v"), {"scale": 6, "value": "hQ=="})
    check("a numeric at its precision's top", (t[2][3] or {}).get("n") if len(t) > 2 else None, "AlQL4/8=")

if dbz:
    theirs = {tb: records("pgp.public." + tb) for tb in ("t", "k2", "nokey", "fu")}
    for tb in ("t", "k2", "nokey", "fu"):
        a, b = shape(ours[tb]), shape(theirs[tb])
        # A json column's spacing: Postgres keeps json's text as written, the change line carries its value.
        def norm(rows):
            # And now() of each server's own clock.
            return [tuple({c: (json.loads(x) if c == "js" and x is not None else
                               "now" if c == "dt" and x and not x.startswith("1970") else x) for c, x in f.items()}
                          if isinstance(f, dict) else f for f in r) for r in rows]
        check("public.%s: every record as Debezium's (key, before, after, op)" % tb, norm(a), norm(b))
        ka = next((k["schema"] for k, v in ours[tb] if k), None)
        kb = next((k["schema"] for k, v in theirs[tb] if k), None)
        check("public.%s: the key's schema is Debezium's" % tb, ka, kb)
        va = next((v["schema"] for k, v in ours[tb] if v), None)
        vb = next((v["schema"] for k, v in theirs[tb] if v), None)
        check("public.%s: the envelope's schema is Debezium's" % tb, va, vb)
        sa = [{f: v["payload"]["source"][f] for f in ("connector", "name", "db", "schema", "table")} | {"snapshot": v["payload"]["source"]["snapshot"] != "false"} for k, v in ours[tb] if v]
        sb = [{f: v["payload"]["source"][f] for f in ("connector", "name", "db", "schema", "table")} | {"snapshot": v["payload"]["source"]["snapshot"] != "false"} for k, v in theirs[tb] if v]
        check("public.%s: the source blocks say what Debezium's say" % tb, sa, sb)
        check("public.%s: the envelope has Debezium's fields" % tb,
              sorted({tuple(sorted(v["payload"])) for k, v in ours[tb] if v}), sorted({tuple(sorted(v["payload"])) for k, v in theirs[tb] if v}))
        check("public.%s: the source block has Debezium's fields" % tb,
              sorted({tuple(sorted(v["payload"]["source"])) for k, v in ours[tb] if v}),
              sorted({tuple(sorted(v["payload"]["source"])) for k, v in theirs[tb] if v}))
else:
    print("  SKIP: no Debezium arm (KAFKA_HOME's connect-standalone.sh, java, DEBEZIUM_PG_DIR's jars, Postgres)")

allr = records("sq.all")
ops = [("tomb" if v is None else v["op"], None if v is None else v["source"]["table"]) for k, v in allr]
check("a topic of every table has each table's records in commit order",
      ops, [("r", "t"), ("c", "t"), ("u", "t"), ("d", "t"), ("tomb", None), ("c", "t"), ("d", "t"), ("tomb", None),
            ("c", "k2"), ("u", "k2"), ("d", "k2"), ("tomb", None), ("c", "nokey"), ("u", "nokey"), ("d", "nokey"),
            ("tomb", None), ("c", "fu"), ("u", "fu"), ("d", "fu"), ("tomb", None), ("c", "t"), ("c", "k2"), ("t", "t")])
check("without Connect's schemas the key is the bare key", allr[0][0] if allr else None, {"id": 1})
print("PY %d %d" % (PASS, FAIL))
PY
) > "$T/py.out" 2>&1; cat "$T/py.out" | grep -v '^PY '
read -r _ pp pf < <(grep '^PY ' "$T/py.out" || echo "PY 0 1")
PASS=$((PASS+pp)); FAIL=$((FAIL+pf))

# ─── the sink through ExtractNewRecordState reads our records as rows ────────
if [ "$DBZ" = 1 ]; then
    for _ in $(seq 1 120); do [ "$(grep -c . "$T/sink.out" 2>/dev/null)" -ge 3 ] && break; sleep 0.5; done
    sink=$(cat "$T/sink.out" 2>/dev/null)
    # Struct{a=1,b=x,x=y}, Struct{a=1,b=x,x=z}, then the delete's (dropped by the SMT) and Struct{a=2,b=q}.
    grep -q 'Struct{a=1,b=x,x=y}' <<<"$sink" && grep -q 'Struct{a=1,b=x,x=z}' <<<"$sink" && grep -q 'Struct{a=2,b=q}' <<<"$sink" \
        && ok || bad "Kafka Connect's sink through ExtractNewRecordState writes k2's rows" "$(head -c 600 <<<"$sink") $(grep -E 'ERROR' "$T/connect.log" | head -3)"
fi

# ─── a restart of the stream goes on from where it stood ─────────────────────
"$BIN" stop ev >/dev/null 2>&1
sql_psql "$PS" app app-pw shop "INSERT INTO k2 VALUES (9, 'restart', 'w')" >/dev/null
"$BIN" start ev >/dev/null 2>&1
for _ in $(seq 1 100); do
    timeout 10 kcat -b "127.0.0.1:$P" -t sq.all -C -o beginning -e -q -J > "$T/after.json" 2>/dev/null
    [ "$(grep -c . "$T/after.json")" -ge 24 ] && break; sleep 0.2
done
sleep 1
timeout 10 kcat -b "127.0.0.1:$P" -t sq.all -C -o beginning -e -q -J > "$T/after.json" 2>/dev/null
got=$("$PY" -c '
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(len(recs), sum(1 for r in recs if r.get("key") and "restart" in r["key"]))' "$T/after.json")
[ "$got" = "24 1" ] && ok || bad "after a restart the change made while stopped comes once, and nothing again" "records, restart: $got"
grep -q 'source state: following db/shop' <<<"$("$BIN" ev topic show sq.all 2>&1)" && ok \
    || bad "topic show says the source follows db/shop" "$("$BIN" ev topic show sq.all 2>&1 | grep -i source)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
