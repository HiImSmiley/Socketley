#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# VACUUM FULL as Postgres 18.7 answers it: after most rows of a table are deleted, VACUUM FULL of the database rebuilds
# every table (one with a primary key, one without, a materialized view, LZ4 rows, a b-tree, an expression and a GIN
# index) and the page file shrinks to about what is left; every value, index answer and constraint stays as Postgres
# gives it, also after a restart; VACUUM FULL of one table waits for a reader's lock; the refusals and warnings are
# Postgres' own; a database without holes does not grow by it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * VACUUM FULL ignored (the file as long as before), or the tail not cut after the rebuild
#   * a row lost or changed by the copy (its key or its bytes), a packed row copied without its flag
#   * an index left pointing at the old tree, or not filled again (an index scan answering nothing)
#   * a unique index not checking after the rebuild, a sequence or row id set back
#   * the shorter file not recorded in control (the restart refuses it or reads past it)
#   * the old trees' pages kept while a reader holds its lock (no wait), or VACUUM in a transaction block
#   * a table at the file's start rebuilt past its end and left there (the file grows by VACUUM FULL)
#   * the moved small trees not shown to the other shards, which then read the cut pages ("files are damaged")
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_vacuum_full
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2301))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: VACUUM FULL ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" r1 r1 || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
s() { timeout 300 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=${1:-postgres}" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
# The bytes of the database's page file on the disk.
pages_file() { local f; f=$(ls -d "$T"/db/db/*/ | while read -r d; do [ -f "$d/control" ] && echo "$d"; done | head -1)
               stat -c %s "$f/data" 2>/dev/null || echo 0; }

s >/dev/null <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, k int, body text, doc jsonb);
CREATE INDEX t_k ON t (k);
CREATE UNIQUE INDEX t_body ON t (md5(body));
CREATE INDEX t_doc ON t USING gin (doc);
INSERT INTO t SELECT g, g % 97, repeat('row ' || g || ' ', 30 + g % 400), jsonb_build_object('g', g, 'tag', 'x' || (g % 13)) FROM generate_series(1, 20000) g;
CREATE TABLE h (a int, b text);
INSERT INTO h SELECT g, md5(g::text) FROM generate_series(1, 30000) g;
CREATE TABLE s (id serial PRIMARY KEY, v text);
INSERT INTO s (v) SELECT 'v' || g FROM generate_series(1, 100) g;
CREATE MATERIALIZED VIEW mv AS SELECT k, count(*) c FROM t GROUP BY k;
CREATE VIEW v AS SELECT id FROM t;
DELETE FROM t WHERE id % 10 <> 0;
DELETE FROM h WHERE a % 7 <> 0;
CHECKPOINT;
SQL
before=$(q "SELECT pg_database_size('postgres')")
file_before=$(pages_file)
ok "$(q "VACUUM FULL")" "" "VACUUM FULL of the database"
after=$(q "SELECT pg_database_size('postgres')")
file_after=$(pages_file)
echo "  info: pg_database_size $before -> $after, page file $file_before -> $file_after"
ok "$([ "$file_before" -gt 20000000 ] && [ "$file_after" -lt $((file_before / 3)) ] && echo shrunk)" "shrunk" \
   "the page file under a third of its length (Postgres 25 MB -> 8.6 MB)"
ok "$([ "$after" -lt $((before / 2)) ] && echo smaller)" "smaller" "pg_database_size follows the file"

check() {
    ok "$(q "SELECT count(*), sum(k), md5(string_agg(md5(body), '' ORDER BY id)), md5(string_agg(doc::text, '' ORDER BY id)) FROM t")" \
       "2000|95997|1e266bae70e287a015ee6413458ba0fa|b9c3e5cb5e8c0e2824ce07ab2627f505" "the table's rows $1"
    ok "$(q "SELECT count(*), md5(string_agg(a || b, ',' ORDER BY a)) FROM h")" \
       "4285|ccca8b85002e11278e83607c13643d59" "a table without a primary key $1"
    ok "$(q "SET enable_seqscan = off" "SELECT count(*), md5(string_agg(id::text, ',' ORDER BY id)) FROM t WHERE k = 30")" \
       "21|7c35e44f5456363decb2ccd2760398d7" "the b-tree index $1"
    ok "$(q "SET enable_seqscan = off" "SELECT count(*), sum(id) FROM t WHERE doc @> '{\"tag\": \"x5\"}'")" \
       "154|1542310" "the GIN index $1"
    ok "$(q "SET enable_seqscan = off" "SELECT id FROM t WHERE md5(body) = md5(repeat('row 4440 ', 30 + 4440 % 400))")" \
       "4440" "the expression index $1"
    ok "$(q "SELECT md5(string_agg(k || ':' || c, ',' ORDER BY k)) FROM mv")" "2ba2c20a3b76a28536a5e3f6370179d4" \
       "the materialized view $1"
}
check "after VACUUM FULL"
ok "$(q "INSERT INTO s (v) VALUES ('after') RETURNING id")" "101" "the sequence goes on"
ok "$(q "INSERT INTO t VALUES (10, 1, 'x', '{}')")" \
   'ERROR:  duplicate key value violates unique constraint "t_pkey" DETAIL:  Key (id)=(10) already exists.' "the primary key checks"
ok "$(q "INSERT INTO t VALUES (100001, 1, repeat('row 4440 ', 30 + 4440 % 400), '{}')")" \
   'ERROR:  duplicate key value violates unique constraint "t_body" DETAIL:  Key (md5(body))=(c1c9f575f37216b80d66a5b743b32305) already exists.' \
   "the unique expression index checks"

# ── after a restart: the shorter file as control records it ─────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
check "after a restart"
ok "$(q "INSERT INTO h SELECT g, 'new' FROM generate_series(1, 3) g" "SELECT count(*) FROM h" "DELETE FROM h WHERE b = 'new'")" "4288" \
   "rows written after the restart"

# ── refusals and warnings, as Postgres 18.7 words them ──────────────────────
ok "$(q "VACUUM FULL v")" 'WARNING:  skipping "v" --- cannot vacuum non-tables or special system tables' "a view is skipped"
ok "$(q "BEGIN" "VACUUM FULL t")" "ERROR:  VACUUM cannot run inside a transaction block" "not in a transaction block"
ok "$(q "VACUUM FULL nosuch")" 'ERROR:  relation "nosuch" does not exist' "a missing table"
ok "$(q "VACUUM FULL t (k)")" "ERROR:  ANALYZE option must be specified when a column list is provided" "a column list"
ok "$(q "VACUUM FULL ANALYZE t" "SELECT reltuples FROM pg_class WHERE relname = 't'")" "2000" "VACUUM FULL ANALYZE counts the rows"
ok "$(PGPASSWORD=r1 sql_psql "$P" r1 r1 postgres "VACUUM FULL t" 2>&1 | tr '\n' ' ' | sed 's/ $//')" \
   'WARNING:  permission denied to vacuum "t", skipping it' "another role's table is skipped"
ok "$(q "SELECT pg_database_size('nosuch')")" 'ERROR:  database "nosuch" does not exist' "pg_database_size of a missing database"
ok "$(q "SELECT pg_database_size(0::oid)")" 'ERROR:  database with OID 0 does not exist' "pg_database_size of a missing oid"

# ── one table while a reader holds it: VACUUM FULL waits for its lock ───────
( timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" \
    -c "BEGIN" -c "SELECT count(*) FROM t" -c "SELECT pg_sleep(3)" -c "COMMIT" >/dev/null 2>&1 ) &
reader=$!
sleep 1
t0=$(date +%s%N)
ok "$(q "VACUUM FULL t")" "" "VACUUM FULL of one table"
waited=$(( ($(date +%s%N) - t0) / 1000000 ))
wait "$reader"
ok "$([ "$waited" -ge 1500 ] && echo waited)" "waited" "it waits for the reader's lock (${waited} ms)"
check "after VACUUM FULL t"

# ── a database without holes: the rebuild lands in place, the file does not grow ──
s >/dev/null <<'SQL'
CREATE DATABASE dense;
SQL
s dense >/dev/null <<'SQL'
CREATE TABLE a (id int PRIMARY KEY, pad text);
INSERT INTO a SELECT g, repeat('p', 200) FROM generate_series(1, 60000) g;
CREATE TABLE b (id int PRIMARY KEY);
INSERT INTO b SELECT generate_series(1, 1000);
CHECKPOINT;
SQL
d_before=$(sql_psql "$P" postgres postgres dense "SELECT pg_database_size('dense')")
ok "$(sql_psql "$P" postgres postgres dense "VACUUM FULL" "SELECT count(*), sum(id) FROM a" 2>&1 | tr '\n' ' ' | sed 's/ $//')" \
   "60000|1800030000" "VACUUM FULL of a database without holes"
d_after=$(sql_psql "$P" postgres postgres dense "SELECT pg_database_size('dense')")
echo "  info: dense pg_database_size $d_before -> $d_after"
ok "$([ "$d_after" -le $((d_before * 11 / 10)) ] && echo kept)" "kept" "the file does not grow by VACUUM FULL"

# ── with shards: the other shards read the moved trees, never the cut pages they left ──
"$BIN" create sql dbs -p "$((P + 1))" --users "$T/users" --dir "$T/dbs" --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime with shards did not start"; exit 1; }
sql_ready "$((P + 1))" || { echo "  FAIL: the runtime with shards does not answer"; exit 1; }
wrong=0; first=
for i in 1 2 3 4; do
    sql_psql "$((P + 1))" postgres postgres postgres "CREATE DATABASE v$i" >/dev/null 2>&1
    timeout 300 "$PSQL" -XAtq "host=127.0.0.1 port=$((P + 1)) user=postgres dbname=v$i" >/dev/null 2>&1 <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, k int, body text, doc jsonb);
CREATE INDEX t_doc ON t USING gin (doc);
INSERT INTO t SELECT g, g % 97, repeat('row ' || g || ' ', 30 + g % 400), jsonb_build_object('g', g) FROM generate_series(1, 20000) g;
CREATE TABLE h (a int, b text);
INSERT INTO h SELECT g, md5(g::text) FROM generate_series(1, 30000) g;
CREATE TABLE s (id serial PRIMARY KEY, v text);
INSERT INTO s (v) SELECT 'v' || g FROM generate_series(1, 100) g;
CREATE MATERIALIZED VIEW mv AS SELECT k, count(*) c FROM t GROUP BY k;
DELETE FROM t WHERE id % 10 <> 0;
DELETE FROM h WHERE a % 7 <> 0;
VACUUM FULL;
SQL
    # Each new connection lands on a shard of its own choosing: twelve reach the owner and its mirrors.
    for _ in $(seq 12); do
        got=$(timeout 60 "$PSQL" -XAt "host=127.0.0.1 port=$((P + 1)) user=postgres dbname=v$i" -c "SELECT count(*) FROM h" \
              -c "SELECT count(*) FROM s" -c "SELECT count(*) FROM t" -c "SELECT sum(c) FROM mv" 2>&1 | tr '\n' ' ')
        [ "$got" = "4285 100 2000 20000 " ] || { wrong=$((wrong + 1)); first=${first:-$got}; }
    done
done
ok "$wrong${first:+: $first}" "0" "after VACUUM FULL with 4 shards, 48 new connections read every table (4 databases)"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
