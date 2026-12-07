#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# REINDEX in each of its forms, its refusals and notices against Postgres' for the same statements; the indexes it
# builds again answer as before on every shard, and reindexdb, Postgres' own client for it, runs through.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * REINDEX refused as a syntax error, or any form of it (INDEX, TABLE, SCHEMA, DATABASE, SYSTEM, CONCURRENTLY,
#     its options) answered otherwise than Postgres does: an error, its SQLSTATE, a notice, a missing refusal inside
#     a transaction block
#   * an index built again that misses rows, keeps the deleted ones, or no longer refuses a duplicate key
#   * a REINDEX rolled back that leaves the indexes in its new trees, or without them
#   * an index left as it was: its pages after a DELETE of two thirds of the rows not packed again
#   * a shard that reads an index's old tree after REINDEX freed it, or its new one before it was shown
#   * reindexdb (-d, -t, -i, -S, --concurrently, -j 2) failing on a catalog query it makes or on its REINDEX
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PGB="$(pg_bin)"

daemon_isolate sqldb_reindex
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1995))
PGP=$((SL_PORT_BASE + 1996))
P4=$((SL_PORT_BASE + 1997))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: REINDEX, its answers against Postgres, its indexes on every shard ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql db4 -p "$P4" --users "$T/users" --dir "$T/db4" --fsync never --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime with 4 shards did not start"; exit 1; }
sql_ready "$P" && sql_ready "$P4" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable PGTZ=UTC
run() {   # run <port> [db]: the script on stdin, every error and notice in its output, without positions of psql's own
    timeout 300 "$PGB/psql" -X -q "host=127.0.0.1 port=$1 user=postgres dbname=${2:-postgres}" -f - 2>&1
}
q() {     # q <port> <sql>
    timeout 60 "$PGB/psql" -XAtq "host=127.0.0.1 port=$1 user=postgres dbname=postgres" -c "$2" 2>&1
}

SCHEMA=$(cat <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, a int, b text);
CREATE INDEX t_a ON t (a);
CREATE UNIQUE INDEX t_b ON t (b);
INSERT INTO t SELECT g, g % 100, 'b' || g FROM generate_series(1, 30000) g;
DELETE FROM t WHERE id % 3 <> 0;
CREATE TABLE n (x int);
CREATE SCHEMA s2;
CREATE TABLE s2.w (id int PRIMARY KEY, v int);
CREATE INDEX w_v ON s2.w (v);
INSERT INTO s2.w SELECT g, g FROM generate_series(1, 300) g;
CREATE VIEW vw AS SELECT * FROM t;
CREATE SEQUENCE sq;
CREATE MATERIALIZED VIEW mv AS SELECT a, count(*) c FROM t GROUP BY a;
CREATE INDEX mv_a ON mv (a);
CREATE TABLE pt (id int, k int) PARTITION BY RANGE (id);
CREATE TABLE pt1 PARTITION OF pt FOR VALUES FROM (0) TO (1000);
CREATE TABLE pt2 PARTITION OF pt FOR VALUES FROM (1000) TO (2000);
CREATE INDEX pt_k ON pt (k);
INSERT INTO pt SELECT g, g % 10 FROM generate_series(0, 1999) g;
SQL
)
out=$(run "$P" <<<"$SCHEMA"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" <<<"$SCHEMA"); [ -z "$out" ] || echo "    postgres: $out" | head -3

size() { q "$1" "SELECT pg_relation_size('t_a')"; }
before=$(size "$P")

STMTS=$(cat <<'SQL'
REINDEX INDEX t_a;
REINDEX TABLE t;
REINDEX TABLE CONCURRENTLY t;
REINDEX (CONCURRENTLY) INDEX t_b;
REINDEX (VERBOSE false, CONCURRENTLY false) TABLE s2.w;
REINDEX (TABLESPACE pg_default) TABLE t;
REINDEX (TABLESPACE nowhere) TABLE t;
REINDEX (BOGUS) TABLE t;
REINDEX (CONCURRENTLY maybe) TABLE t;
REINDEX INDEX t_pkey;
REINDEX TABLE n;
REINDEX TABLE CONCURRENTLY n;
REINDEX INDEX nosuch;
REINDEX TABLE nosuch;
REINDEX TABLE nosch.t;
REINDEX INDEX t;
REINDEX TABLE t_a;
REINDEX TABLE vw;
REINDEX TABLE sq;
REINDEX TABLE mv;
REINDEX INDEX mv_a;
REINDEX TABLE pt;
REINDEX INDEX pt_k;
REINDEX SCHEMA s2;
REINDEX SCHEMA nosuch;
REINDEX DATABASE;
REINDEX DATABASE postgres;
REINDEX DATABASE other;
REINDEX SYSTEM;
REINDEX SYSTEM CONCURRENTLY;
REINDEX DATABASE CONCURRENTLY;
REINDEX;
BEGIN;
REINDEX TABLE t;
REINDEX INDEX t_a;
COMMIT;
BEGIN;
REINDEX TABLE CONCURRENTLY t;
ROLLBACK;
BEGIN;
REINDEX SCHEMA s2;
ROLLBACK;
BEGIN;
REINDEX DATABASE;
ROLLBACK;
BEGIN;
REINDEX SYSTEM;
ROLLBACK;
BEGIN;
REINDEX TABLE pt;
ROLLBACK;
BEGIN;
REINDEX INDEX pt_k;
ROLLBACK;
BEGIN;
REINDEX TABLE t;
INSERT INTO t VALUES (100000, 1, 'new');
ROLLBACK;
SET enable_seqscan = off;
SELECT 'r1', count(*), sum(id) FROM t WHERE a = 42;
SELECT 'r2', id FROM t WHERE b = 'b999';
SELECT 'r3', count(*) FROM t WHERE b = 'b1000';
SELECT 'r4', count(*) FROM t WHERE b = 'new';
SELECT 'r5', count(*) FROM pt WHERE k = 3;
SELECT 'r6', count(*) FROM s2.w WHERE v < 50;
SELECT 'r7', a, c FROM mv WHERE a = 7;
INSERT INTO t VALUES (3, 0, 'x');
INSERT INTO t VALUES (99999, 0, 'b3');
RESET enable_seqscan;
SQL
)
ours=$(run "$P" <<<"$STMTS")
theirs=$(run "$PGP" <<<"$STMTS")
d=$(diff <(echo "$theirs") <(echo "$ours"))
ok "$d" "" "every form of REINDEX answers as Postgres' does (errors, notices, refusals in a block, the reads after)"
[ -n "$d" ] && echo "$d" | head -40
ok "$(echo "$ours" | grep -c 'ERROR')" "$(echo "$theirs" | grep -c 'ERROR')" "as many refusals as Postgres"
ok "$(echo "$ours" | grep -E '^ r[1-7] ' | tr -s ' ' | tr '\n' '/')" \
   " r1 | 100 | 1489200/ r2 | 999/ r3 | 0/ r4 | 0/ r5 | 200/ r6 | 49/ r7 | 7 | 100/" \
   "the rebuilt indexes find every row, none deleted, none of the rolled back insert"

# The index of 30000 entries holds 10000 after the DELETE: built again, it takes a third of its pages.
after=$(size "$P")
echo "    t_a: $before bytes before, $after after REINDEX"
ok "$( [ -n "$before" ] && [ -n "$after" ] && [ "$after" -gt 0 ] && [ $((after * 2)) -lt "$before" ] && echo packed || echo "$before -> $after")" \
   packed "REINDEX builds the index again: its pages packed after the DELETE"

# reindexdb: its catalog queries and the statements it sends, one database, a table, an index, a schema, in parallel;
# what it prints (a notice per table without indexes) as against Postgres, in any order.
rdb() { local port=$1; shift; timeout 120 "$PGB/reindexdb" -h 127.0.0.1 -p "$port" -U postgres "$@" 2>&1 | sort; }
for args in "-d postgres" "-d postgres -t t -i s2.w_v" "-d postgres -S s2 --concurrently" "-d postgres -j 2" \
            "-d postgres -j 2 --concurrently"; do
    # shellcheck disable=SC2086
    ok "$(rdb "$P" $args)" "$(rdb "$PGP" $args)" "reindexdb $args"
done
ok "$(q "$P" "SET enable_seqscan = off; SELECT count(*), sum(id) FROM t WHERE a = 42")" "100|1489200" \
   "after reindexdb the index answers as before"

# Four shards: sessions opened before REINDEX on each read it after, and new ones read the new trees.
SETUP4=$(cat <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, a int, b text);
CREATE INDEX t_a ON t (a);
CREATE UNIQUE INDEX t_b ON t (b);
INSERT INTO t SELECT g, g % 100, 'b' || g FROM generate_series(1, 30000) g;
DELETE FROM t WHERE id % 3 <> 0;
SQL
)
out=$(run "$P4" <<<"$SETUP4"); [ -z "$out" ] || echo "    db4: $out" | head -3
CHECK=(-c "SET enable_seqscan = off" -c "SELECT count(*), sum(id) FROM t WHERE a = 42"
       -c "SELECT id FROM t WHERE b = 'b999'" -c "SELECT count(*) FROM t WHERE b = 'b1000'")
want="100|1489200 999 0 "
wrong=0; first=""
for stmt in "REINDEX INDEX t_a" "REINDEX TABLE t" "REINDEX DATABASE" "REINDEX TABLE CONCURRENTLY t"; do
    pids=""
    for j in 1 2 3 4; do
        ( timeout 60 "$PGB/psql" -XAtq "host=127.0.0.1 port=$P4 user=postgres dbname=postgres" "${CHECK[@]}" \
            -c "SELECT pg_sleep(2)" "${CHECK[@]}" 2>&1 | tr '\n' ' ' > "$T/b$j.out" ) &
        pids="$pids $!"
    done
    sleep 0.7
    e=$(q "$P4" "$stmt")
    [ -z "$e" ] || { wrong=$((wrong + 1)); first=${first:-"$stmt: $e"}; }
    for j in $(seq 12); do
        o=$(timeout 60 "$PGB/psql" -XAtq "host=127.0.0.1 port=$P4 user=postgres dbname=postgres" "${CHECK[@]}" 2>&1 | tr '\n' ' ')
        [ "$o" = "$want" ] || { wrong=$((wrong + 1)); first=${first:-"$stmt, new: $o"}; }
    done
    wait $pids
    for j in 1 2 3 4; do
        o=$(cat "$T/b$j.out")
        [ "$o" = "$want $want" ] || { wrong=$((wrong + 1)); first=${first:-"$stmt, open before: $o"}; }
    done
done
ok "$wrong${first:+: $first}" "0" "with 4 shards, 64 sessions (16 open before each REINDEX) read every index right"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
