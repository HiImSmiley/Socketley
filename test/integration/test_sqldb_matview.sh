#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Materialized views through psql and pg_dump as Postgres 18.7 answers them: made with and without data, read, kept
# stale until REFRESH (plain and CONCURRENTLY), indexed, refused as a target of changes, dropped with what depends on
# them, kept across a rename of what they read and across a restart, and dumped and restored.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * CREATE MATERIALIZED VIEW refused (0A000), or its tag not the row count CREATE TABLE AS reports
#   * WITH NO DATA filled anyway, or an unpopulated view read as empty instead of 55000 with Postgres' HINT
#   * relispopulated not following REFRESH and WITH NO DATA; pg_matviews missing
#   * a materialized view that follows its query on every read instead of holding the rows of its last REFRESH
#   * REFRESH that keeps the old rows, or loses its unique index's entries (an index scan finds nothing)
#   * CONCURRENTLY without a usable unique index, with WITH NO DATA, or on an unpopulated view accepted
#   * a duplicate under a unique index reported as an INSERT's 23505 rather than as REFRESH's index rebuild, and
#     CONCURRENTLY's duplicate rows not refused
#   * INSERT, DELETE, TRUNCATE or FOR SHARE on it accepted
#   * DROP of its table not refused while it depends on it, or CASCADE leaving it behind (or naming it twice)
#   * a rename of its table's column, of its table, or a move of a view it reads to another schema breaking it (or
#     a plain view)
#   * the populated flag or its rows lost by a restart (the catalog's row format 9)
#   * pg_dump of it that does not restore, or restores it unpopulated
#   * EXPLAIN of CREATE MATERIALIZED VIEW refused, or EXPLAIN without ANALYZE making the view
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] && [ -n "$(pg_tool pg_dump)" ] || { echo "  SKIP: psql and pg_dump (postgresql-NN) are required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_matview
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1971))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: materialized views ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres "${DB:-postgres}" "$@" | tr '\n' ' ' | sed 's/ $//'; }
# Each statement's command tag, as psql prints it without -q.
tag() { timeout 30 "$PSQL" -XAt "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | tail -1; }
# The error's first line and, when given, its DETAIL and HINT; a NOTICE's too.
err() { sql_psql "$P" postgres postgres "${DB:-postgres}" "$1" | grep -E '^(ERROR|DETAIL|HINT|NOTICE):' | tr '\n' ' ' | sed 's/ $//'; }

q "CREATE TABLE sales (id int PRIMARY KEY, region text NOT NULL, amt numeric NOT NULL)" \
  "INSERT INTO sales VALUES (1, 'x', 2), (2, 'x', 3), (3, 'y', 5), (4, 'y', 7), (5, 'z', 11)" >/dev/null

# ── made, read, refreshed ────────────────────────────────────────────────────
ok "$(tag "CREATE MATERIALIZED VIEW tot AS SELECT region, sum(amt) AS total FROM sales GROUP BY region")" "SELECT 3" \
   "CREATE MATERIALIZED VIEW answers the rows it put in, as SELECT 3"
ok "$(tag "CREATE MATERIALIZED VIEW nodata AS SELECT region, count(*) AS n FROM sales GROUP BY region WITH NO DATA")" \
   "CREATE MATERIALIZED VIEW" "WITH NO DATA answers CREATE MATERIALIZED VIEW"
ok "$(err "SELECT * FROM nodata")" \
   'ERROR:  materialized view "nodata" has not been populated HINT:  Use the REFRESH MATERIALIZED VIEW command.' \
   "an unpopulated materialized view is 55000 with Postgres' HINT, not empty"
ok "$(q "SELECT relname, relkind, relispopulated FROM pg_class WHERE relname IN ('tot', 'nodata') ORDER BY 1")" \
   "nodata|m|f tot|m|t" "pg_class: relkind m, relispopulated as each was made"
ok "$(q "EXPLAIN (COSTS OFF) SELECT * FROM nodata")" "Seq Scan on nodata" \
   "EXPLAIN of an unpopulated one plans it, as Postgres checks only when it runs"
ok "$(tag "REFRESH MATERIALIZED VIEW nodata")" "REFRESH MATERIALIZED VIEW" "REFRESH answers its tag"
ok "$(q "SELECT region || '=' || n FROM nodata ORDER BY 1" "SELECT relispopulated FROM pg_class WHERE relname = 'nodata'")" \
   "x=2 y=2 z=1 t" "REFRESH fills it and marks it populated"
q "CREATE UNIQUE INDEX tot_region ON tot (region)" "INSERT INTO sales VALUES (6, 'z', 13)" >/dev/null
ok "$(q "SELECT total FROM tot WHERE region = 'z'")" "11" "it holds the rows of its last REFRESH, not its query's now"
ok "$(tag "REFRESH MATERIALIZED VIEW CONCURRENTLY tot")" "REFRESH MATERIALIZED VIEW" \
   "CONCURRENTLY with a unique index over plain columns is taken"
ok "$(q "SET enable_seqscan = off" "SELECT total FROM tot WHERE region = 'z'" "SELECT string_agg(region || total, ',' ORDER BY region) FROM tot")" \
   "24 x5,y12,z24" "after REFRESH its unique index finds the new rows"
ok "$(q "SELECT schemaname, matviewname, hasindexes, ispopulated FROM pg_matviews ORDER BY 2")" \
   "public|nodata|f|t public|tot|t|t" "pg_matviews lists them with their indexes and state"
ok "$(q "SELECT pg_get_ruledef(oid) IS NOT NULL, rulename FROM pg_rewrite WHERE ev_class = 'tot'::regclass")" "t|_RETURN" \
   "pg_rewrite's _RETURN rule and pg_get_ruledef, which psql's \\d+ reads"

# ── CONCURRENTLY's conditions, the duplicates ───────────────────────────────
ok "$(err "REFRESH MATERIALIZED VIEW CONCURRENTLY nodata")" \
   'ERROR:  cannot refresh materialized view "public.nodata" concurrently HINT:  Create a unique index with no WHERE clause on one or more columns of the materialized view.' \
   "CONCURRENTLY without a unique index"
q "CREATE UNIQUE INDEX nodata_partial ON nodata (region) WHERE n > 0" "CREATE UNIQUE INDEX nodata_expr ON nodata ((n > 0))" >/dev/null
ok "$(err "REFRESH MATERIALIZED VIEW CONCURRENTLY nodata")" \
   'ERROR:  cannot refresh materialized view "public.nodata" concurrently HINT:  Create a unique index with no WHERE clause on one or more columns of the materialized view.' \
   "a partial or an expression index does not serve CONCURRENTLY"
ok "$(err "REFRESH MATERIALIZED VIEW CONCURRENTLY tot WITH NO DATA")" \
   "ERROR:  CONCURRENTLY and WITH NO DATA options cannot be used together" "CONCURRENTLY with WITH NO DATA"
q "CREATE MATERIALIZED VIEW empty AS SELECT 1 AS k WITH NO DATA" "CREATE UNIQUE INDEX ON empty (k)" >/dev/null
ok "$(err "REFRESH MATERIALIZED VIEW CONCURRENTLY empty")" \
   "ERROR:  CONCURRENTLY cannot be used when the materialized view is not populated" "CONCURRENTLY on an unpopulated one"
q "CREATE TABLE dup (a int, b int)" "INSERT INTO dup VALUES (1, 10)" "CREATE MATERIALIZED VIEW dupm AS SELECT * FROM dup" \
  "CREATE UNIQUE INDEX ON dupm (a)" "INSERT INTO dup VALUES (1, 10)" >/dev/null
ok "$(err "REFRESH MATERIALIZED VIEW dupm")" \
   'ERROR:  could not create unique index "dupm_a_idx" DETAIL:  Key (a)=(1) is duplicated.' \
   "a plain REFRESH refuses a duplicate as its index rebuild does"
ok "$(err "REFRESH MATERIALIZED VIEW CONCURRENTLY dupm")" \
   'ERROR:  new data for materialized view "dupm" contains duplicate rows without any null columns DETAIL:  Row: (1,10)' \
   "CONCURRENTLY refuses equal rows without a NULL"
ok "$(q "SELECT count(*) FROM dupm")" "1" "a refused REFRESH leaves the rows it had"
q "DROP MATERIALIZED VIEW dupm" >/dev/null

# ── what it refuses ──────────────────────────────────────────────────────────
ok "$(err "INSERT INTO tot VALUES ('q', 1)")" 'ERROR:  cannot change materialized view "tot"' "INSERT into it"
ok "$(err "DELETE FROM tot")" 'ERROR:  cannot change materialized view "tot"' "DELETE from it"
ok "$(err "TRUNCATE tot")" 'ERROR:  "tot" is not a table' "TRUNCATE of it"
ok "$(err "SELECT * FROM tot FOR SHARE")" 'ERROR:  cannot lock rows in materialized view "tot"' "FOR SHARE on it"
ok "$(err "REFRESH MATERIALIZED VIEW sales")" 'ERROR:  "sales" is not a materialized view' "REFRESH of a table"
ok "$(err "CREATE MATERIALIZED VIEW toomany (a, b, c) AS SELECT 1, 2")" "ERROR:  too many column names were specified" \
   "more column names than the query has"
ok "$(err "CREATE MATERIALIZED VIEW tot AS SELECT 1")" 'ERROR:  relation "tot" already exists' "a name taken"
ok "$(err "CREATE MATERIALIZED VIEW IF NOT EXISTS tot AS SELECT 1 / 0")" 'NOTICE:  relation "tot" already exists, skipping' \
   "IF NOT EXISTS skips before its query runs"
ok "$(err "CREATE TEMP TABLE tmp (a int); CREATE MATERIALIZED VIEW overtmp AS SELECT * FROM tmp")" \
   "ERROR:  materialized views must not use temporary tables or views" "one over a temporary table"
ok "$(err "CREATE MATERIALIZED VIEW zero AS SELECT 1 / 0 AS x WITH NO DATA; REFRESH MATERIALIZED VIEW zero")" \
   "ERROR:  division by zero" "WITH NO DATA does not run its query; REFRESH does"

# ── what depends on it, renames ──────────────────────────────────────────────
q "CREATE TABLE base (i int, j int)" "INSERT INTO base VALUES (1, 2)" "CREATE MATERIALIZED VIEW onbase AS SELECT i, j FROM base" >/dev/null
ok "$(err "DROP TABLE base")" \
   'ERROR:  cannot drop table base because other objects depend on it DETAIL:  materialized view onbase depends on table base HINT:  Use DROP ... CASCADE to drop the dependent objects too.' \
   "DROP TABLE refused while a materialized view reads it"
q "ALTER TABLE base RENAME COLUMN i TO x" "ALTER TABLE base RENAME TO base2" "UPDATE base2 SET j = 3" "REFRESH MATERIALIZED VIEW onbase" >/dev/null
ok "$(q "SELECT i, j FROM onbase")" "1|3" "REFRESH after a rename of its table and of the column it reads"
q "CREATE TABLE rv (a int)" "INSERT INTO rv VALUES (7)" "CREATE VIEW rvv AS SELECT a FROM rv" "ALTER TABLE rv RENAME COLUMN a TO b" \
  "ALTER TABLE rv RENAME TO rv2" >/dev/null
ok "$(q "SELECT a FROM rvv")" "7" "a plain view reads on after a rename of its table and its column"
q "CREATE SCHEMA other" "CREATE VIEW inner_v AS SELECT x * 10 AS t FROM base2" "CREATE MATERIALIZED VIEW over_v AS SELECT t FROM inner_v" \
  "ALTER VIEW inner_v SET SCHEMA other" "UPDATE base2 SET x = 2" "REFRESH MATERIALIZED VIEW over_v" >/dev/null
ok "$(q "SELECT t FROM over_v")" "20" "REFRESH after the view it reads moved to another schema"
ok "$(sql_psql "$P" postgres postgres postgres "DROP TABLE base2 CASCADE" | grep -E '^(NOTICE|DETAIL|drop cascades)' | tr '\n' ' ' | sed 's/ $//')" \
   'NOTICE:  drop cascades to 3 other objects DETAIL:  drop cascades to materialized view onbase drop cascades to view other.inner_v drop cascades to materialized view over_v' \
   "CASCADE names each dependent once"
ok "$(q "SELECT count(*) FROM pg_class WHERE relname IN ('onbase', 'over_v', 'inner_v')")" "0" "and takes them along"

# ── EXPLAIN ──────────────────────────────────────────────────────────────────
ok "$(q "EXPLAIN (COSTS OFF) CREATE MATERIALIZED VIEW ex AS SELECT region FROM sales WHERE amt > 4.5" "SELECT count(*) FROM pg_class WHERE relname = 'ex'")" \
   "Seq Scan on sales   Filter: (amt > 4.5) 0" "EXPLAIN plans its query and makes nothing"
ok "$(q "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) CREATE MATERIALIZED VIEW ex AS SELECT region FROM sales WHERE amt > 4.5" "SELECT count(*) FROM ex")" \
   "Seq Scan on sales (actual rows=4.00 loops=1)   Filter: (amt > 4.5)   Rows Removed by Filter: 2 4" \
   "EXPLAIN ANALYZE makes it and fills it under the plan it shows"

# ── a restart, pg_dump ───────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || { echo "  FAIL: the runtime does not answer after its restart"; exit 1; }
ok "$(q "SELECT string_agg(region || total, ',' ORDER BY region) FROM tot" "SELECT relispopulated FROM pg_class WHERE relname = 'empty'")" \
   "x5,y12,z24 f" "a restart keeps its rows and the unpopulated one unpopulated"
if why=$(pg_dump_unfit); [ -n "$why" ]; then
    echo "  SKIP: pg_dump of the materialized views and its restore: $why"
else
    DUMP=$(timeout 60 "$(pg_tool pg_dump)" "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>"$T/dump.err")
    ok "$(grep -c '^CREATE MATERIALIZED VIEW public.tot' <<<"$DUMP") $(grep -c '^REFRESH MATERIALIZED VIEW public.tot;' <<<"$DUMP") $(grep -c 'REFRESH MATERIALIZED VIEW public.empty' <<<"$DUMP")" \
       "1 1 0" "pg_dump writes it WITH NO DATA and a REFRESH for a populated one only"
    q "CREATE DATABASE restored" >/dev/null
    timeout 60 "$PSQL" -X -q -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$P user=postgres dbname=restored" <<<"$DUMP" >"$T/restore.out" 2>&1
    ok "$? $(DB=restored q "SELECT string_agg(region || total, ',' ORDER BY region) FROM tot" "SELECT matviewname || ispopulated FROM pg_matviews ORDER BY 1")" \
       "0 x5,y12,z24 emptyfalse extrue nodatatrue tottrue" "the dump restores each with its rows and its state"
    grep -m3 -B2 'ERROR' "$T/restore.out" | sed 's/^/    restore: /'
fi

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ $FAIL -eq 0 ]
