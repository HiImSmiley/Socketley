#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# GROUP BY ROLLUP, CUBE, GROUPING SETS and GROUPING() through psql, each value as Postgres 18.7 answers it: the
# totals of every set, the empty set's row over no rows, a set written twice, GROUP BY DISTINCT, sets multiplied,
# composite items, HAVING and window functions over the sets, the refusals, EXPLAIN, and a run past work_mem.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a key a set leaves out not NULL in its rows, or its rows not grouped apart from the full set's
#   * GROUPING()'s bits reversed, or 0 where the set leaves the argument out
#   * CUBE missing a combination; ROLLUP's order of prefixes wrong (its subtotals not along the first item)
#   * the empty set's row missing where no rows come, or one row for two empty sets
#   * a set written twice folded into one group, or GROUP BY DISTINCT keeping both
#   * GROUP BY a, ROLLUP (b) not multiplying, (a, b) in ROLLUP taken as two items, GROUP BY (a, b) as a row
#   * an aggregate's argument read NULLed by the set (sum(amt) of the total row), count(DISTINCT) over the sets
#   * HAVING and a window function not seeing GROUPING() or the subtotal rows
#   * GROUPING in WHERE, of an ungrouped column, or an ungrouped column under ROLLUP taken instead of 42803
#   * the spilled pass of a hash aggregate past work_mem losing or doubling a set's groups
#   * an aggregate or GROUPING of an outer level's columns computed per row of the subquery instead of per outer group
#   * CREATE VIEW v (a, b) leaving its columns under the query's names
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_grouping
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2291))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: grouping sets ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres postgres "$@" | tr '\n' ' ' | sed 's/ $//'; }
s() { timeout 120 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
err() { timeout 60 "$PSQL" -X "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | grep -E '^ERROR:' | sed 's/ $//'; }

s >/dev/null <<'EOF'
CREATE TABLE s (region text, city text, y int, amt numeric(10,2));
INSERT INTO s VALUES ('n','a',2024,10),('n','a',2025,20),('n','b',2024,5),('s','c',2024,7),('s','c',2025,NULL),(NULL,'d',2025,3);
EOF

# ── the three forms ──────────────────────────────────────────────────────────
ok "$(q "SELECT region, city, sum(amt), count(*), grouping(region, city) g FROM s GROUP BY ROLLUP (region, city) ORDER BY region NULLS LAST, city NULLS LAST, g")" \
   "n|a|30.00|2|0 n|b|5.00|1|0 n||35.00|3|1 s|c|7.00|2|0 s||7.00|2|1 |d|3.00|1|0 ||3.00|1|1 ||45.00|6|3" \
   "ROLLUP: subtotals per region, the total, GROUPING's two bits"
ok "$(q "SELECT region, y, sum(amt), grouping(y) FROM s GROUP BY CUBE (region, y) ORDER BY 1 NULLS LAST, 2 NULLS LAST, 4, 3")" \
   "n|2024|15.00|0 n|2025|20.00|0 n||35.00|1 s|2024|7.00|0 s|2025||0 s||7.00|1 |2024|22.00|0 |2025|3.00|0 |2025|23.00|0 ||3.00|1 ||45.00|1" \
   "CUBE: every combination, a NULL key kept apart from a left-out one"
ok "$(q "SELECT region, city, count(*) FROM s GROUP BY GROUPING SETS ((region), (city), ()) ORDER BY 1 NULLS LAST, 2 NULLS LAST")" \
   "n||3 s||2 |a|2 |b|1 |c|2 |d|1 ||6 ||1" "GROUPING SETS: each set's groups, the empty set's total"

# ── the empty set, sets twice, DISTINCT ──────────────────────────────────────
ok "$(q "SELECT count(*), sum(amt) FROM s WHERE false GROUP BY ROLLUP (region)")" "0|" \
   "ROLLUP over no rows: the empty set's row alone"
ok "$(q "SELECT count(*) FROM s WHERE false GROUP BY GROUPING SETS ((), ())")" "0 0" "two empty sets: two rows"
ok "$(q "SELECT region, count(*) FROM s GROUP BY GROUPING SETS (region, region) ORDER BY 1 NULLS LAST")" \
   "n|3 n|3 s|2 s|2 |1 |1" "a set written twice: its groups twice"
ok "$(q "SELECT region, count(*) FROM s GROUP BY DISTINCT GROUPING SETS (region, region) ORDER BY 1 NULLS LAST")" \
   "n|3 s|2 |1" "GROUP BY DISTINCT: once"

# ── items multiplied, composites, rows ───────────────────────────────────────
ok "$(q "SELECT region, y, count(*) FROM s GROUP BY region, ROLLUP (y) ORDER BY 1 NULLS LAST, 2 NULLS LAST")" \
   "n|2024|2 n|2025|1 n||3 s|2024|1 s|2025|1 s||2 |2025|1 ||1" "GROUP BY a, ROLLUP (b): a in every set"
ok "$(q "SELECT region, city, y, count(*) FROM s GROUP BY ROLLUP ((region, city), y) ORDER BY 1 NULLS LAST, 2 NULLS LAST, 3 NULLS LAST")" \
   "n|a|2024|1 n|a|2025|1 n|a||2 n|b|2024|1 n|b||1 s|c|2024|1 s|c|2025|1 s|c||2 |d|2025|1 |d||1 |||6" \
   "ROLLUP ((a, b), c): (a, b) one item"
ok "$(q "SELECT region, count(*) FROM s GROUP BY (region, city) ORDER BY 1 NULLS LAST, 2")" "n|1 n|2 s|2 |1" \
   "GROUP BY (a, b): two keys, as Postgres flattens it"
ok "$(q "SELECT count(*) FROM s GROUP BY ()")" "6" "GROUP BY (): one group"
ok "$(q "SELECT y, count(*) FROM s GROUP BY CUBE (1) ORDER BY 1 NULLS LAST")" "2024|3 2025|3 |6" "CUBE of an ordinal"

# ── GROUPING, HAVING, windows, DISTINCT aggregates ───────────────────────────
ok "$(q "SELECT region, grouping(region), count(*) FROM s GROUP BY region ORDER BY 1 NULLS LAST")" "n|0|3 s|0|2 |0|1" \
   "GROUPING under a plain GROUP BY: 0"
ok "$(q "SELECT region, sum(amt) FROM s GROUP BY ROLLUP (region) HAVING grouping(region) = 1 OR sum(amt) > 20 ORDER BY 1 NULLS LAST")" \
   "n|35.00 |45.00" "HAVING reads GROUPING and the subtotals"
ok "$(q "SELECT CASE WHEN grouping(region) = 1 THEN 'all' ELSE region END r, count(*) FROM s GROUP BY ROLLUP (region) ORDER BY 1")" \
   "all|6 n|3 s|2 |1" "GROUPING inside an expression"
ok "$(q "SELECT region, count(*), rank() OVER (ORDER BY count(*) DESC) FROM s GROUP BY ROLLUP (region) ORDER BY 1 NULLS LAST")" \
   "n|3|2 s|2|3 |6|1 |1|4" "a window over the sets' rows"
ok "$(q "SELECT region, count(DISTINCT city) FROM s GROUP BY ROLLUP (region) ORDER BY 1 NULLS LAST, 2")" "n|2 s|1 |1 |4" \
   "count(DISTINCT) per set"

ok "$(q "SELECT region, count(*) FROM s GROUP BY ROLLUP (region) ORDER BY grouping(region), 1 NULLS LAST")" "n|3 s|2 |1 |6" \
   "ORDER BY GROUPING"
s >/dev/null <<'EOF'
CREATE VIEW v AS SELECT region, count(*) c, grouping(region) g FROM s GROUP BY ROLLUP (region);
EOF
ok "$(q "SELECT * FROM v ORDER BY 1 NULLS LAST, 3")" "n|3|0 s|2|0 |1|0 |6|1" "a view keeps its ROLLUP"

# ── an outer level's aggregates and GROUPING, a view's column names ─────────
ok "$(q "SELECT (SELECT sum(x)) FROM (VALUES (1), (2)) t(x)")" "3" "sum of an outer column: the outer level's aggregate"
ok "$(q "SELECT x, (SELECT sum(t.x + y) FROM (VALUES (10), (20)) u(y)) FROM (VALUES (1), (2)) t(x) GROUP BY x ORDER BY x")" \
   "1|32 2|34" "an aggregate of both levels: the inner one's"
ok "$(q "SELECT a, (SELECT sum(a) FROM (VALUES (1)) u(z)) s FROM (VALUES (1), (2), (2)) t(a) GROUP BY a ORDER BY 1")" \
   "1|1 2|4" "an outer aggregate per outer group"
ok "$(q "SELECT (SELECT count(*) FROM (VALUES (1), (2), (3)) u(y) WHERE y > min(t.x)) FROM (VALUES (1), (2)) t(x)")" "2" \
   "an outer aggregate in a subquery's WHERE"
ok "$(q "SELECT a, (SELECT grouping(a)) FROM (VALUES (1), (2)) t(a) GROUP BY ROLLUP (a) ORDER BY 1 NULLS LAST")" "1|0 2|0 |1" \
   "GROUPING of the outer level in a subquery"
s >/dev/null <<'EOF'
CREATE VIEW vc (p, q) AS VALUES (1, 2);
CREATE VIEW vc2 (p) AS SELECT 1 AS x, 2 AS y;
EOF
ok "$(q "SELECT p, q FROM vc")" "1|2" "CREATE VIEW (p, q) names VALUES' columns"
ok "$(q "SELECT p, y FROM vc2")" "1|2" "a view's column list names the first columns, the query the rest"

# ── refusals ─────────────────────────────────────────────────────────────────
ok "$(err "SELECT 1 FROM s WHERE grouping(region) = 0")" "ERROR:  grouping operations are not allowed in WHERE" \
   "GROUPING in WHERE: 42803"
ok "$(err "SELECT grouping(city) FROM s GROUP BY region")" \
   "ERROR:  arguments to GROUPING must be grouping expressions of the associated query level" "GROUPING of an ungrouped column"
ok "$(err "SELECT region, city FROM s GROUP BY ROLLUP (region)")" \
   "ERROR:  column \"s.city\" must appear in the GROUP BY clause or be used in an aggregate function" \
   "an ungrouped column under ROLLUP"

ok "$(err "SELECT sum(grouping(region)) FROM s GROUP BY ROLLUP (region)")" \
   "ERROR:  aggregate function calls cannot be nested" "GROUPING inside an aggregate"

ok "$(err "SELECT * FROM (VALUES (1), (2)) v(x), LATERAL (SELECT sum(v.x) FROM generate_series(1, 2) g) s")" \
   "ERROR:  aggregate functions are not allowed in FROM clause of their own query level" "an outer aggregate in FROM"
ok "$(err "SELECT 1 FROM (VALUES (1)) t(x) WHERE (SELECT sum(x)) > 0")" \
   "ERROR:  aggregate functions are not allowed in WHERE" "an outer aggregate in the outer WHERE"
ok "$(q "SELECT g AS a1, g AS a2 FROM generate_series(1, 3) g GROUP BY a1, ROLLUP (a2) ORDER BY 1, 2 NULLS LAST")" \
   "1|1 1| 2|2 2| 3|3 3|" "two targets of one column, one rolled up: only its rows NULL"

# ── EXPLAIN, past work_mem ───────────────────────────────────────────────────
ok "$(q "EXPLAIN (COSTS OFF) SELECT region, count(*) FROM s GROUP BY ROLLUP (region)")" \
   "MixedAggregate   Hash Key: region   Group Key: ()   ->  Seq Scan on s" "EXPLAIN names the sets as Postgres"
ok "$(printf "SET work_mem = '64kB';\nSELECT count(*), sum(c), count(*) FILTER (WHERE g IS NULL) FROM (SELECT g %% 20000 AS g, count(*) c FROM generate_series(1, 60000) g GROUP BY CUBE (g %% 20000)) x;\n" | s)" \
   "20001|120000|1" "CUBE past work_mem: the spilled groups once each"
ok "$(printf "SET work_mem = '64kB';\nSELECT count(*), sum(c) FROM (SELECT a, b, count(*) c FROM (SELECT g %% 300 a, g %% 7 b FROM generate_series(1, 30000) g) t GROUP BY GROUPING SETS ((a, b), (a), (b), ())) x;\n" | s)" \
   "2408|120000" "four sets past work_mem"

# ── a guessed count of groups does not send the rows to disk ───────────────────
# The planner guesses a tenth of the rows for an expression key and multiplies by the sets: ROLLUP (k % 10, k) over
# 200,000 rows of 1,000 k is "600,000 groups" and fits one table.  With the spill directory made a file, only a run that
# spills fails; GROUP BY g (200,000 groups ANALYZE counted) shows it would.
printf "CREATE TABLE gk AS SELECT g, g %% 1000 AS k FROM generate_series(1, 200000) g;\nANALYZE gk;\n" | s >/dev/null
if [ -d "$T/db/tmp" ]; then
    rm -rf "$T/db/tmp" && touch "$T/db/tmp"
    ok "$(printf "SET work_mem = '64kB';\nSELECT count(*), sum(c) FROM (SELECT k %% 10, k, count(*) c FROM gk GROUP BY ROLLUP (k %% 10, k)) x;\n" | s)" \
       "1011|600000" "ROLLUP of expression keys on a guessed count: one table, nothing spilled"
    ok "$(printf "SET work_mem = '64kB';\nSELECT count(*), sum(c) FROM (SELECT k %% 10, k %% 7, count(*) c FROM gk GROUP BY CUBE (k %% 10, k %% 7)) x;\n" | s)" \
       "88|800000" "CUBE of expression keys on a guessed count: nothing spilled"
    out=$(printf "SET work_mem = '64kB';\nSELECT count(*) FROM (SELECT g, count(*) FROM gk GROUP BY g) x;\n" | s 2>&1)
    case "$out" in *ERROR*) out=refused;; esac
    ok "$out" "refused" "200,000 counted groups past work_mem do spill (the check above can see a spill)"
    rm -f "$T/db/tmp" && mkdir "$T/db/tmp"
else
    ok "no $T/db/tmp" "$T/db/tmp" "the runtime's spill directory"
fi

echo
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
