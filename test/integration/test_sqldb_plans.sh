#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# The plans of the benchmark's queries (sqldb_P61 §13 db_plan, W4-W8) on their schemas at a small scale: each one's
# EXPLAIN (COSTS OFF) has the access path and join the load needs, and its rows are Postgres 18's on the same data.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * W5/W6: a point or range read on the primary key, or ORDER BY ... LIMIT over the secondary index, planned as a
#     scan of the whole table (a Seq Scan or a Sort where an Index Scan reads 20 rows)
#   * W7: the join on a column without an index planned as a nested loop over the outer table (a Hash Join is due),
#     the point join not reaching orders through the new index once there is one, and the join of every customer
#     probing that index 7,500 times where one hash of orders reads it once (the probe costed past its filter)
#   * W8: GROUP BY planned as a sort of 200,000 rows where a hash aggregate is due, ORDER BY ... LIMIT as a full sort
#   * a top-n that holds every row of its input (EXPLAIN ANALYZE's Sort Method not top-N heapsort, or megabytes), or
#     answers other rows or another order than Postgres at ties, NULLs, DESC, LIMIT 0/NULL/past the rows, OFFSET or $1
#   * W4: NewOrder's `i_id IN (...)`, `(s_w_id, s_i_id) IN ((..), ..) FOR UPDATE` and a driver's `= ANY ($1)` planned
#     as a scan of the whole table where one probe of the key per item is due (Postgres' ScalarArrayOp index scan);
#     a list's repeats or NULLs giving a row twice or a row for NULL, a reverse ORDER BY over it sorting again
#   * EXPLAIN without the Hash node Postgres shows over a hash join's inner side (tools draw the plan from it)
#   * any of them answering other rows than Postgres (the plan is wrong, not just slow)
#   * a condition on an index's expression (lower(email) = $1, v % 1000 BETWEEN ..) read by a scan of the whole table,
#     or the index read answering other rows than Postgres: a NULL, another case, a range, a join or a changed row
#   * an OR whose every branch an index or the primary key serves (id = 42 OR g1m = 777) read by a scan of the whole
#     table where Postgres' BitmapOr reads the branches' ranges, or a row both branches find given twice
#   * `s ~ '^abc'` and `s LIKE 'abc%'` read as a scan of the whole table where the index's range [abc, abd) is due;
#     a prefix taken too long (a quantified last letter, an alternative at the top, an escape, a multibyte letter)
#     losing rows, a bound that is not UTF-8, or a pattern that does not compile answering no error over that range
#   * W4 Delivery's `ORDER BY no_o_id LIMIT 1 FOR UPDATE` locking every row of the district and sorting them, where
#     the index gives the first and LockRows locks that one alone: another session's SKIP LOCKED gets the next row
#     and its NOWAIT on the second row does not fail, as on Postgres
#   * a varchar column compared with text (W4's c_last = $3, bound as (c_last)::text) read through the primary key
#     with a filter over the district's 3,000 customers where the name's index gives the rows in c_first's order
#   * ANALYZE counting only committed rows: the schema's own query string analyzed 0 rows, and W7 planned as without
#     statistics until autovacuum's turn; pg_stats missing, or showing a table's values to a role without SELECT
#   * W4's point writes (UPDATE ... WHERE the key = $n, SELECT ... FOR UPDATE, INSERT ... VALUES, prepared) run
#     without the executor where the change stays in the row, and by it where it does not: a trigger not fired, a
#     CHECK, NOT NULL, duplicate key or foreign key let through, an index left without the row or on its old value, a
#     serial's or a default's value lost, a lock not taken or not waited for, a newer row's change lost, a rolled back
#     change kept, or other rows, tags and errors than Postgres
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PGB="$(pg_bin)"

daemon_isolate sqldb_plans
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1997))
PGP=$((SL_PORT_BASE + 1998))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: the plans of W4-W8 and their rows against Postgres ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable PGTZ=UTC
run() {   # run <port> <psql args...>
    local port=$1; shift
    timeout 300 "$PGB/psql" -X -q -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$port user=postgres dbname=postgres" "$@" 2>&1
}

# The harness' schemas (bench_db.py) at a twentieth of W7's scale and 200,000 rows of W8 and W5/W6.
SCHEMA=$(cat <<'SQL'
CREATE TABLE accounts (aid int PRIMARY KEY, bid int, abalance int, filler char(84));
INSERT INTO accounts SELECT g, 1 + (g - 1) / 10000, 0, '' FROM generate_series(1, 200000) g;
CREATE INDEX accounts_bid_aid ON accounts (bid, aid);
CREATE TABLE w7_customer (c_custkey int PRIMARY KEY, c_name text, c_nationkey int, c_acctbal numeric(12,2));
CREATE TABLE w7_orders (o_orderkey int PRIMARY KEY, o_custkey int, o_orderdate date, o_totalprice numeric(12,2));
CREATE TABLE w7_lineitem (l_orderkey int, l_linenumber int, l_quantity int, l_extendedprice numeric(12,2),
                          PRIMARY KEY (l_orderkey, l_linenumber));
INSERT INTO w7_customer SELECT g, 'Customer#' || g, g % 25, (g % 10000) / 1.0 FROM generate_series(1, 7500) g;
INSERT INTO w7_orders SELECT g, 1 + (g::bigint * 7919) % 7500, date '1992-01-01' + (g % 2400), (g % 50000) / 1.0
  FROM generate_series(1, 75000) g;
INSERT INTO w7_lineitem SELECT 1 + (g / 4), g % 4, 1 + g % 50, (g % 9000) / 1.0 FROM generate_series(0, 299999) g;
CREATE TABLE w8 (id int PRIMARY KEY, g10 int, g10k int, g1m int, v int);
INSERT INTO w8 SELECT g, g % 10, g % 10000, g % 100000, (g * 2654435761) % 1000003 FROM generate_series(1, 200000) g;
CREATE TABLE item (i_id int PRIMARY KEY, i_price numeric(5,2), i_name text);
INSERT INTO item SELECT g, (g % 9000) / 100.0, 'item-' || g FROM generate_series(1, 100000) g;
CREATE TABLE stock (s_w_id int, s_i_id int, s_quantity int, PRIMARY KEY (s_w_id, s_i_id));
INSERT INTO stock SELECT w, i, 10 + (w * i) % 90 FROM generate_series(1, 2) w, generate_series(1, 100000) i;
ANALYZE;
SQL
)
out=$(run "$P" -c "$SCHEMA"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" -c "SET max_parallel_workers_per_gather = 0" -c "$SCHEMA"); [ -z "$out" ] || echo "    postgres: $out" | head -3

# plan <name> <query> <pattern>... : every pattern a line of its EXPLAIN (COSTS OFF); "!pattern" no line.
plan() {
    local name=$1 q=$2 e miss=""; shift 2
    e=$(run "$P" -At -c "EXPLAIN (COSTS OFF) $q")
    for pat in "$@"; do
        if [ "${pat:0:1}" = "!" ]; then echo "$e" | grep -qE -e "${pat:1}" && miss="$miss [has ${pat:1}]"
        else echo "$e" | grep -qE -e "$pat" || miss="$miss [no $pat]"; fi
    done
    ok "${miss:-as due}" "as due" "$name: $(echo "$e" | sed -n 's/^ *\(->  \)\{0,1\}\([A-Z][A-Za-z]*\( [A-Z][a-z]*\)*\).*/\2/p' | paste -sd'/' -)"
    [ -z "$miss" ] || echo "$e" | sed 's/^/      /'
}
same_rows() {   # same_rows <name> <query>: both sides' rows, sorted, the same
    local a b n
    a=$(run "$P" -At -c "$2" | sort | md5sum | cut -c1-12)
    b=$(run "$PGP" -At -c "SET max_parallel_workers_per_gather = 0" -c "$2" | sort | md5sum | cut -c1-12)
    n=$(run "$PGP" -At -c "$2" | wc -l)
    ok "$a" "$b" "$1: its $n rows are Postgres'"
}

declare -A Q=(
    [w5_point]="SELECT * FROM accounts WHERE aid = 4242"
    [w6_range]="SELECT * FROM accounts WHERE aid BETWEEN 4242 AND 4242 + 99"
    [w6_order_limit]="SELECT * FROM accounts WHERE bid = 7 ORDER BY aid DESC LIMIT 20"
    [w7_join2]="SELECT c_nationkey, count(*), sum(o_totalprice) FROM w7_customer JOIN w7_orders ON o_custkey = c_custkey WHERE o_orderdate < date '1993-01-01' GROUP BY c_nationkey"
    [w7_join3]="SELECT c_nationkey, sum(l_extendedprice * l_quantity) FROM w7_customer JOIN w7_orders ON o_custkey = c_custkey JOIN w7_lineitem ON l_orderkey = o_orderkey WHERE c_acctbal > 9000 GROUP BY c_nationkey"
    [w7_join2_point]="SELECT o_orderkey, o_totalprice FROM w7_customer JOIN w7_orders ON o_custkey = c_custkey WHERE c_custkey = 4242"
    [w8_group_10]="SELECT g10, count(*), sum(v) FROM w8 GROUP BY g10"
    [w8_group_10k]="SELECT g10k, count(*), sum(v) FROM w8 GROUP BY g10k"
    [w8_count_distinct]="SELECT count(DISTINCT g1m) FROM w8"
    [w8_order_limit]="SELECT * FROM w8 ORDER BY v DESC LIMIT 10"
    [w4_item_in]="SELECT i_id, i_price, i_name FROM item WHERE i_id IN (70001, 12, 3, 12, NULL, 200000)"
    [w4_item_any]="SELECT i_id, i_price FROM item WHERE i_id = ANY ('{99,5,NULL,5,100000}'::int[])"
    [w4_stock_row_in]="SELECT s_i_id, s_quantity FROM stock WHERE (s_w_id, s_i_id) IN ((1, 12), (2, 3), (1, 70001), (1, 12), (3, 1)) FOR UPDATE"
    [w4_stock_row_in_swapped]="SELECT s_w_id, s_i_id FROM stock WHERE (s_i_id, s_w_id) IN ((12, 2), (3, 1))"
    [w4_stock_in_eq]="SELECT s_i_id, s_quantity FROM stock WHERE s_w_id = 2 AND s_i_id IN (500, 7, 99999)"
    [w4_item_in_desc]="SELECT i_id FROM item WHERE i_id IN (9, 3, 5) ORDER BY i_id DESC"
    [w4_accounts_bid_in]="SELECT bid, count(*) FROM accounts WHERE bid IN (3, 7, 3) GROUP BY bid"
)
plan w5_point "${Q[w5_point]}" '^Index Scan using accounts_pkey' '!Seq Scan'
plan w6_range "${Q[w6_range]}" '^Index Scan using accounts_pkey' 'Index Cond: .*aid >= 4242.*aid <=' '!Seq Scan'
plan w6_order_limit "${Q[w6_order_limit]}" '^Limit' 'Index Scan Backward using accounts_bid_aid' '!Sort|Seq Scan'
plan w7_join2 "${Q[w7_join2]}" '^HashAggregate' 'Hash Join' '->  Hash$' '!Nested Loop'
plan w7_join3 "${Q[w7_join3]}" 'Hash Join' 'Index Scan using w7_lineitem_pkey' '!Seq Scan on w7_lineitem'
plan w7_join2_point "${Q[w7_join2_point]}" 'Index Scan using w7_customer_pkey' '!Seq Scan on w7_customer'
plan w8_group_10 "${Q[w8_group_10]}" '^HashAggregate' '!Sort'
plan w8_group_10k "${Q[w8_group_10k]}" '^HashAggregate' '!Sort'
plan w8_count_distinct "${Q[w8_count_distinct]}" '^Aggregate' 'Seq Scan on w8'
plan w8_order_limit "${Q[w8_order_limit]}" '^Limit' 'Sort' 'Sort Key: v DESC'
plan w4_item_in "${Q[w4_item_in]}" '^Index Scan using item_pkey' '!Seq Scan'
plan w4_item_any "${Q[w4_item_any]}" '^Index Scan using item_pkey' '!Seq Scan'
plan w4_stock_row_in "${Q[w4_stock_row_in]}" '^LockRows' 'Index Scan using stock_pkey' '!Seq Scan'
plan w4_stock_row_in_swapped "${Q[w4_stock_row_in_swapped]}" '^Index Scan using stock_pkey' '!Seq Scan'
plan w4_stock_in_eq "${Q[w4_stock_in_eq]}" '^Index Scan using stock_pkey' '!Seq Scan'
plan w4_item_in_desc "${Q[w4_item_in_desc]}" 'Index Scan Backward using item_pkey' '!Sort|Seq Scan'
plan w4_accounts_bid_in "${Q[w4_accounts_bid_in]}" 'using accounts_bid_aid' '!Seq Scan'
ordered=$(run "$P" -At -c "${Q[w4_item_in_desc]}" | paste -sd, -)
ok "$ordered" "9,5,3" "w4_item_in_desc: the rows in the order asked for"
for k in w5_point w6_range w6_order_limit w7_join2 w7_join3 w7_join2_point w8_group_10 w8_group_10k w8_count_distinct w8_order_limit \
         w4_item_in w4_item_any w4_stock_row_in w4_stock_row_in_swapped w4_stock_in_eq w4_item_in_desc w4_accounts_bid_in; do
    same_rows "$k" "${Q[$k]}"
done

# ANALYZE counts the rows its own transaction wrote, as Postgres does: the schema's query string loads and analyzes
# in one implicit transaction, and figures of the rows before it plan W7 without its index until autovacuum's turn.
OWN="BEGIN; CREATE TABLE an_own (k int PRIMARY KEY, v int); INSERT INTO an_own SELECT g, g % 10 FROM generate_series(1, 20000) g;
INSERT INTO w8 SELECT g, 0, 0, 0, 0 FROM generate_series(200001, 230000) g; ANALYZE an_own, w8;
SELECT relname, reltuples FROM pg_class WHERE relname IN ('an_own', 'w8') ORDER BY 1;
SELECT attname, null_frac, n_distinct, most_common_vals IS NULL, most_common_freqs IS NULL FROM pg_stats WHERE tablename = 'an_own' ORDER BY 1;
CREATE ROLE an_reader; SET ROLE an_reader; SELECT count(*) FROM pg_stats WHERE tablename = 'an_own'; ROLLBACK;"
a=$(run "$P" -At -c "$OWN" | paste -sd' ' -)
ok "$a" "$(run "$PGP" -At -c "$OWN" | paste -sd' ' -)" "ANALYZE in a transaction counts the rows it inserted; pg_stats shows them to who may read the table ($a)"

# ORDER BY ... LIMIT as a top-n: EXPLAIN ANALYZE names the method as Postgres does, and a top-n of 10 rows over
# 200,000 holds little, where a sort holding every row needs megabytes (quicksort in memory, or runs on disk).
method() {   # method <query>: its Sort Method line, the memory as a number
    run "$P" -At -c "SET work_mem = '${WM:-4MB}'" -c "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) $1" |
        sed -n 's/^ *Sort Method: \(.*\)  \(Memory\|Disk\): \([0-9]*\)kB$/\1 \2 \3/p' | head -1
}
m=$(method "${Q[w8_order_limit]}")
ok "$(echo "$m" | awk '{$NF = ($NF < 1024 ? "small" : $NF "kB"); print}')" "top-N heapsort Memory small" \
    "w8_order_limit: EXPLAIN ANALYZE says top-N heapsort in under 1 MB ($m)"
m=$(method "SELECT * FROM w8 WHERE g10 = 3 ORDER BY v LIMIT 5")
ok "$(echo "$m" | awk '{print $1, $2}')" "top-N heapsort" "a top-n over a scan with a filter is bounded too ($m)"
m=$(method "SELECT * FROM w8 ORDER BY v DESC LIMIT 10 OFFSET 30")
ok "$(echo "$m" | awk '{$NF = ($NF < 1024 ? "small" : $NF "kB"); print}')" "top-N heapsort Memory small" \
    "ORDER BY ... LIMIT ... OFFSET: a top-n of the limit and the offset, as Postgres bounds it ($m)"
m=$(method "SELECT * FROM w8 WHERE id <= 300 ORDER BY v")
ok "$(echo "$m" | awk '{print $1, $2}')" "quicksort Memory" "a sort of 300 rows: quicksort in memory ($m)"
m=$(WM=64kB method "SELECT * FROM w8 ORDER BY v")
ok "$(echo "$m" | awk '{print $1, $2, $3}')" "external merge Disk" "a sort past work_mem: external merge on disk ($m)"
j=$(run "$P" -At -c "EXPLAIN (ANALYZE, COSTS OFF, FORMAT JSON) ${Q[w8_order_limit]}" | tr -d '\n' | sed 's/"[[:space:]]*:[[:space:]]*/":/g; s/,[[:space:]]*"/,"/g')
ok "$(echo "$j" | grep -o '"Sort Method":"[^"]*","Sort Space Used":[0-9]*,"Sort Space Type":"[A-Za-z]*"' |
      sed 's/Used":[0-9]*/Used":N/')" '"Sort Method":"top-N heapsort","Sort Space Used":N,"Sort Space Type":"Memory"' \
    "EXPLAIN (ANALYZE, FORMAT JSON) has the top-n's Sort Method, Space Used and Space Type"

# A top-n's rows in their order against Postgres': ties at the cut, NULLs either end, DESC, LIMIT 0, NULL, past the
# rows, and a parameter.  Only the sort keys are compared where ties could take either row.
TN="CREATE TABLE tn (g int PRIMARY KEY, v int); INSERT INTO tn SELECT g, CASE WHEN g % 7 = 0 THEN NULL ELSE (g * 37) % 1001 END FROM generate_series(1, 50000) g; ANALYZE tn;"
run "$P" -c "$TN" >/dev/null
run "$PGP" -c "$TN" >/dev/null
same_order() {   # same_order <name> <query>: both sides' rows in the order given
    local a b n
    a=$(run "$P" -At -c "$2" | md5sum | cut -c1-12)
    b=$(run "$PGP" -At -c "SET max_parallel_workers_per_gather = 0" -c "$2" | md5sum | cut -c1-12)
    n=$(run "$PGP" -At -c "$2" | wc -l)
    ok "$a" "$b" "$1: its $n rows in Postgres' order"
}
same_order topn_ties "SELECT g10 FROM w8 ORDER BY g10 LIMIT 25000"
same_order topn_ties_desc "SELECT g10k FROM w8 ORDER BY g10k DESC LIMIT 777"
same_order topn_nulls_last "SELECT v FROM tn ORDER BY v LIMIT 20"
same_order topn_nulls_first "SELECT v FROM tn ORDER BY v NULLS FIRST LIMIT 7500"
same_order topn_desc_nulls "SELECT v FROM tn ORDER BY v DESC LIMIT 7200"
same_order topn_desc_nulls_last "SELECT v, g FROM tn ORDER BY v DESC NULLS LAST, g LIMIT 50"
same_order topn_two_keys "SELECT g, v FROM tn ORDER BY v, g DESC LIMIT 300"
same_order topn_limit_0 "SELECT g FROM tn ORDER BY v LIMIT 0"
same_order topn_limit_null "SELECT g FROM tn ORDER BY v, g LIMIT NULL"
same_order topn_past_rows "SELECT g FROM tn ORDER BY v, g LIMIT 100000"
same_order topn_filter "SELECT g, v FROM tn WHERE g % 3 = 1 ORDER BY v DESC NULLS LAST, g LIMIT 40"
same_order topn_offset "SELECT g, v FROM tn ORDER BY v, g LIMIT 25 OFFSET 7000"
same_order topn_offset_ties "SELECT v FROM tn ORDER BY v DESC LIMIT 300 OFFSET 7000"
same_order topn_offset_end "SELECT g FROM tn ORDER BY v, g LIMIT 10 OFFSET 49995"
same_order topn_offset_past "SELECT g FROM tn ORDER BY v, g LIMIT 10 OFFSET 60000"
same_order topn_offset_null "SELECT g FROM tn ORDER BY v DESC, g LIMIT 12 OFFSET NULL"
same_order topn_offset_param "PREPARE q(bigint, bigint) AS SELECT g, v FROM tn ORDER BY v, g LIMIT \$1 OFFSET \$2; EXECUTE q(5, 100); EXECUTE q(0, 3); EXECUTE q(NULL, 49990); EXECUTE q(3, NULL)"
same_order topn_param "PREPARE p(bigint) AS SELECT g, v FROM tn ORDER BY v, g LIMIT \$1; EXECUTE p(33); EXECUTE p(0); EXECUTE p(70000)"

# W7 with its index on the join key: a point join reaches orders through it, a join of every customer still hashes.
run "$P" -c "CREATE INDEX w7_o_cust ON w7_orders (o_custkey)" -c "ANALYZE w7_orders" >/dev/null
run "$PGP" -c "CREATE INDEX w7_o_cust ON w7_orders (o_custkey)" -c "ANALYZE w7_orders" >/dev/null
plan w7_join2_indexed "${Q[w7_join2]}" 'Hash Join' '!Nested Loop'
plan w7_join2_point_indexed "${Q[w7_join2_point]}" '^Nested Loop' 'Index Scan using w7_o_cust' '!Seq Scan'
plan w7_join3_indexed "${Q[w7_join3]}" 'Index Scan using w7_o_cust' 'Index Scan using w7_lineitem_pkey' '!Seq Scan on w7_orders'
for k in w7_join2 w7_join3 w7_join2_point; do
    same_rows "${k}_indexed" "${Q[$k]}"
done

# An index over an expression serves a condition on that expression, as an ORM's lower(email) = $1 needs.
EXPR=$(cat <<'SQL'
CREATE TABLE users (id int PRIMARY KEY, email text, day date);
INSERT INTO users SELECT g, CASE WHEN g % 97 = 0 THEN NULL ELSE 'User' || g || '@Example.COM' END,
  date '2026-01-01' + g % 300 FROM generate_series(1, 30000) g;
CREATE INDEX users_lower_email ON users (lower(email));
CREATE INDEX users_day_lower ON users (day, lower(email));
CREATE INDEX w8_v_mod ON w8 ((v % 1000));
ANALYZE users; ANALYZE w8;
SQL
)
out=$(run "$P" -c "$EXPR"); [ -z "$out" ] || echo "    sql: $out" | head -3
out=$(run "$PGP" -c "$EXPR"); [ -z "$out" ] || echo "    postgres: $out" | head -3
Q[expr_eq]="SELECT id, email FROM users WHERE lower(email) = 'user4242@example.com'"
Q[expr_eq_left]="SELECT id FROM users WHERE 'user77@example.com' = lower(email)"
Q[expr_eq_none]="SELECT id FROM users WHERE lower(email) = 'User4242@Example.COM'"
Q[expr_eq_null]="SELECT id FROM users WHERE lower(email) = NULL"
Q[expr_two_parts]="SELECT id FROM users WHERE day = date '2026-03-01' AND lower(email) = 'user59@example.com'"
Q[expr_range]="SELECT id, v FROM w8 WHERE v % 1000 BETWEEN 5 AND 7"
Q[expr_range_open]="SELECT id FROM w8 WHERE v % 1000 > 997"
Q[expr_param]="PREPARE e(text) AS SELECT id FROM users WHERE lower(email) = \$1; EXECUTE e('user99@example.com'); EXECUTE e(NULL)"
Q[expr_join]="SELECT u.id FROM (VALUES ('user5@example.com'), ('user6@example.com'), ('nobody')) v(e) JOIN users u ON lower(u.email) = v.e"
plan expr_eq "${Q[expr_eq]}" 'Index Scan using users_lower_email' 'Index Cond: \(lower\(email\) = ' '!Seq Scan'
plan expr_eq_left "${Q[expr_eq_left]}" 'Index Scan using users_lower_email' '!Seq Scan'
plan expr_two_parts "${Q[expr_two_parts]}" 'Index Scan using users_day_lower' '!Filter'
plan expr_range "${Q[expr_range]}" 'Index Scan using w8_v_mod' '!Seq Scan'
plan expr_join "${Q[expr_join]}" 'Nested Loop' 'Index Scan using users_lower_email' '!Seq Scan on users'
plan expr_other "SELECT id FROM users WHERE upper(email) = 'USER1@EXAMPLE.COM'" 'Seq Scan on users'
for k in expr_eq expr_eq_left expr_eq_none expr_eq_null expr_two_parts expr_range expr_range_open expr_param expr_join; do
    same_rows "$k" "${Q[$k]}"
done
# A changed row moves in the expression's index: the old value finds nothing, the new one finds it.
run "$P" -c "UPDATE users SET email = 'Moved@Example.COM' WHERE id = 4242" >/dev/null
run "$PGP" -c "UPDATE users SET email = 'Moved@Example.COM' WHERE id = 4242" >/dev/null
same_rows expr_after_update "SELECT id FROM users WHERE lower(email) IN ('user4242@example.com') UNION ALL SELECT id FROM users WHERE lower(email) = 'moved@example.com'"

# An OR whose every branch a tree key serves: a BitmapOr of the branches' index and key ranges, as Postgres reads it.
run "$P" -c "CREATE INDEX w8_g1m ON w8 (g1m)" >/dev/null
run "$PGP" -c "CREATE INDEX w8_g1m ON w8 (g1m)" -c "ANALYZE w8" >/dev/null
Q[or_pk_index]="SELECT id, g1m FROM w8 WHERE id = 42 OR g1m = 777"
Q[or_ranges]="SELECT id FROM w8 WHERE id < 5 OR g1m BETWEEN 10 AND 11"
Q[or_and_branch]="SELECT id, v FROM w8 WHERE (g1m = 5 AND v > 0) OR id = 9 OR id = 199999"
Q[or_expr]="SELECT id FROM users WHERE lower(email) = 'user5@example.com' OR id < 3"
Q[or_null]="SELECT id FROM w8 WHERE id = NULL OR g1m = 3"
Q[or_same_rows]="SELECT id FROM w8 WHERE id BETWEEN 100 AND 110 OR g1m BETWEEN 105 AND 107"
Q[or_param]="PREPARE o(int, int) AS SELECT id FROM w8 WHERE id = \$1 OR g1m = \$2; EXECUTE o(7, 8); EXECUTE o(NULL, 9); EXECUTE o(10, NULL)"
Q[or_join]="SELECT v.x, w8.id FROM (VALUES (1), (2), (99999)) v(x) JOIN w8 ON w8.id = v.x OR w8.g1m = v.x"
Q[or_unserved]="SELECT id FROM w8 WHERE id = 5 OR v = 7"
plan or_pk_index "${Q[or_pk_index]}" 'Bitmap Heap Scan on w8' 'BitmapOr' 'Bitmap Index Scan on w8_pkey' 'Bitmap Index Scan on w8_g1m' 'Index Cond: \(g1m = 777\)' '!Seq Scan'
plan or_ranges "${Q[or_ranges]}" 'BitmapOr' 'Index Cond: \(id < 5\)' 'Bitmap Index Scan on w8_g1m' '!Seq Scan'
plan or_and_branch "${Q[or_and_branch]}" 'BitmapOr' 'Bitmap Index Scan on w8_g1m' '!Seq Scan'
plan or_expr "${Q[or_expr]}" 'BitmapOr' 'Bitmap Index Scan on users_lower_email' 'Bitmap Index Scan on users_pkey' '!Seq Scan'
plan or_unserved "${Q[or_unserved]}" 'Seq Scan on w8' '!BitmapOr'
for k in or_pk_index or_ranges or_and_branch or_expr or_null or_same_rows or_param or_join or_unserved; do
    same_rows "$k" "${Q[$k]}"
done
# EXPLAIN ANALYZE counts each arm's keys and the rows the heap scan gave.
e=$(run "$P" -At -c "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) ${Q[or_pk_index]}")
ok "$(echo "$e" | grep -oE '((Heap|Index) Scan on [a-z0-9_]+|BitmapOr) \(actual rows=[0-9.]+' | sed 's/ (actual rows=/=/' | paste -sd' ' -)" \
   "Heap Scan on w8=3.00 BitmapOr=0.00 Index Scan on w8_pkey=1.00 Index Scan on w8_g1m=2.00" "or_analyze: each arm's rows counted, the bitmap's none, as Postgres"

# A pattern's fixed start as a range of its column's index, the pattern itself still the filter (Postgres'
# match_pattern_prefix under the C collation, which every text of the runtime compares in).
RX="CREATE TABLE rx (id int PRIMARY KEY, s text, v varchar(40));
INSERT INTO rx SELECT g, 'k' || lpad((g % 5000)::text, 4, '0') || '-' || g,
  CASE WHEN g % 7 = 0 THEN NULL WHEN g % 2 = 0 THEN 'é' || (g % 300) ELSE 'x_' || (g % 300) END FROM generate_series(1, 50000) g;
CREATE INDEX rx_s ON rx (s); CREATE INDEX rx_v ON rx (v); ANALYZE rx;"
run "$P" -c "$RX" >/dev/null
run "$PGP" -c "$RX" >/dev/null
plan rx_regex "SELECT id, s FROM rx WHERE s ~ '^k0042'" '^Index Scan using rx_s' \
    "Index Cond: \(\(s >= 'k0042'::text\) AND \(s < 'k0043'::text\)\)" 'Filter: .*~' '!Seq Scan'
plan rx_like "SELECT id FROM rx WHERE s LIKE 'k0042-%'" '^Index Scan using rx_s' "s >= 'k0042-'::text" "s < 'k0042\.'::text" '!Seq Scan'
plan rx_quantified "SELECT id FROM rx WHERE s ~ '^k00421*-'" "s >= 'k0042'::text" "s < 'k0043'::text"
plan rx_varchar "SELECT id FROM rx WHERE v ~ '^é12'" '^Index Scan using rx_v' "v\)::text >= 'é12'::text" "< 'é13'::text"
plan rx_alternative "SELECT id FROM rx WHERE s ~ '^k0042|^k0043'" '!Index Cond'
plan rx_unanchored "SELECT id FROM rx WHERE s ~ 'k0042'" '!Index Cond'
for q in "s ~ '^k0042'" "s ~ '^k004[2-3]'" "s ~ '^k0042?'" "s ~ '^k00421*-'" "s ~ '^k0042{1,2}'" "s ~ '^k00(4|5)2-'" \
         "s ~ '^k0042|^k0043'" "s ~ '^k0042-1.*\$'" "s ~ '^k0\\\\0'" "s ~ '^k00[[:digit:]]2'" "s ~ '^k00[]4]2'" \
         "s LIKE 'k0042-%'" "s LIKE 'k004_-%'" "s LIKE 'k0042-1'" "s LIKE 'k0042-1%' AND id > 4000" \
         "v ~ '^é12'" "v ~ '^é'" "v ~ '^éé*'" "v LIKE 'é29%'" "v LIKE 'x\\_1%'" "v LIKE 'x_1%'" "v ~ '^x_1'"; do
    same_rows "rx where $q" "SELECT id FROM rx WHERE $q"
done
plan rx_varchar_eq "SELECT id FROM rx WHERE v = 'é12'" '^Index Scan using rx_v' '!Seq Scan|Filter'
plan rx_varchar_in "SELECT id FROM rx WHERE v IN ('é12', 'x_3')" 'using rx_v' '!Seq Scan'
same_rows "rx where v = text" "SELECT id FROM rx WHERE v = 'é12'::text"
same_rows "rx where v in" "SELECT id FROM rx WHERE v IN ('é12', 'x_3', NULL)"
RC="CREATE TABLE rc (w int, d int, id int, last varchar(16), first varchar(16), PRIMARY KEY (w, d, id));
INSERT INTO rc SELECT w, d, i, 'l' || (i % 100), 'f' || lpad(((i * 7919) % 3000)::text, 4, '0')
  FROM generate_series(1, 2) w, generate_series(1, 10) d, generate_series(1, 3000) i;
CREATE INDEX rc_name ON rc (w, d, last, first); ANALYZE rc;"
run "$P" -c "$RC" >/dev/null
run "$PGP" -c "$RC" >/dev/null
plan w4_customer_by_name "SELECT id FROM rc WHERE w = 2 AND d = 5 AND last = 'l42' ORDER BY first" \
    '^Index Scan using rc_name' 'last\)::text = .l42' '!Sort|Seq Scan|Filter'
same_order w4_customer_by_name "SELECT id, first FROM rc WHERE w = 2 AND d = 5 AND last = 'l42' ORDER BY first"
LQ="CREATE TABLE lq (w int, d int, o int, PRIMARY KEY (w, d, o));
INSERT INTO lq SELECT 1, d, o FROM generate_series(1, 3) d, generate_series(1, 900) o; ANALYZE lq;"
run "$P" -c "$LQ" >/dev/null
run "$PGP" -c "$LQ" >/dev/null
plan w4_delivery_lock "SELECT o FROM lq WHERE w = 1 AND d = 2 ORDER BY o LIMIT 1 FOR UPDATE" '^Limit' 'LockRows' \
    'Index Scan using lq_pkey' '!Sort'
locked_next() {   # locked_next <port>: one session holds LIMIT 1 FOR UPDATE, another takes what is left unlocked
    local port=$1 bg a b
    run "$port" -At -c "BEGIN" -c "SELECT o FROM lq WHERE w = 1 AND d = 2 ORDER BY o LIMIT 1 FOR UPDATE" \
        -c "SELECT pg_sleep(2)" -c "COMMIT" >/dev/null &
    bg=$!
    sleep 0.7
    a=$(run "$port" -At -c "SELECT o FROM lq WHERE w = 1 AND d = 2 ORDER BY o LIMIT 1 FOR UPDATE SKIP LOCKED")
    b=$(run "$port" -At -c "SELECT o FROM lq WHERE w = 1 AND d = 2 AND o = 2 FOR UPDATE NOWAIT" | head -1)
    wait "$bg"
    echo "$a $b"
}
l=$(locked_next "$P")
ok "$l" "$(locked_next "$PGP")" "w4_delivery_lock: LIMIT 1 FOR UPDATE locks the one row it gives ($l)"
a=$(run "$P" -At -c "SELECT id FROM rx WHERE s ~ '^k0042('" | grep -o 'ERROR:.*')
ok "$a" "$(run "$PGP" -At -c "SELECT id FROM rx WHERE s ~ '^k0042('" | grep -o 'ERROR:.*')" \
    "a pattern that does not compile keeps its error ($a)"

# The hash aggregate's batch steps against each call's own step: every kind with NULLs, keys of integers, of text and
# none, FILTER, DISTINCT and ORDER BY beside them, and a pass past work_mem that spills.
GA="CREATE TABLE ga (id int PRIMARY KEY, a int2, b int4, c int8, d date, ts timestamp, f4 float4, f8 float8, t text);
INSERT INTO ga SELECT g, CASE WHEN g % 11 = 0 THEN NULL ELSE (g % 7 - 3) * 1000 END,
  CASE WHEN g % 13 = 0 THEN NULL ELSE g * 7919 % 100003 - 50000 END, CASE WHEN g % 17 = 0 THEN NULL ELSE g::int8 * 1000000007 END,
  CASE WHEN g % 19 = 0 THEN NULL ELSE date '2020-01-01' + (g * 37 % 2000) END,
  CASE WHEN g % 23 = 0 THEN NULL ELSE timestamp '2020-01-01' + (g * 53 % 100000) * interval '1 minute' END,
  CASE WHEN g % 29 = 0 THEN NULL ELSE (g % 40) / 4.0 END, CASE WHEN g % 31 = 0 THEN NULL ELSE (g % 80) / 8.0 END,
  CASE WHEN g % 37 = 0 THEN NULL ELSE 'k' || (g % 300) END FROM generate_series(1, 20000) g; ANALYZE ga;"
run "$P" -c "$GA" >/dev/null
run "$PGP" -c "$GA" >/dev/null
ALL="count(*), count(a), count(t), sum(a), sum(b), sum(f4), sum(f8), min(a), max(a), min(b), max(b), min(c), max(c),
  min(d), max(d), min(ts), max(ts)"
for q in "SELECT b % 50, $ALL FROM ga GROUP BY 1" "SELECT a, d, $ALL FROM ga GROUP BY a, d" \
         "SELECT t, $ALL FROM ga GROUP BY t" "SELECT $ALL FROM ga" "SELECT $ALL FROM ga WHERE id < 0" \
         "SELECT a, count(*) FILTER (WHERE b > 0), sum(b) FILTER (WHERE a > 0), min(d) FILTER (WHERE t < 'k5') FROM ga GROUP BY a" \
         "SELECT a, count(DISTINCT b % 100), sum(b), string_agg(t, ',' ORDER BY id) FILTER (WHERE id < 200) FROM ga GROUP BY a" \
         "SELECT c % 7, avg(b), sum(c), max(t), bool_and(b > 0) FROM ga GROUP BY 1" \
         "SELECT a = 0, b > 0, count(*), max(c) FROM ga GROUP BY 1, 2" "SELECT ts::date, count(*), min(b) FROM ga GROUP BY 1"; do
    same_rows "hash aggregate: ${q:0:60}" "$q"
done
spill_rows() {   # spill_rows <port>: a GROUP BY of 20000 groups under a work_mem far below them
    run "$1" -At -c "SET work_mem = '64kB'" -c "SELECT id % 9000, count(*), sum(b), min(d), max(t) FROM ga GROUP BY 1" |
        sort | md5sum | cut -c1-12
}
ok "$(spill_rows "$P")" "$(spill_rows "$PGP")" "hash aggregate past work_mem: its groups are Postgres'"
same_rows "DISTINCT on the group table" "SELECT a, count(DISTINCT b), count(DISTINCT t), sum(DISTINCT c),
  string_agg(DISTINCT t, ',' ORDER BY t), count(DISTINCT d) FROM ga GROUP BY a"
same_rows "DISTINCT of one group" "SELECT count(DISTINCT b), count(DISTINCT t), count(DISTINCT f8) FROM ga"
spill_held() {   # spill_held <port>: numeric and text states, ORDER BY and DISTINCT through a pass that spills
    run "$1" -At -c "SET work_mem = '64kB'" -c "SELECT id % 7000, avg(c), sum(c), string_agg(t, ',' ORDER BY t, id),
        count(DISTINCT b % 10), max(t) FROM ga GROUP BY 1" | sort | md5sum | cut -c1-12
}
ok "$(spill_held "$P")" "$(spill_held "$PGP")" "hash aggregate past work_mem: numeric, text, ORDER BY and DISTINCT states"
for q in "SELECT x.t, count(*), sum(y.b) FROM ga x JOIN ga y ON x.t = y.t WHERE x.id < 500 GROUP BY 1" \
         "SELECT x.id, y.id FROM ga x JOIN ga y ON x.a = y.a AND x.d = y.d WHERE x.id < 300" \
         "SELECT x.id, y.id, y.c FROM ga x LEFT JOIN ga y ON x.b = y.c AND y.id < 3000 WHERE x.id < 400" \
         "SELECT x.id, y.id FROM (SELECT * FROM ga WHERE id < 300) x FULL JOIN (SELECT * FROM ga WHERE id BETWEEN 200 AND 500) y ON x.b % 50 = y.b % 50" \
         "SELECT count(*) FROM ga x JOIN ga y ON x.t = y.t AND x.b < y.b WHERE x.id < 500" \
         "SELECT count(*), sum(x.id) FROM ga x WHERE x.b IN (SELECT c % 1000 FROM ga WHERE id < 5000)" \
         "SELECT count(*) FROM ga x WHERE NOT EXISTS (SELECT 1 FROM ga y WHERE y.a = x.a AND y.id = x.id + 1)" \
         "SELECT count(*) FROM ga x WHERE x.a NOT IN (SELECT a FROM ga WHERE id < 50)"; do
    same_rows "hash join: ${q:0:60}" "$q"
done

# A scan's runs of a leaf: rows with overflow pages between plain ones, ranges both ways, the scan's own changes
# in an open transaction, a column added after the rows.
SR="CREATE TABLE sr (id int PRIMARY KEY, v int, s text);
INSERT INTO sr SELECT g, g * 3, CASE WHEN g % 97 = 0 THEN repeat('x', 9000 + g) ELSE 'r' || g END FROM generate_series(1, 30000) g;
ALTER TABLE sr ADD COLUMN w int DEFAULT 7; INSERT INTO sr VALUES (30001, 1, 'late', 8); ANALYZE sr;"
run "$P" -c "$SR" >/dev/null
run "$PGP" -c "$SR" >/dev/null
for q in "SELECT id, v, length(s), w FROM sr" "SELECT id, length(s) FROM sr WHERE id BETWEEN 9000 AND 21000" \
         "SELECT id, v, w FROM sr WHERE id > 29000 ORDER BY id DESC" "SELECT sum(length(s)), count(w), sum(w) FROM sr"; do
    same_rows "scan runs: ${q:0:50}" "$q"
done
own_rows() {   # own_rows <port>: a scan inside a transaction that changed rows of the range it reads
    run "$1" -At -c "BEGIN" -c "UPDATE sr SET v = -v WHERE id % 1000 = 0" -c "DELETE FROM sr WHERE id % 1500 = 0" \
        -c "INSERT INTO sr VALUES (40000, 4, 'new', 1)" -c "SELECT id, v, w FROM sr WHERE id > 5000" -c "ROLLBACK" |
        sort | md5sum | cut -c1-12
}
ok "$(own_rows "$P")" "$(own_rows "$PGP")" "scan runs: a transaction's own changes merged into the store's rows"

# A scan decodes only the columns some program reads: each kind of reader against Postgres' rows.
PV="CREATE VIEW gav AS SELECT id, b, t FROM ga WHERE a > 0; CREATE TABLE gacopy (id int, d date, t text);"
run "$P" -c "$PV" >/dev/null
run "$PGP" -c "$PV" >/dev/null
for q in "SELECT count(*) FROM ga" "SELECT * FROM ga WHERE id % 997 = 0" "SELECT x FROM ga x WHERE id < 40" \
         "SELECT row_to_json(x) FROM ga x WHERE id < 40" "SELECT id FROM ga ORDER BY ts DESC NULLS LAST, id LIMIT 30" \
         "SELECT id, (SELECT count(*) FROM ga y WHERE y.d = x.d) FROM ga x WHERE id < 60" \
         "SELECT id FROM ga x WHERE EXISTS (SELECT 1 FROM ga y WHERE y.c = x.c + 1000000007)" \
         "SELECT t FROM ga WHERE id < 30 UNION SELECT t FROM ga WHERE id > 19990 ORDER BY 1" \
         "SELECT x.id, l.m FROM ga x, LATERAL (SELECT max(y.f8) m FROM ga y WHERE y.a = x.a AND y.id < 100) l WHERE x.id < 30" \
         "SELECT id, t FROM ga JOIN gav USING (id, t) WHERE id < 200" "SELECT * FROM sr NATURAL JOIN sr s2 WHERE id < 20" \
         "SELECT id, sum(f4) OVER (PARTITION BY a ORDER BY id) FROM ga WHERE id < 300" \
         "SELECT DISTINCT ON (a) a, id, d FROM ga ORDER BY a, d DESC NULLS LAST, id" \
         "WITH w AS (SELECT a, ts FROM ga WHERE id < 500) SELECT a, max(ts) FROM w GROUP BY a" \
         "SELECT b, t FROM gav WHERE id < 100" "SELECT count(*) FILTER (WHERE f8 > 3), min(t) FROM ga"; do
    same_rows "unread columns: ${q:0:60}" "$q"
done
# An EXISTS whose key on this level's side is an expression is a semi join as well, not a subplan per row.
plan semi_expression "SELECT id FROM ga x WHERE EXISTS (SELECT 1 FROM ga y WHERE y.c = x.c + 1000000007)" \
    'Hash Semi Join' 'Hash Cond: .*x\.c \+' '!SubPlan'
plan anti_expression "SELECT id FROM ga x WHERE NOT EXISTS (SELECT 1 FROM ga y WHERE y.b - 1 = x.b + x.a)" \
    'Hash Anti Join' '!SubPlan'
same_rows "anti join on an expression" "SELECT id FROM ga x WHERE NOT EXISTS (SELECT 1 FROM ga y WHERE y.b - 1 = x.b + x.a)"
ins_rows() {   # ins_rows <port>: INSERT ... SELECT of some columns, then the copy read back
    run "$1" -At -c "INSERT INTO gacopy SELECT id, d, t FROM ga WHERE id % 50 = 0" -c "SELECT * FROM gacopy" |
        sort | md5sum | cut -c1-12
}
ok "$(ins_rows "$P")" "$(ins_rows "$PGP")" "unread columns: INSERT ... SELECT of some columns"

# Index scans, point reads and FOR UPDATE leave unread columns undecoded; filters and top-n over scans keep their rows.
run "$P" -c "CREATE INDEX ga_b ON ga (b)" >/dev/null
run "$PGP" -c "CREATE INDEX ga_b ON ga (b)" >/dev/null
plan late_index "SELECT t FROM ga WHERE b BETWEEN -200 AND 200" 'Index Scan using ga_b'
for q in "SELECT t FROM ga WHERE b BETWEEN -200 AND 200" "SELECT id, d FROM ga WHERE id = 4242" \
         "SELECT d, t FROM ga WHERE id IN (5, 77, 1999, 20001)" "SELECT b, t FROM ga WHERE id BETWEEN 100 AND 140 FOR UPDATE" \
         "SELECT a FROM ga WHERE b BETWEEN -300 AND 300 ORDER BY b FOR UPDATE" "SELECT * FROM ga WHERE b % 97 = 3" \
         "SELECT id, t, ts FROM ga WHERE t LIKE 'k1_'" "SELECT * FROM ga WHERE id > 5" \
         "SELECT id, c FROM ga WHERE d IS NULL OR f8 > 9.5" \
         "SELECT * FROM ga x WHERE x.b > (SELECT avg(b) + 40000 FROM ga y WHERE y.a = x.a)" \
         "SELECT x.id, (SELECT y.id FROM ga y WHERE y.a = x.a ORDER BY y.c DESC NULLS LAST LIMIT 1) FROM ga x WHERE x.id < 30"; do
    same_rows "late decoding: ${q:0:60}" "$q"
done
for q in "SELECT * FROM ga ORDER BY b DESC NULLS LAST, id LIMIT 10" "SELECT * FROM ga ORDER BY c LIMIT 15" \
         "SELECT * FROM ga ORDER BY c DESC NULLS LAST LIMIT 15" "SELECT * FROM ga ORDER BY f8 NULLS FIRST, id LIMIT 700" \
         "SELECT id, t, d FROM ga ORDER BY t DESC, id LIMIT 40 OFFSET 25" \
         "SELECT * FROM ga WHERE a > 0 ORDER BY ts DESC NULLS LAST, id LIMIT 12" \
         "SELECT * FROM ga WHERE t LIKE 'k2%' ORDER BY d, id LIMIT 9"; do
    same_order "top-n bound: ${q:0:60}" "$q"
done
newer_row() {   # newer_row <port>: FOR UPDATE waits for a change of a row it reads and gives the newer row
    local port=$1 bg a
    run "$port" -At -c "BEGIN" -c "UPDATE ga SET t = 'newer', b = b + 1 WHERE id = 50" -c "SELECT pg_sleep(1.5)" \
        -c "COMMIT" >/dev/null &
    bg=$!
    sleep 0.5
    a=$(run "$port" -At -c "SELECT id, b, t, d FROM ga WHERE id BETWEEN 48 AND 52 FOR UPDATE" | sort | md5sum | cut -c1-12)
    wait "$bg"
    run "$port" -At -c "UPDATE ga SET t = 'k50', b = b - 1 WHERE id = 50" >/dev/null
    echo "$a"
}
ok "$(newer_row "$P")" "$(newer_row "$PGP")" "late decoding: FOR UPDATE takes the newer row's columns"

# A stored numeric of up to 18 digits is kept as its digits and scale, any other as its text: both read back as written.
# A group of equal numerics shows one of its rows' scales, which Postgres' unstable sort leaves open: trim_scale names it.
NT="CREATE TABLE nt (id int PRIMARY KEY, x numeric, y numeric(12,2), z numeric[], r numeric(30,10));
INSERT INTO nt VALUES (1, 0, 0, '{0,1.5}', 0), (2, -0.00, -0.5, '{-1.25,NULL}', -1), (3, 12.50, 12.5, '{12.50}', 1e-10),
  (4, 999999999999999999, 9999999999.99, NULL, 12345678901234567890.0123456789),
  (5, 1000000000000000000, -9999999999.99, '{1000000000000000000.5}', -0.0000000001),
  (6, 'NaN', NULL, '{NaN,Infinity,-Infinity}', NULL), (7, 'Infinity', 1, '{}', 2), (8, '-Infinity', 2, '{3}', 3),
  (9, 1.000000000000000000001, 3.1, '{1e20}', 4), (10, -123456789.987654321, 0.01, '{-0.01}', 5),
  (11, 0.000000000000000001, -0.01, '{2.0}', 6);
CREATE INDEX nt_x ON nt (x); INSERT INTO nt SELECT g, g / 7.0, g % 1000 + 0.25, ARRAY[g / 3.0], g * 1.5 FROM generate_series(12, 3000) g;
UPDATE nt SET y = y + 1 WHERE id % 5 = 0; ANALYZE nt;"
run "$P" -c "$NT" >/dev/null
run "$PGP" -c "$NT" >/dev/null
for q in "SELECT * FROM nt WHERE id <= 11" "SELECT id, x::text, y::text, z::text, r::text FROM nt WHERE id <= 11" \
         "SELECT sum(x), sum(y), avg(r), max(y), min(x) FROM nt WHERE id > 11" "SELECT id FROM nt WHERE x = 12.5" \
         "SELECT id, y FROM nt WHERE y BETWEEN 100.25 AND 101.25" "SELECT trim_scale(x), count(*) FROM nt WHERE id <= 11 GROUP BY x" \
         "SELECT id, z[1] + 1 FROM nt WHERE id % 97 = 1" "SELECT row(x, y)::text FROM nt WHERE id <= 11"; do
    same_rows "stored numeric: ${q:0:60}" "$q"
done

# A scan under a constant LIMIT hands its rows up once it has as many as the limit takes, then goes on if asked.
for q in "SELECT * FROM ga WHERE id > 100 ORDER BY id LIMIT 5 OFFSET 3" "SELECT id, t FROM ga WHERE b BETWEEN -1000 AND 1000 ORDER BY b DESC LIMIT 7" \
         "SELECT id FROM ga WHERE id > 10 AND t LIKE 'k1%' ORDER BY id LIMIT 30" "SELECT * FROM ga ORDER BY id LIMIT 300 OFFSET 2" \
         "SELECT x.id, (SELECT y.t FROM ga y WHERE y.id > x.id ORDER BY y.id LIMIT 1) FROM ga x WHERE x.id < 50 ORDER BY 1" \
         "SELECT id, b FROM ga WHERE b > 49000 ORDER BY b LIMIT 3" \
         "SELECT id FROM ga WHERE b BETWEEN -5000 AND 5000 AND t LIKE 'k2%' ORDER BY b LIMIT 6"; do
    same_order "limit hands up: ${q:0:60}" "$q"
done

# A top-n's last kept row and a conjunct `col LIKE '%lit%'` are checked on a stored row before it is decoded: a NULL
# before the column, a row older than the column, a multibyte text and ties all keep the rows and order Postgres gives.
TB="CREATE TABLE tb (id int PRIMARY KEY, a smallint, v int, w bigint, f float8, s text);
INSERT INTO tb SELECT g, (g * 7) % 300, CASE WHEN g % 97 = 0 THEN NULL ELSE (g * 7919) % 5003 END, (g * 31) % 1000000007,
  (g % 1000) / 7.0, CASE WHEN g % 89 = 0 THEN NULL WHEN g % 3 = 0 THEN 'é' || g || 'ab' ELSE 'x' || g END
  FROM generate_series(1, 20000) g;
CREATE TABLE tc (id int PRIMARY KEY, a int); INSERT INTO tc SELECT g, g % 7 FROM generate_series(1, 3000) g;
ALTER TABLE tc ADD COLUMN s text DEFAULT 'zabz';
INSERT INTO tc SELECT g, CASE WHEN g % 5 > 0 THEN g END, CASE WHEN g % 4 = 0 THEN NULL WHEN g % 4 = 1 THEN 'ü' || g || 'ab' ELSE 'k' || g END
  FROM generate_series(3001, 6000) g;
CREATE SEQUENCE sq;
CREATE TABLE td (id int PRIMARY KEY, s text);
INSERT INTO td SELECT g, 'w' || g || repeat('-', g % 40) || 'z' || (g % 1000) FROM generate_series(1, 9000) g;
ANALYZE tb; ANALYZE tc; ANALYZE td;"
run "$P" -c "$TB" >/dev/null
run "$PGP" -c "$TB" >/dev/null
for q in "SELECT v FROM tb ORDER BY v LIMIT 20" "SELECT id, v FROM tb ORDER BY v DESC NULLS LAST, id LIMIT 15" \
         "SELECT id, v FROM tb ORDER BY v DESC, id LIMIT 230" "SELECT v FROM tb ORDER BY v NULLS FIRST LIMIT 230" \
         "SELECT a, id FROM tb ORDER BY a DESC, id DESC LIMIT 12" "SELECT w FROM tb ORDER BY w LIMIT 9 OFFSET 5" \
         "SELECT f, id FROM tb ORDER BY f DESC, id LIMIT 11" "SELECT id, v FROM tb WHERE s LIKE '%ab%' ORDER BY v NULLS FIRST, id LIMIT 8" \
         "SELECT x.id, (SELECT y.v FROM tb y WHERE y.a = x.a ORDER BY y.v DESC NULLS LAST, y.id LIMIT 1) FROM tb x WHERE x.id < 40 ORDER BY 1" \
         "SELECT v FROM (SELECT nextval('sq') n, v FROM tb ORDER BY v LIMIT 3) x; SELECT last_value FROM sq" \
         "SELECT setval('sq', 1); SELECT nextval('sq') n, v, id FROM tb ORDER BY v DESC NULLS LAST, id LIMIT 4; SELECT last_value FROM sq" \
         "SELECT setval('sq', 1); SELECT nextval('sq') + a, id FROM tc WHERE id < 40 ORDER BY a, id; SELECT last_value FROM sq" \
         "SELECT setval('sq', 1); SELECT nextval('sq') n FROM tb ORDER BY n DESC LIMIT 2; SELECT last_value FROM sq"; do
    same_order "stored top-n bound: ${q:0:60}" "$q"
done
for q in "SELECT count(*) FROM tb WHERE s LIKE '%ab%'" "SELECT id FROM tb WHERE s LIKE '%é1%'" \
         "SELECT id, s FROM tb WHERE s LIKE '%9%' AND v > 100" "SELECT id FROM tb WHERE s LIKE '%ab%' OR v < 3" \
         "SELECT id FROM tb WHERE NOT (s LIKE '%ab%')" "SELECT count(*) FROM tb WHERE s NOT LIKE '%ab%'" \
         "SELECT id FROM tb WHERE s LIKE '%x1%' AND s LIKE '%2%'" "SELECT id, s FROM tc WHERE s LIKE '%ab%'" \
         "SELECT count(*) FROM tc WHERE s LIKE '%ü3%'" "SELECT id FROM tc WHERE a > 2 AND s LIKE '%k%'" \
         "SELECT count(*), sum(id) FROM td WHERE s LIKE '%12%'" "SELECT id FROM td WHERE s LIKE '%z%'" \
         "SELECT id, s FROM td WHERE s LIKE '%-z99%'" "SELECT count(*) FROM td WHERE s LIKE '%------------------z1%'" \
         "SELECT id FROM td WHERE s LIKE '%w9%' AND id > 8000" "SELECT count(*) FROM td WHERE s LIKE '%7-%'"; do
    same_rows "stored LIKE: ${q:0:60}" "$q"
done
# ROLLUP and CUBE make the finest set's groups from the rows and the other sets' from those groups, also past work_mem.
for q in "SELECT a % 10, a, count(*), sum(v), min(w), max(a), count(v) FROM tb GROUP BY ROLLUP (a % 10, a)" \
         "SELECT a % 3, v % 4, count(*) FILTER (WHERE v > 100), sum(a), max(v), grouping(a % 3, v % 4) FROM tb GROUP BY CUBE (a % 3, v % 4)" \
         "SELECT a % 5, v % 3, count(*), min(v) FROM tb GROUP BY GROUPING SETS ((a % 5, v % 3), (a % 5), (v % 3), (), (a % 5))" \
         "SELECT a % 5, v % 3, count(*) FROM tb GROUP BY GROUPING SETS ((a % 5), (v % 3))" \
         "SELECT a % 10, count(*), sum(w), sum(a) FROM tb GROUP BY ROLLUP (a % 10)" \
         "SELECT a, count(*), sum(v) FROM tb WHERE false GROUP BY ROLLUP (a)" \
         "SET work_mem = '64kB'; SELECT id % 5000, id % 7, count(*), sum(a), min(v) FROM tb GROUP BY ROLLUP (id % 7, id % 5000)" \
         "SET work_mem = '64kB'; SELECT id % 3, v, count(*), max(id) FROM tb GROUP BY CUBE (id % 3, v)"; do
    same_rows "derived sets: ${q:0:60}" "$q"
done
# GROUP BY integer keys with calls that step inline keeps each group as words, in memory and past work_mem alike.
for q in "SELECT v, count(*), sum(a), min(w), max(v), count(s) FROM tb GROUP BY v" \
         "SELECT a % 7 = 0, a, count(*) FILTER (WHERE s LIKE 'x%'), sum(v), max(w) FROM tb GROUP BY 1, 2" \
         "SELECT v % 13, a % 5, (w % 3)::int8, id % 2 = 0, count(*), sum(v) FROM tb GROUP BY 1, 2, 3, 4" \
         "SELECT date '2020-01-01' + a, min(date '2020-01-01' + v), count(*) FROM tb GROUP BY 1" \
         "SELECT a, sum((f * 0)::real * -1), sum(-0.0::float8) FROM tb WHERE id < 3 GROUP BY a" \
         "SET work_mem = '64kB'; SELECT v, count(*), sum(a), min(w), max(a) FROM tb GROUP BY v" \
         "SET work_mem = '64kB'; SELECT id, v % 3, count(*) FILTER (WHERE a > 100), max(a) FROM tb GROUP BY 1, 2" \
         "SELECT x, count(*) FROM (SELECT v % 10 x FROM tb WHERE false) s GROUP BY x"; do
    same_rows "flat groups: ${q:0:60}" "$q"
done
# A hash join writes its rows column by column and only the columns something above it reads.
for q in "SELECT count(*), sum(y.b) FROM ga x JOIN ga y ON x.t = y.t WHERE x.id < 300" \
         "SELECT x.id, y.c FROM ga x LEFT JOIN ga y ON x.b = y.c WHERE x.id < 500" \
         "SELECT x.id FROM ga x WHERE EXISTS (SELECT 1 FROM ga y WHERE y.t = x.t AND y.id > 19000)" \
         "SELECT x.id, x.d FROM ga x WHERE NOT EXISTS (SELECT 1 FROM ga y WHERE y.t = x.t AND y.id > 19900)" \
         "SELECT x.id FROM ga x WHERE x.b NOT IN (SELECT y.b FROM ga y WHERE y.id < 100)" \
         "SELECT x.id FROM ga x WHERE x.b NOT IN (SELECT y.b FROM ga y WHERE y.id < 100 AND y.b IS NOT NULL) AND x.id < 900" \
         "SELECT count(*), count(x.id), count(y.id), sum(y.c) FROM (SELECT * FROM ga WHERE id < 400) x FULL JOIN (SELECT * FROM ga WHERE id BETWEEN 300 AND 700) y ON x.b = y.b" \
         "SELECT x.a, y.d, count(*) FROM ga x JOIN ga y ON x.a = y.a AND x.id < y.id WHERE x.id < 60 AND y.id < 200 GROUP BY 1, 2" \
         "SELECT x.id, z.t FROM ga x JOIN ga y ON y.id = x.id + 1 JOIN ga z ON z.id = y.id + 1 WHERE x.id < 100" \
         "SELECT x.id, (SELECT max(y.f8) FROM ga y JOIN ga w ON w.id = y.id WHERE y.a = x.a AND w.d = x.d) FROM ga x WHERE x.id < 25" \
         "SELECT x.t, y.* FROM ga x RIGHT JOIN (SELECT * FROM ga WHERE id < 30) y ON x.c = y.c + 1000000007"; do
    same_rows "join columns: ${q:0:60}" "$q"
done
# A split: the largest scan cut into key ranges, its aggregate or top-n run per range and the runs combined.  Without
# shards the ranges run here one after the other, which debug_parallel_query forces as it forces Postgres' workers.
splitq() {   # splitq <port>: the rows of each query with the split forced
    run "$1" -v ON_ERROR_STOP=0 -At -c "SET debug_parallel_query = on" -c "SET max_parallel_workers_per_gather = 7" \
        -c "SHOW max_parallel_workers_per_gather" \
        -c "SELECT count(*), count(a), sum(b), min(a), max(a), min(b), max(b) FROM ga WHERE id % 3 = 1" \
        -c "SELECT a, count(*), sum(b), max(id) FROM ga GROUP BY a ORDER BY a" \
        -c "SELECT count(*), sum(n), sum(s) FROM (SELECT b % 997 g, count(*) n, sum(b) s FROM ga GROUP BY 1) x" \
        -c "SELECT id, b FROM ga ORDER BY b DESC, id LIMIT 7" \
        -c "SELECT id, t FROM ga WHERE id % 5 = 0 ORDER BY t, id LIMIT 4" \
        -c "SELECT count(*), sum(y.b) FROM ga x JOIN ga y ON x.t = y.t WHERE x.id < 3000" \
        -c "SELECT count(*), max(b) FROM ga WHERE id > 19990" \
        -c "SELECT count(*), sum(b) FROM ga WHERE id < 0" \
        -c "SET max_parallel_workers_per_gather = -1" 2>&1 | sed 's/^psql:[^E]*ERROR/ERROR/'
}
ok "$(splitq "$P")" "$(splitq "$PGP")" "a split's ranges combined: count, sum, min, max by groups, top-n, a join's probe side"

# hash_mem_multiplier: Postgres' setting, a hash aggregate's bound before it spills.
hm() {   # hm <port>: SHOW, a value, two refusals, and the same groups under a bound far below and far above them
    run "$1" -v ON_ERROR_STOP=0 -At -c "SHOW hash_mem_multiplier" -c "SET hash_mem_multiplier = 1.50" -c "SHOW hash_mem_multiplier" \
        -c "SET hash_mem_multiplier = 0.5" -c "SET hash_mem_multiplier = 'x'" -c "SET work_mem = '64kB'" \
        -c "SET hash_mem_multiplier = 1" -c "SELECT md5(string_agg(g::text || ':' || n || ':' || s, ',' ORDER BY g))
            FROM (SELECT b % 5000 g, count(*) n, sum(c) s FROM ga GROUP BY 1) x" -c "SET hash_mem_multiplier = 1000" \
        -c "SELECT md5(string_agg(g::text || ':' || n || ':' || s, ',' ORDER BY g))
            FROM (SELECT b % 5000 g, count(*) n, sum(c) s FROM ga GROUP BY 1) x" 2>&1 | sed 's/^psql:[^E]*ERROR/ERROR/'
}
ok "$(hm "$P")" "$(hm "$PGP")" "hash_mem_multiplier as Postgres keeps it, the groups the same under either bound"

# W4's point writes through the extended protocol: the rows, tags, errors and locks as Postgres', and a change a
# trigger, an index or a CHECK must see run by the executor.
PW="CREATE TABLE pw (id int PRIMARY KEY, k int, q int NOT NULL, b numeric(12,2), t text);
CREATE INDEX pw_k ON pw (k);
INSERT INTO pw SELECT g, g % 10, g, g / 4.0, 'r' || g FROM generate_series(1, 2000) g;
CREATE TABLE pwt (id int PRIMARY KEY, q int, n int DEFAULT 0);
CREATE FUNCTION pwt_count() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN NEW.n := OLD.n + 1; RETURN NEW; END \$\$;
CREATE TRIGGER pwt_n BEFORE UPDATE ON pwt FOR EACH ROW EXECUTE FUNCTION pwt_count();
INSERT INTO pwt SELECT g, g, 0 FROM generate_series(1, 10) g;
CREATE TABLE pwc (id int PRIMARY KEY, q int CHECK (q < 100));
INSERT INTO pwc VALUES (1, 1);
CREATE TABLE pwh (a int, b text);
CREATE TABLE pwd (id int PRIMARY KEY, n int DEFAULT 42, s text DEFAULT 'd');
CREATE TABLE pws (id serial PRIMARY KEY, v int);
CREATE TABLE pwf (id int PRIMARY KEY, r int REFERENCES pw (id));"
run "$P" -c "$PW" >/dev/null
run "$PGP" -c "$PW" >/dev/null
pw_run() {   # pw_run <port>: point writes and reads with \bind, the tags printed
    timeout 60 "$PGB/psql" -X -At -v ON_ERROR_STOP=0 "host=127.0.0.1 port=$1 user=postgres dbname=postgres" -f - <<'SQL' 2>&1 |
UPDATE pw SET q = q + $1, b = b * 2, t = t || $1::text WHERE id = $2 \bind 5 7 \g
SELECT id, q, b, t FROM pw WHERE id = 7;
UPDATE pw SET q = $1 WHERE id = $2 \bind 1 99999 \g
UPDATE pw SET q = NULL WHERE id = $1 \bind 8 \g
UPDATE pw SET k = $1 WHERE id = $2 \bind 42 9 \g
SELECT id, k FROM pw WHERE k = 42;
UPDATE pwt SET q = q + $1 WHERE id = $2 \bind 1 3 \g
SELECT id, q, n FROM pwt WHERE id = 3;
UPDATE pwc SET q = q + $1 WHERE id = $2 \bind 500 1 \g
SELECT q, t FROM pw WHERE id = $1 FOR UPDATE \bind 7 \g
SELECT q FROM pw WHERE id = $1 FOR UPDATE \bind 99999 \g
BEGIN;
UPDATE pw SET q = q + $1 WHERE id = $2 \bind 1 10 \g
ROLLBACK;
SELECT q FROM pw WHERE id = 10;
INSERT INTO pw VALUES ($1, $2, $3, $4, $5) \bind 3001 77 7 1.25 x \g
INSERT INTO pw (id, k, q) VALUES ($1, 77, $2), ($3, 77, $4) \bind 3002 1 3003 2 \g
INSERT INTO pw (id, q) VALUES ($1, $2) \bind 7 1 \g
INSERT INTO pw (id) VALUES ($1) \bind 3004 \g
SELECT id, k, q, b, t FROM pw WHERE k = 77 ORDER BY id;
INSERT INTO pwh VALUES ($1, $2) \bind 1 h \g
SELECT a, b FROM pwh;
INSERT INTO pwd (id) VALUES ($1) \bind 1 \g
SELECT id, n, s FROM pwd;
INSERT INTO pws (v) VALUES ($1) \bind 5 \g
INSERT INTO pws (v) VALUES ($1) \bind 6 \g
SELECT id, v FROM pws ORDER BY id;
INSERT INTO pwf VALUES ($1, $2) \bind 1 999999 \g
SQL
        sed 's/^psql:[^E]*ERROR/ERROR/'
}
pw_lock() {   # pw_lock <port>: one session holds a row FOR UPDATE and changes it; another's change waits and adds to it
    local port=$1 bg t0 t1
    timeout 60 "$PGB/psql" -X -At -q "host=127.0.0.1 port=$port user=postgres dbname=postgres" -f - >/dev/null 2>&1 <<'SQL' &
BEGIN;
SELECT q FROM pw WHERE id = $1 FOR UPDATE \bind 20 \g
SELECT pg_sleep(1.5);
UPDATE pw SET q = q + $1 WHERE id = $2 \bind 100 20 \g
COMMIT;
SQL
    bg=$!
    sleep 0.5
    t0=$(date +%s%N)
    printf 'UPDATE pw SET q = q + $1 WHERE id = $2 \\bind 1 20 \\g\n' |
        timeout 60 "$PGB/psql" -X -At "host=127.0.0.1 port=$port user=postgres dbname=postgres" -f - 2>&1
    t1=$(date +%s%N)
    wait "$bg"
    [ $(( (t1 - t0) / 1000000 )) -ge 700 ] && echo waited || echo "did not wait"
    run "$port" -At -c "SELECT q FROM pw WHERE id = 20"
}
p0=$("$BIN" stats db | sed -n 's/^db_point_statements://p')
a=$(pw_run "$P")
p1=$("$BIN" stats db | sed -n 's/^db_point_statements://p')
ok "$a" "$(pw_run "$PGP")" "point writes: rows, tags and errors, triggers, indexes, CHECK, defaults, serial and a foreign key as on Postgres"
ok "$(run "$P" -At -c "EXPLAIN SELECT id, k, q, b, t FROM pw WHERE k = 77" | grep -c 'pw_k')" 1 \
   "point writes: the inserted rows are read back through the index pw_k"
ok "$((p1 - p0))" "7" "point writes: two UPDATEs, a FOR UPDATE and four INSERTs that wrote ran without the executor"
a=$(pw_lock "$P")
ok "$a" "$(pw_lock "$PGP")" "point writes: a change waits for a row FOR UPDATE and adds to the newer row ($(echo $a))"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
