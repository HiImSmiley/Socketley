#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# The plans of the benchmark's queries (sqldb_P61 §13 db_plan, W5-W8) on their schemas at a small scale: each one's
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
#   * EXPLAIN without the Hash node Postgres shows over a hash join's inner side (tools draw the plan from it)
#   * any of them answering other rows than Postgres (the plan is wrong, not just slow)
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

echo "=== Integration: the plans of W5-W8 and their rows against Postgres ==="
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
for k in w5_point w6_range w6_order_limit w7_join2 w7_join3 w7_join2_point w8_group_10 w8_group_10k w8_count_distinct w8_order_limit; do
    same_rows "$k" "${Q[$k]}"
done

# W7 with its index on the join key: a point join reaches orders through it, a join of every customer still hashes.
run "$P" -c "CREATE INDEX w7_o_cust ON w7_orders (o_custkey)" -c "ANALYZE w7_orders" >/dev/null
run "$PGP" -c "CREATE INDEX w7_o_cust ON w7_orders (o_custkey)" -c "ANALYZE w7_orders" >/dev/null
plan w7_join2_indexed "${Q[w7_join2]}" 'Hash Join' '!Nested Loop'
plan w7_join2_point_indexed "${Q[w7_join2_point]}" '^Nested Loop' 'Index Scan using w7_o_cust' '!Seq Scan'
plan w7_join3_indexed "${Q[w7_join3]}" 'Index Scan using w7_o_cust' 'Index Scan using w7_lineitem_pkey' '!Seq Scan on w7_orders'
for k in w7_join2 w7_join3 w7_join2_point; do
    same_rows "${k}_indexed" "${Q[$k]}"
done

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
