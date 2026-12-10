#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A query's split over the shards (sqldb_P61 13.x): a runtime of four shards cuts a large scan into key ranges, runs the
# ranges past the first on the shards that mirror the database, at the asking shard's snapshot, and combines what
# they send back; every answer is the one the query gives unsplit.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a range run elsewhere over the whole table, or over another range, its rows counted twice or not at all
#   * partial states combined wrong: a count's or sum's ranges replaced instead of added, a min or max of one range
#   * a top-n's ranges taken in the order they came, not ordered again
#   * a range read at the other shard's newest state instead of the asking snapshot: a REPEATABLE READ transaction
#     sees rows committed after its snapshot
#   * no range ever run elsewhere (every split answered here), or one run for a volatile query
#   * a statement after another in one query string kept home, or sent with the whole string's text
#   * a cancel (statement_timeout) that leaves the shards' ranges running or the runtime unable to answer
#   * the whole tree cut for a range of a few leaves (a prepared BETWEEN $1 AND $2): db_splits counts it
#   * a far shard that prepares a range against its mirror's older catalog: the range is refused (relation does not
#     exist, or a catalog changed meanwhile) and the asking shard runs it itself
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_split_shards
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a query's split over the shards ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql sp -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1

stat_sum() { "$BIN" stats sp 2>/dev/null | awk -F: -v k="$1" '$1 == k { s += $2 } END { print s + 0 }'; }
q() { SQL_PSQL_TIMEOUT=120 sql_psql "$P" app app-pw r "$@"; }

sql_psql "$P" app app-pw postgres "CREATE DATABASE r" >/dev/null
q "CREATE TABLE ga (id int PRIMARY KEY, a int, b int NOT NULL, t text)" \
  "INSERT INTO ga SELECT g, g % 7, (g * 7919) % 100003, 'v' || (g % 1000) FROM generate_series(1, 120000) g" \
  "ANALYZE ga" >/dev/null
ok "$(q "SELECT count(*) FROM ga")" 120000 "the table holds its rows"
# A connection on each shard asks for its mirror.
# Only these clients are waited for: the daemon is a job of this shell too.
pids=()
for _ in $(seq 1 24); do q "SELECT 1" >/dev/null & pids+=($!); done
wait "${pids[@]}"
sleep 1

QUERIES=(
    "SELECT count(*), count(a), sum(b), min(a), max(a), min(b), max(b) FROM ga WHERE id % 3 = 1"
    "SELECT a, count(*), sum(b), max(id) FROM ga GROUP BY a ORDER BY a"
    "SELECT count(*), sum(n), sum(s) FROM (SELECT b % 997 g, count(*) n, sum(b) s FROM ga GROUP BY 1) x"
    "SELECT id, b FROM ga ORDER BY b DESC, id LIMIT 7"
    "SELECT id, t FROM ga WHERE id % 5 = 0 ORDER BY t, id LIMIT 4"
    "SELECT count(*), sum(y.b) FROM ga x JOIN (SELECT * FROM ga WHERE id < 50) y ON x.t = y.t"
    "SELECT count(*), max(b) FROM ga WHERE id > 119990"
)
before=$(stat_sum db_ranges_run_elsewhere)
for i in "${!QUERIES[@]}"; do
    want=$(q "SET max_parallel_workers_per_gather = 0" "${QUERIES[$i]}")
    bad=""
    for _ in 1 2 3 4 5 6 7 8; do
        got=$(q "SET max_parallel_workers_per_gather = 3" "${QUERIES[$i]}")
        [ "$got" = "$want" ] || bad="$got"
    done
    ok "${bad:-same}" same "query $((i + 1)) split over the shards answers as unsplit: ${QUERIES[$i]:0:70}"
done
after=$(stat_sum db_ranges_run_elsewhere)
ok "$([ "$after" -gt "$before" ] && echo yes || echo "no ($before -> $after)")" yes "ranges ran on other shards"
ok "$([ "$(stat_sum db_ranges_run_for_others)" -ge "$((after - before))" ] && echo yes || echo no)" yes \
    "each range sent back was run for the asking shard"

# REPEATABLE READ: the ranges read the asking snapshot while rows commit beside it.
rr_bad=""
for k in 1 2 3 4 5 6; do
    ( sleep 0.5; q "INSERT INTO ga SELECT g, 1, 1, 'n' FROM generate_series($((200000 + k * 1000)), $((200000 + k * 1000 + 499))) g" >/dev/null ) &
    ins=$!
    out=$(q "SET max_parallel_workers_per_gather = 3" "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY" \
            "SELECT count(*), sum(b) FROM ga" "SELECT pg_sleep(1.2)" "SELECT count(*), sum(b) FROM ga" "COMMIT" | grep '|')
    wait "$ins"
    [ "$(echo "$out" | sed -n 1p)" = "$(echo "$out" | sed -n 2p)" ] || rr_bad="$out"
done
ok "${rr_bad:-same}" same "a REPEATABLE READ transaction's split reads its snapshot while rows commit beside it"
ok "$(q "SELECT count(*) FROM ga")" 123000 "the rows committed beside it are there after"

# A statement among others in one query string goes to the shards with its own text.
m0=$(stat_sum db_ranges_run_elsewhere)
ok "$(q "SET max_parallel_workers_per_gather = 3; SELECT count(*), sum(b) FROM ga WHERE id % 2 = 0")" \
   "$(q "SET max_parallel_workers_per_gather = 0; SELECT count(*), sum(b) FROM ga WHERE id % 2 = 0")" \
   "a split statement after another in one query string answers as unsplit"
ok "$([ "$(stat_sum db_ranges_run_elsewhere)" -gt "$m0" ] && echo yes || echo no)" yes \
   "its ranges ran on other shards"

# A volatile query is not sent to other shards.
v0=$(stat_sum db_ranges_run_elsewhere)
q "SET max_parallel_workers_per_gather = 3" "SELECT count(*) FROM ga WHERE random() >= 0" >/dev/null
ok "$(stat_sum db_ranges_run_elsewhere)" "$v0" "a volatile query's ranges run where it was asked"

# A prepared range of 100 rows over 300k (the generic plan expects 2/9 of the table, past the split's 50k rows) reads a
# leaf or two: it runs where it was asked, while the same statement over the whole table is still cut. It is sent the
# way drivers send it, Parse once and Bind per run (a SQL EXECUTE carries no text the shards could run).
q "CREATE TABLE gb (id int PRIMARY KEY, b int NOT NULL)" \
  "INSERT INTO gb SELECT g, g::bigint * 7919 % 100003 FROM generate_series(1, 300000) g" "ANALYZE gb" >/dev/null
qx() {   # qx <workers> <lo hi>...: the range statement parsed once and bound per pair, over the extended protocol
    local w=$1; shift
    { echo "SET max_parallel_workers_per_gather = $w;"
      echo 'SELECT count(*), sum(b) FROM gb WHERE id BETWEEN $1 AND $2 \parse r'
      while [ $# -ge 2 ]; do echo "\\bind_named r $1 $2 \\g"; shift 2; done; } |
        PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 120 "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
            "host=127.0.0.1 port=$P user=app dbname=r sslmode=disable" -f - 2>&1
}
SMALL="150000 150099 1 100 299901 300000 299901 400000 1 100 150000 150099"
s0=$(stat_sum db_splits); e0=$(stat_sum db_ranges_run_elsewhere)
small=$(qx 3 $SMALL)
ok "$(stat_sum db_splits)" "$s0" "a prepared range of 100 rows is not cut into ranges"
ok "$(stat_sum db_ranges_run_elsewhere)" "$e0" "none of it runs on another shard"
ok "$small" "$(qx 0 $SMALL)" "its answers are the unsplit ones"
ok "$(echo "$small" | sed -n 1p)" "100|$(q "SELECT sum(b) FROM gb WHERE id BETWEEN 150000 AND 150099")" \
   "the first range counts its 100 rows"
# Every shard reads the database, as its owner or on a ready mirror: a range a shard refuses asks for its mirror.
reading() {
    "$BIN" stats sp 2>/dev/null | awk -F'[: ]' '($1 == "owns" || $1 == "mirrors_ready") && $3 ~ /(^|,)r(,|$)/ && !($2 in s) { s[$2] = 1; n++ }
                                               END { print n + 0 }'
}
for _ in $(seq 1 20); do [ "$(reading)" = 4 ] && break; qx 3 1 300000 >/dev/null; done
ok "$(reading)" 4 "every shard reads the database"
# A catalog change just before: no session runs on the far shards after it, so their mirrors read the older catalog
# until a range comes, which reads the owner's as a session's statement does.
q "CREATE TABLE gc (x int)" >/dev/null
s0=$(stat_sum db_splits); e0=$(stat_sum db_ranges_run_elsewhere); r0=$(stat_sum db_ranges_refused)
WHOLE="1 300000 100001 300000 1 300000 100001 300000"
whole=$(qx 3 $WHOLE)
ok "$(stat_sum db_splits)" "$((s0 + 4))" "the same statement over the whole table is cut into ranges, each run"
refused=$(($(stat_sum db_ranges_refused) - r0))
[ "$refused" = 0 ] || refused="$refused ($("$BIN" stats sp 2>/dev/null | grep -m1 '^db_ranges_refused_last'))"
ok "$refused" 0 "no shard refuses a range for a catalog older than the asking snapshot's"
ok "$([ "$(stat_sum db_ranges_run_elsewhere)" -gt "$e0" ] && echo yes || echo no)" yes \
   "and its ranges run on the other shards"
ok "$whole" "$(qx 0 $WHOLE)" "its answers are the unsplit ones"

# A cancel ends it with 57014; the runtime answers the next query as before.
out=$(q "SET max_parallel_workers_per_gather = 3" "SET statement_timeout = 1" \
        "SELECT count(*) FROM ga x JOIN ga y ON x.t = y.t" 2>&1)
ok "$(echo "$out" | grep -c 'canceling statement due to statement timeout')" 1 "statement_timeout ends a split query"
ok "$(q "SET max_parallel_workers_per_gather = 3" "SELECT count(*), sum(b) FROM ga WHERE id <= 120000")" \
   "$(q "SET max_parallel_workers_per_gather = 0" "SELECT count(*), sum(b) FROM ga WHERE id <= 120000")" \
   "the next split query after it answers as unsplit"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
