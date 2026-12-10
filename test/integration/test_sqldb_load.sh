#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# COPY into an empty table, loaded from the bottom (sqldb_P61 8.10, W9): the rows fill leaves straight into new
# pages, the index entries are sorted in runs, and the commit names the trees once their pages are synced.  A load
# is whole or gone across kill -9, no other session sees it before its commit, and the worker stays within its cache
# and 1 GiB.  CREATE INDEX, CREATE UNIQUE INDEX, ADD PRIMARY KEY and pg_restore go the same way.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a COPY's rows kept in the write set: 1M rows at --max-tx-bytes 64M refused with 54000 (~500 B a row)
#   * a loaded tree that loses, repeats or misorders rows (the count, the sum, the index's answers against a scan's)
#   * a load another session reads before its commit, or a writer that changes its table meanwhile (lost rows)
#   * a load a ROLLBACK, or a ROLLBACK TO a savepoint before it, leaves behind
#   * the session's own reads and changes over its load in the same transaction
#   * a committed load whose pages recovery hands out again (killed after the answer, before any checkpoint)
#   * a load killed before its commit that leaves rows, or pages that break the loads after it
#   * a checkpoint during a load that records its pages as used, so the next start leaks or reuses them wrongly
#   * a load held in memory: the worker's peak past its cache and 1 GiB
#   * an index built over a loaded table that misses rows; a repeated value under CREATE UNIQUE INDEX let through
#   * ADD PRIMARY KEY's rewrite of a table without one; pg_dump -Fc and pg_restore of a loaded table
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(psql_bin)" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sqldb_load
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1977))
# A fifth under a sanitizer, which runs the load tens of times slower: 100 MB still past --max-tx-bytes 64M, k still repeats.
N=${LOAD_ROWS:-$(build_sanitized && echo 200000 || echo 1000000)}

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: COPY into an empty table, loaded from the bottom ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync always --cache 64M --max-tx-bytes 64M -s \
    >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout "${2:-300}" "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
        "host=127.0.0.1 port=$P user=app dbname=${3:-postgres} sslmode=disable" -c "$1" 2>&1; }
script() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 300 "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
        "host=127.0.0.1 port=$P user=app dbname=${2:-postgres} sslmode=disable" -f "$1" 2>&1; }
wpid() { "$BIN" stats db 2>/dev/null | sed -n 's/^pid://p'; }
restart() {
    local w; w=$(wpid); [ -n "$w" ] && kill -9 "$w"
    sleep 0.3
    "$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
    sql_ready "$P"
}

# rows <first> <last>: W9's shape, ids in order.
rows() { awk -v a="$1" -v b="$2" 'BEGIN { for (i = a; i <= b; i++)
    printf "%d\t%d\tname %d of the load\t2020-%02d-%02d\n", i, (i * 7919) % 100003, i, i % 12 + 1, i % 28 + 1 }'; }
rows 1 "$N" > "$T/rows.tsv"
rows $((N + 1)) $((N + 1000)) > "$T/more.tsv"
SUM=$(( N * (N + 1) / 2 ))
check() { q "SELECT count(*) || ' ' || coalesce(sum(id), 0) || ' ' || count(DISTINCT id) FROM $1"; }

# The load itself, past a write set's bound, read back and through an index built over it.
q "CREATE TABLE w (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
W0=$(awk '/^VmHWM/{print $2}' "/proc/$(wpid)/status")
s=$(date +%s%N)
out=$(q "\\copy w FROM '$T/rows.tsv'")
ms=$(( ($(date +%s%N) - s) / 1000000 ))
peak=$(( ($(awk '/^VmHWM/{print $2}' "/proc/$(wpid)/status") - W0) / 1024 ))
echo "    COPY of $N rows: ${ms} ms, the worker's peak ${peak} MB over its start${out:+, $out}"
ok "$(check w)" "$N $SUM $N" "a COPY of $N rows past --max-tx-bytes 64M commits every row once"
if build_sanitized; then echo "  not asserted under $(build_kind): the load's peak (${peak} MB), the sanitizer's shadow and quarantine"
else ok "$([ "$peak" -lt $((64 + 1024)) ] && echo within || echo "${peak} MB")" within "the load's peak stays within the cache and 1 GiB"; fi
ok "$(q "SELECT id, k, name, d FROM w WHERE id IN (1, $((N / 2)), $N) ORDER BY id" | tr '\n' ' ')" \
   "$(rows 1 1 | tr '\t' '|') $(rows $((N / 2)) $((N / 2)) | tr '\t' '|') $(rows "$N" "$N" | tr '\t' '|') " \
   "rows read by key at its start, middle and end"
ok "$(q "CREATE INDEX w_k ON w (k)")" "" "CREATE INDEX over $N loaded rows, past --max-tx-bytes"
ok "$(q "SET enable_seqscan = off; SELECT count(*), sum(id) FROM w WHERE k BETWEEN 100 AND 5000")" \
   "$(q "SET enable_indexscan = off; SET enable_bitmapscan = off; SELECT count(*), sum(id) FROM w WHERE k BETWEEN 100 AND 5000" | tail -1)" \
   "CREATE INDEX over the loaded table finds what a scan finds"
out=$(q "CREATE UNIQUE INDEX w_k_unique ON w (k)")
ok "$(echo "$out" | grep -c 'could not create unique index "w_k_unique"')|$(echo "$out" | grep -c 'Key (k)=(.*) is duplicated.')" "1|1" \
   "CREATE UNIQUE INDEX over values that repeat fails as its load is sealed, naming the value"
ok "$(q "CREATE UNIQUE INDEX w_name ON w (name)")" "" "CREATE UNIQUE INDEX over $N distinct values, past --max-tx-bytes"
ok "$(q "SELECT id FROM w WHERE name = 'name $((N - 3)) of the load'")" "$((N - 3))" "CREATE UNIQUE INDEX over distinct values"

# A table with two indexes already there loads them with it.
q "CREATE TABLE w2 (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
q "CREATE INDEX w2_k ON w2 (k)" >/dev/null; q "CREATE INDEX w2_name ON w2 (name)" >/dev/null
q "\\copy w2 FROM '$T/rows.tsv'" >/dev/null
ok "$(check w2)" "$N $SUM $N" "a COPY into a table with two indexes commits every row"
ok "$(q "SET enable_seqscan = off; SELECT count(*), sum(id) FROM w2 WHERE k < 3000" | tail -1)" \
   "$(q "SELECT count(*), sum(id) FROM w WHERE k < 3000")" "its index on k answers as the table does"
ok "$(q "SET enable_seqscan = off; SELECT id FROM w2 WHERE name = 'name 777 of the load'" | tail -1)" 777 "its index on name finds a row"

# ROLLBACK and ROLLBACK TO leave nothing; the session reads and changes its own load.
q "CREATE TABLE r (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
printf "BEGIN;\n\\\\copy r FROM '%s'\nROLLBACK;\n" "$T/rows.tsv" > "$T/rb.sql"
script "$T/rb.sql" >/dev/null
ok "$(check r)" "0 0 0" "a ROLLBACK after the load leaves no row"
cat > "$T/sp.sql" <<SQL
BEGIN;
\\copy r FROM '$T/rows.tsv'
SAVEPOINT s;
\\copy r FROM '$T/more.tsv'
SELECT count(*) FROM r;
ROLLBACK TO s;
SELECT count(*) FROM r;
UPDATE r SET k = -1 WHERE id <= 10;
DELETE FROM r WHERE id > $((N - 5));
INSERT INTO r VALUES ($((N + 7)), 0, 'after', '2021-01-01');
SELECT count(*), sum(k) FILTER (WHERE k < 0) FROM r;
COMMIT;
SQL
ok "$(script "$T/sp.sql" | tr '\n' ' ')" "$((N + 1000)) $N $((N - 4))|-10 " \
   "the session reads its load, a ROLLBACK TO undoes the COPY after the savepoint, UPDATE and DELETE go over the load"
ok "$(q "SELECT count(*), sum(k) FILTER (WHERE k < 0), max(id) FROM r")" "$((N - 4))|-10|$((N + 7))" "and that is what commits"

# Another session during the load: it reads nothing of it, and its insert waits for the commit rather than racing it.
q "CREATE TABLE c (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
printf "BEGIN;\n\\\\copy c FROM '%s'\nSELECT pg_sleep(8);\nCOMMIT;\n" "$T/rows.tsv" > "$T/slow.sql"
script "$T/slow.sql" > "$T/slow.out" 2>&1 &
L=$!
seen=""
for i in $(seq 1 4); do
    sleep 0.25
    seen="$seen $(q "SELECT count(*) FROM c" 10)"
done
# Begun once the load holds its table: it waits, and goes in once the load is committed.
q "INSERT INTO c VALUES ($((N + 9)), 0, 'late', '2021-01-01')" 60 > "$T/late.out" 2>&1 &
I=$!
for i in $(seq 1 8); do
    sleep 0.25
    seen="$seen $(q "SELECT count(*) FROM c" 10)"
done
wait "$L"; wait "$I"
[ -s "$T/late.out" ] && sed 's/^/    late: /' "$T/late.out" | head -3
ok "$(echo "$seen" | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')" "0 " "another session reads no row of the load before its commit"
ok "$(check c)" "$((N + 1)) $((SUM + N + 9)) $((N + 1))" "an insert during the load waits for its commit, and both stand"

# kill -9: during the load, after it with no commit, after a checkpoint taken while it ran, after its answer.
q "CREATE TABLE k (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
q "CREATE INDEX k_k ON k (k)" >/dev/null
printf "BEGIN;\n\\\\copy k FROM '%s'\nSELECT pg_sleep(30);\nCOMMIT;\n" "$T/rows.tsv" > "$T/hold.sql"
gone=1
for when in during held checkpointed; do
    script "$T/hold.sql" > /dev/null 2>&1 &
    H=$!
    if [ "$when" = during ]; then sleep "0.$((RANDOM % 5 + 3))"
    else
        for i in $(seq 1 600); do [ "$(q "SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(30)%'" 5)" = 1 ] && break; sleep 0.1; done
        [ "$when" = checkpointed ] && "$BIN" db checkpoint >/dev/null 2>&1
    fi
    restart || { gone=0; echo "    the runtime does not answer after the kill ($when)"; }
    wait "$H" 2>/dev/null
    got=$(check k)
    echo "    killed $when the load: $got"
    [ "$got" = "0 0 0" ] || gone=0
done
ok "$gone" 1 "a load killed during its COPY, before its commit, or after a checkpoint taken meanwhile leaves no row"
q "\\copy k FROM '$T/rows.tsv'" >/dev/null
restart || echo "    the runtime does not answer after the kill"
ok "$(check k)" "$N $SUM $N" "a load killed after its answer, before any checkpoint, is whole after the restart"
# Pages recovery handed out again would show here: more loads and changes over the database, then everything read.
q "CREATE TABLE after (id int PRIMARY KEY, k int, name text, d date)" >/dev/null
q "\\copy after FROM '$T/rows.tsv'" >/dev/null
q "INSERT INTO k SELECT id + $N, k, name, d FROM after WHERE id <= 20000" >/dev/null
q "UPDATE k SET name = 'changed' WHERE id % 1000 = 0" >/dev/null
restart || echo "    the runtime does not answer after the kill"
ok "$(check k)|$(check after)" "$((N + 20000)) $(( (N + 20000) * (N + 20001) / 2 )) $((N + 20000))|$N $SUM $N" \
   "loads, inserts and updates after the recovered load leave every table whole"
ok "$(q "SET enable_seqscan = off; SELECT count(*), sum(id) FROM k WHERE k BETWEEN 7 AND 9000" | tail -1)" \
   "$(q "SET enable_indexscan = off; SET enable_bitmapscan = off; SELECT count(*), sum(id) FROM k WHERE k BETWEEN 7 AND 9000" | tail -1)" \
   "and the loaded index agrees with the table"

# ADD PRIMARY KEY rewrites a table without one; pg_dump -Fc and pg_restore bring a loaded table over.
q "CREATE TABLE h (id int, k int, name text, d date)" >/dev/null
ok "$(q "\\copy h FROM '$T/rows.tsv'")|$(check h)" "|$N $SUM $N" "a COPY into a table without a primary key loads its rows by row id"
ok "$(q "ALTER TABLE h ADD PRIMARY KEY (k, id)")" "" "ADD PRIMARY KEY over $N loaded rows, past --max-tx-bytes"
ok "$(check h)|$(q "SELECT count(*) FROM (SELECT id FROM h ORDER BY k, id LIMIT 5) x")" "$N $SUM $N|5" "ADD PRIMARY KEY rewrites a loaded table without one"
out=$(q "ALTER TABLE h DROP CONSTRAINT h_pkey; ALTER TABLE h ADD PRIMARY KEY (k)")
ok "$(echo "$out" | grep -c 'could not create unique index "h_pkey"')" 1 "ADD PRIMARY KEY over repeated values fails"
q "DROP TABLE h" >/dev/null
why=$(pg_dump_unfit); [ -z "$why" ] && why=$(pg_dump_unfit pg_restore)
if [ -n "$why" ]; then
    echo "  SKIP: pg_dump -Fc and pg_restore of the loaded table: $why"
else
    q "CREATE DATABASE src" >/dev/null
    q "CREATE TABLE big (id int PRIMARY KEY, k int, name text, d date)" 30 src >/dev/null
    q "\\copy big FROM '$T/rows.tsv'" 300 src >/dev/null
    q "CREATE INDEX big_k ON big (k)" 300 src >/dev/null
    PGPASSWORD=app-pw timeout 600 "$(pg_tool pg_dump)" "host=127.0.0.1 port=$P user=app dbname=src sslmode=disable" -Fc -f "$T/big.dump" 2>"$T/dump.err"
    rc=$?
    ok "$rc" 0 "pg_dump -Fc of the loaded table"
    [ "$rc" = 0 ] || head -5 "$T/dump.err" | sed 's/^/    /'
    q "CREATE DATABASE dst" >/dev/null
    s=$(date +%s%N)
    err=$(PGPASSWORD=app-pw timeout 900 "$(pg_tool pg_restore)" -d "host=127.0.0.1 port=$P user=app dbname=dst sslmode=disable" "$T/big.dump" 2>&1 | head -3)
    ms=$(( ($(date +%s%N) - s) / 1000000 ))
    echo "    pg_restore of $N rows: ${ms} ms"
    ok "${err:-none}" none "pg_restore of the dump"
    ok "$(q "SELECT count(*) || ' ' || sum(id) || ' ' || md5(string_agg(name, ',' ORDER BY id)) FROM big" 300 dst)" \
       "$(q "SELECT count(*) || ' ' || sum(id) || ' ' || md5(string_agg(name, ',' ORDER BY id)) FROM big" 300 src)" \
       "what pg_restore restored is the source's"
fi

# ANALYZE waits for a DDL that holds its table and reads the table again after it, as a stale row of it written by the
# automatic ANALYZE after the big COPY undid ADD PRIMARY KEY's rewrite.
q "CREATE TABLE an (id int, v int)" >/dev/null
q "INSERT INTO an SELECT g, g FROM generate_series(1, 1000) g" >/dev/null
printf 'BEGIN;\nALTER TABLE an ADD COLUMN extra int DEFAULT 7;\nSELECT pg_sleep(3);\nCOMMIT;\n' > "$T/ddl.sql"
printf 'BEGIN;\nANALYZE an;\nSELECT pg_sleep(4);\nCOMMIT;\n' > "$T/an.sql"
script "$T/ddl.sql" > "$T/ddl.out" &
a=$!
sleep 1
script "$T/an.sql" > "$T/an.out" &
b=$!
wait "$a" "$b"
ok "$(q "SELECT count(*), sum(extra) FROM an")" "1000|7000" "an ANALYZE begun during an ALTER TABLE commits after it without undoing it"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
