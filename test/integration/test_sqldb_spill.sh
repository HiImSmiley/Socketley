#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A write set past --max-tx-bytes / 8 moves to pages (sqldb_P61 8.4, P2): a transaction larger than --max-tx-bytes
# commits instead of ending with 54000, reads its own spilled rows by key, by scan and by index, keeps its savepoints,
# holds its row locks against another session, and its commit survives kill -9.  The values are Postgres 18.7's for
# the same statements.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write set refused with 54000 past --max-tx-bytes, or kept whole in memory (the worker's peak RSS)
#   * a spilled row its own transaction no longer sees, or sees in its older version (a1, a2, a4: a second UPDATE
#     over rows the first one spilled)
#   * an index scan over spilled index entries that misses or repeats rows (a3)
#   * ROLLBACK TO a savepoint that keeps the spilled rows after it, RELEASE that loses them (a5, a6, a7)
#   * a unique check or a duplicate key that passes over a spilled entry (the two 23505)
#   * a commit that applies the runs in the wrong order, or the in-memory changes before them (a8, a9, a10)
#   * a spilled run's pages that recovery does not read, or hands out again (the values after kill -9)
#   * a row lock that went to disk with its row and that another session then takes (55P03 under lock_timeout)
#   * a ROLLBACK of a spilled transaction that leaves any of its rows
#   * a write set that spills again every few hundred rows once its keys alone pass --max-tx-bytes / 8: over a
#     thousand runs, each passed over by its scans (db_spill_runs counts them: 96 after the fix, the bound is 200)
#   * an apply that, each time it waits for a page of a delta tree, reads the span's rows before that page again: the
#     span grows with --cache, so the INSERT of 1.2M rows took 16.7 s at 256M and 10.3 s at 32M (db_delta_rows_read
#     against db_spill_rows: each spilled row read once)
#   * a change in WITH over spilled rows refused with 54000, or whose other parts read the rows as it left them
#     instead of as they were when the statement began (w1-w5, by key, by index and by scan)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
# RSS under a sanitizer is its shadow, redzones and quarantine, which no bound written for Release holds.
ok_rss() { if build_sanitized; then echo "  not asserted under $(build_kind): $3 ($1)"; else ok "$@"; fi; }
. "$HERE/lib_sql.sh"

[ -n "$(psql_bin)" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sqldb_spill
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1979))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: write sets past --max-tx-bytes moved to pages ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync always --cache 32M --max-tx-bytes 96M -s \
    >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
# Each statement's answer, and its errors, in order; a script goes on past an error as a client's would.
run() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 300 "$(psql_bin)" -XAtq \
        "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" -f - 2>&1; }
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 300 "$(psql_bin)" -XAtq \
        "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" -c "$1" 2>&1; }
wpid() { "$BIN" stats db 2>/dev/null | sed -n 's/^pid://p'; }
line() { echo "$1" | grep "^$2|" | head -1; }

# 400k rows into a table that is not empty: the INSERT's write set (~220 MB) spills itself.
out=$(run <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, v int, u int UNIQUE, s text);
CREATE INDEX t_v ON t (v);
INSERT INTO t VALUES (0, 0, 0, '');
INSERT INTO t SELECT g, g, g, repeat('x', 100) FROM generate_series(1, 400000) g;
SELECT 's1', count(*), sum(v) FROM t;
SQL
)
ok "$(line "$out" s1)" "s1|400001|80000200000" "an INSERT of 400k rows past --max-tx-bytes 96M commits every row"
dbstat() { "$BIN" stats db 2>/dev/null | sed -n "s/^$1://p"; }
for i in $(seq 1 100); do
    [ "$(dbstat db_delta_rows_read)" -ge "$(dbstat db_spill_rows)" ] 2>/dev/null && break
    sleep 0.1
done
sr=$(dbstat db_spill_rows); dr=$(dbstat db_delta_rows_read)
echo "    $sr rows spilled, the apply read $dr of them, after $(dbstat db_apply_tries) tries"
ok "$( [ "${sr:-0}" -gt 0 ] && [ "$dr" = "$sr" ] && echo once || echo "$dr read of $sr")" once \
   "the commit's apply reads each spilled row once, though it waits for pages between"

out=$(run <<'SQL'
BEGIN;
UPDATE t SET v = v + 1;
UPDATE t SET v = v * 2, u = -u WHERE id % 2 = 0;
SELECT 'a1', count(*), sum(v), sum(u) FROM t;
SELECT 'a2', v, u FROM t WHERE id = 123456;
SELECT 'a3', count(*), sum(v) FROM t WHERE v BETWEEN 1000 AND 3000;
SELECT 'a4', id, v FROM t WHERE id > 399990 ORDER BY id DESC LIMIT 3;
SAVEPOINT a;
DELETE FROM t WHERE id > 150000;
SELECT 'a5', count(*) FROM t;
ROLLBACK TO a;
SELECT 'a6', count(*), sum(v) FROM t;
SAVEPOINT b;
DELETE FROM t WHERE id BETWEEN 1000 AND 1999;
RELEASE b;
SAVEPOINT c;
INSERT INTO t VALUES (2000000, 0, -2002, 'dup');
ROLLBACK TO c;
SAVEPOINT d;
INSERT INTO t VALUES (2, 0, 7, 'dup');
ROLLBACK TO d;
INSERT INTO t VALUES (1500, 7, 9999999, 'back');
SELECT 'a7', count(*), sum(v), sum(u) FROM t;
COMMIT;
SQL
)
echo "$out" | grep -q 'max-tx-bytes' && echo "    $(echo "$out" | grep -m1 'max-tx-bytes')"
ok "$(line "$out" a1)" "a1|400001|120001000002|-200000" "two UPDATEs of every row, the second over the first one's spilled rows"
ok "$(line "$out" a2)" "a2|246914|-123456" "a spilled row read by its key"
ok "$(line "$out" a3)" "a3|1501|3002000" "an index scan over spilled index entries"
ok "$(echo "$out" | grep '^a4|' | tr '\n' ' ')" "a4|400000|800002 a4|399999|400000 a4|399998|799998 " \
   "a descending scan over spilled rows"
ok "$(line "$out" a5)" "a5|150001" "a DELETE in a savepoint over spilled rows"
ok "$(line "$out" a6)" "a6|400001|120001000002" "ROLLBACK TO the savepoint brings the spilled rows back"
ok "$(echo "$out" | grep -c 'duplicate key value violates unique constraint')" 2 \
   "a duplicate of a spilled index entry and of a spilled row is refused"
ok "$(line "$out" a7)" "a7|399002|119998749509|9799499" "RELEASE keeps the savepoint's deletions; a deleted key inserted again"

check() { q "SELECT 'a8', count(*), sum(v), sum(u), sum(length(s)) FROM t; SELECT 'a9', count(*), sum(v) FROM t WHERE v BETWEEN 1000 AND 3000; SELECT 'a10', count(*) FROM t WHERE u < 0" | tr '\n' ' '; }
want="a8|399002|119998749509|9799499|39900004 a9|751|1626500 a10|199500 "
ok "$(check)" "$want" "the commit holds every change once, the index with it"
W=$(wpid)
hwm=$(( $(awk '/^VmHWM/{print $2}' "/proc/$W/status" 2>/dev/null || echo 0) / 1024 ))
echo "    the worker's peak RSS: ${hwm} MB (a write set of ~220 MB, --cache 32M)"
ok_rss "$([ "$hwm" -gt 0 ] && [ "$hwm" -lt 400 ] && echo bounded || echo "${hwm} MB")" bounded \
   "the write sets went to pages: the worker's peak stays under 400 MB, a third of the write set held in memory"

# Killed right after the commit, before a checkpoint: recovery applies the spilled runs from their pages.
kill -9 "$W"; sleep 0.3
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || { echo "  FAIL: the runtime does not answer after kill -9"; exit 1; }
ok "$(check)" "$want" "after kill -9 the spilled commit is there whole"

# A ROLLBACK of a spilled transaction leaves nothing.
run <<'SQL' >/dev/null
BEGIN;
UPDATE t SET v = 0, s = 'gone';
ROLLBACK;
SQL
ok "$(check)" "$want" "a ROLLBACK of a spilled UPDATE leaves every row as it was"

# The row locks went to disk with the rows: another session waits for them, not for the others.
( run <<SQL > "$T/a.out"
BEGIN;
UPDATE t SET v = v + 1 WHERE id <= 300000;
\! touch $T/a_ready
SELECT pg_sleep(4);
COMMIT;
SQL
) &
A=$!
for i in $(seq 1 300); do [ -e "$T/a_ready" ] && break; sleep 0.1; done
ok "$(q "SET lock_timeout = '300ms'; UPDATE t SET v = 0 WHERE id = 7" | grep -c 'lock timeout')" 1 \
   "a row the spilled transaction updated stays locked to another session (55P03)"
ok "$(q "SET lock_timeout = '300ms'; UPDATE t SET v = v WHERE id = 350000")" "" "a row it did not touch is not"
ok "$(q "SELECT v FROM t WHERE id = 7")" 8 "a reader sees the committed row meanwhile"
wait "$A"
ok "$(q "UPDATE t SET v = v + 100 WHERE id = 7 RETURNING v")" 109 "once it committed the row is free, its change there"
ok "$(q "SELECT count(*), sum(v) FROM t")" "399002|119999048611" "the spilled commit's change and the waiting one's both there"
# The keys of an UPDATE of every row outgrow --max-tx-bytes / 8 by themselves; the next spill still waits for that much
# more, so the runs stay few (a spill every few hundred rows wrote over a thousand, and the scan passed over each).
spill_runs() { "$BIN" stats db 2>/dev/null | sed -n 's/^db_spill_runs://p'; }
r0=$(spill_runs)
out=$(run <<'SQL'
BEGIN;
UPDATE t SET v = v + 1, s = s || 'z';
SELECT 'r1', count(*), sum(v) FROM t;
ROLLBACK;
SELECT 'r2', count(*), sum(v) FROM t;
SQL
)
r1=$(spill_runs)
ok "$(line "$out" r1)" "r1|399002|119999447613" "a scan over an UPDATE's spilled runs"
ok "$(line "$out" r2)" "r2|399002|119999048611" "and its ROLLBACK"
runs=$(( ${r1:-0} - ${r0:-0} ))
echo "    the UPDATE of every row wrote $runs runs"
ok "$( [ -n "$r0" ] && [ "$runs" -ge 1 ] && [ "$runs" -le 200 ] && echo few || echo "$runs runs ($r0 before)")" few \
   "the UPDATE of every row spills, to at most 200 runs"

# A change in WITH over rows the transaction spilled: the statement's other parts read them as they were before it.
out=$(run <<'SQL'
CREATE TABLE w (id int PRIMARY KEY, v int, s text);
CREATE INDEX w_v ON w (v);
INSERT INTO w SELECT g, g, repeat('y', 100) FROM generate_series(1, 200000) g;
BEGIN;
UPDATE w SET v = v + 1;
WITH u AS (UPDATE w SET v = v + 10 WHERE id BETWEEN 100 AND 109 RETURNING v) SELECT 'w1', (SELECT count(*) FROM u), (SELECT sum(v) FROM u), (SELECT sum(v) FROM w WHERE id BETWEEN 100 AND 109);
SELECT 'w2', sum(v) FROM w WHERE id BETWEEN 100 AND 109;
WITH u AS (UPDATE w SET v = -1 WHERE id = 105 RETURNING v) SELECT 'w3', (SELECT v FROM u), (SELECT v FROM w WHERE id = 105);
WITH d AS (DELETE FROM w WHERE id BETWEEN 200 AND 204 RETURNING v) SELECT 'w4', (SELECT sum(v) FROM d), (SELECT count(*) FROM w WHERE id BETWEEN 200 AND 204), (SELECT count(*) FROM w WHERE v BETWEEN 201 AND 205);
WITH u AS (UPDATE w SET v = v * 2 WHERE id > 199995 RETURNING id, v) SELECT 'w5', string_agg(w.id || ':' || w.v || '>' || u.v, ',' ORDER BY w.id) FROM w JOIN u USING (id);
SELECT 'w6', count(*), sum(v) FROM w;
COMMIT;
SELECT 'w7', count(*), sum(v) FROM w;
SQL
)
echo "$out" | grep -q 'max-tx-bytes' && echo "    $(echo "$out" | grep -m1 'max-tx-bytes')"
ok "$(line "$out" w1)" "w1|10|1155|1055" "a change in WITH over spilled rows; a scan beside it reads them as before it"
ok "$(line "$out" w2)" "w2|1155" "the next statement reads the change"
ok "$(line "$out" w3)" "w3|-1|116" "a read by key beside the change reads the spilled row as before it"
ok "$(line "$out" w4)" "w4|1015|5|5" "a DELETE in WITH over spilled rows; key and index scans beside it still find them"
ok "$(line "$out" w5)" "w5|199996:199997>399994,199997:199998>399996,199998:199999>399998,199999:200000>400000,200000:200001>400002" \
   "a join of the change with its table pairs each spilled row before it with after it"
ok "$(line "$out" w6)" "w6|199995|20001298963" "the transaction sees every change of the WITH statements"
ok "$(line "$out" w7)" "w7|199995|20001298963" "and commits them"
echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
