#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# REPEATABLE READ blocks whose snapshot was taken before another session rewrote a table (VACUUM FULL, CLUSTER,
# REINDEX, an index made or dropped, a type change) and that read it after: their answers against Postgres 19's, on
# one shard and on four; then writes and DDL in such blocks, and DDL in a block whose snapshot is older than rows
# other sessions committed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a block reading the table or index tree a rewrite made after its snapshot, which holds none of its rows: the
#     table read as empty after VACUUM FULL or CLUSTER, an index read as empty after REINDEX, where Postgres' rewrites
#     keep each row's visibility
#   * an index made after the snapshot used by its plans (it has no entries the snapshot sees)
#   * a write in such a block going to the tree the rewrite replaced (rows lost with it), or finding no rows and
#     reporting UPDATE 0: refused with 40001 instead, the answer REPEATABLE READ gives to a concurrent change
#   * a DDL in a block reading the rows with the block's snapshot: CREATE INDEX without the rows committed after it,
#     a CHECK constraint taken over a row that breaks it, a type change after another session's VACUUM FULL that
#     empties the table -- Postgres reads the newest rows under the DDL's lock
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }

daemon_isolate sqldb_rr_rewrites
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 2111))
P4=$((SL_PORT_BASE + 2112))
PGP=$((SL_PORT_BASE + 2113))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: REPEATABLE READ blocks across other sessions' rewrites ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db1 -p "$P1" --users "$T/users" --dir "$T/db1" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql db4 -p "$P4" --users "$T/users" --dir "$T/db4" --fsync never --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime with 4 shards did not start"; exit 1; }
sql_ready "$P1" && sql_ready "$P4" || { echo "  FAIL: the runtime does not answer"; exit 1; }

cat > "$T/rr.py" <<'PY'
import psycopg, sys, threading
port, part = int(sys.argv[1]), sys.argv[2]
def conn(): return psycopg.connect("host=127.0.0.1 port=%d user=postgres password=postgres dbname=postgres sslmode=disable" % port, autocommit=True, prepare_threshold=None)
c0 = conn()
def table():
    c0.execute("DROP TABLE IF EXISTS t"); c0.execute("CREATE TABLE t (id int PRIMARY KEY, a int, b text)")
    c0.execute("INSERT INTO t SELECT g, g % 100, 'x' FROM generate_series(1, 2000) g"); c0.execute("CREATE INDEX t_a ON t (a)")
    c0.execute("DELETE FROM t WHERE id % 10 = 0")
def block():
    s = conn(); s.execute("BEGIN ISOLATION LEVEL REPEATABLE READ"); s.execute("SELECT 1"); return s
def first(s, q):
    try:
        r = s.execute(q); return r.statusmessage + (' ' + str(tuple(r.fetchone())) if r.description else '')
    except Exception as e:
        return 'error ' + (e.sqlstate or '')
if part == 'reads':
    # Six blocks each, their snapshot before the rewrite, read with an index and without.
    for ddl in ["VACUUM FULL t", "CLUSTER t USING t_pkey", "CLUSTER t USING t_a", "REINDEX TABLE t", "REINDEX INDEX t_a",
                "DROP INDEX t_a", "CREATE INDEX t_a2 ON t (a, id)", "CREATE INDEX t_b ON t (b, a)",
                "ALTER TABLE t ADD COLUMN z int DEFAULT 1", "ALTER TABLE t ALTER COLUMN a TYPE bigint"]:
        table()
        ss = [block() for _ in range(6)]
        c0.execute("INSERT INTO t VALUES (100001, 42, 'late')")
        d = conn(); th = threading.Thread(target=lambda: d.execute(ddl)); th.start(); th.join(10)
        out = set()
        for s in ss:
            s.execute("SET LOCAL enable_seqscan = off")
            out.add('%s %s %s' % (first(s, "SELECT count(*), sum(id) FROM t WHERE a = 42"),
                                  first(s, "SELECT count(*), sum(a) FROM t WHERE b = 'x'"), first(s, "SELECT count(*), sum(a) FROM t")))
            s.execute("ROLLBACK"); s.close()
        th.join(); d.close()
        print('%s: %s' % (ddl, ' | '.join(sorted(out))))
else:
    # A write or a DDL in a block whose snapshot is older than another session's VACUUM FULL or insert.
    for w, before in [("UPDATE t SET a = a + 1 WHERE id <= 10", "VACUUM FULL t"), ("DELETE FROM t WHERE id <= 10", "VACUUM FULL t"),
                      ("SELECT count(*) FROM (SELECT * FROM t WHERE id <= 10 FOR UPDATE) x", "CLUSTER t USING t_pkey"),
                      ("INSERT INTO t VALUES (100002, 1, 'n')", "VACUUM FULL t"),
                      ("UPDATE t SET a = a + 1 WHERE id <= 10", "REINDEX TABLE t"),
                      ("ALTER TABLE t ALTER COLUMN a TYPE bigint", "VACUUM FULL t"),
                      ("ALTER TABLE t ADD COLUMN z int DEFAULT 5", "VACUUM FULL t"),
                      ("CREATE INDEX t_b ON t (b)", "INSERT INTO t VALUES (5000, 500, 'late')"),
                      ("ALTER TABLE t ALTER COLUMN a TYPE bigint", "INSERT INTO t VALUES (5000, 500, 'late')"),
                      ("ALTER TABLE t ADD CONSTRAINT ca CHECK (a < 100)", "INSERT INTO t VALUES (5000, 500, 'late')")]:
        table()
        s = block()
        c0.execute(before)
        out = first(s, w)
        try: s.execute("COMMIT")
        except Exception: pass
        c0.execute("SET enable_seqscan = off")
        print('%s after %s: %s | %s %s' % (w, before, out, tuple(c0.execute("SELECT count(*), sum(a) FROM t").fetchone()),
                                           tuple(c0.execute("SELECT count(*) FROM t WHERE b = 'late'").fetchone())))
        c0.execute("RESET enable_seqscan")
        s.close()
PY
"$PY" "$T/rr.py" "$PGP" reads > "$T/pg-reads.txt" 2>&1
"$PY" "$T/rr.py" "$P1" reads > "$T/one-reads.txt" 2>&1
"$PY" "$T/rr.py" "$P4" reads > "$T/four-reads.txt" 2>&1
ok "$(grep -c '(0, None)' "$T/pg-reads.txt")" 1 "Postgres reads the rows after each rewrite but the type change (the script tests what it means to)"
ok "$(diff "$T/pg-reads.txt" "$T/one-reads.txt" | head -6 | tr '\n' ' ')" "" \
   "a block's snapshot reads the rows it saw after VACUUM FULL, CLUSTER, REINDEX and an index made or dropped, as Postgres'"
ok "$(diff "$T/pg-reads.txt" "$T/four-reads.txt" | head -6 | tr '\n' ' ')" "" "the same on four shards"

"$PY" "$T/rr.py" "$P1" writes > "$T/one-writes.txt" 2>&1
ok "$(tr '\n' ';' < "$T/one-writes.txt")" "\
UPDATE t SET a = a + 1 WHERE id <= 10 after VACUUM FULL t: error 40001 | (1800, 90000) (0,);\
DELETE FROM t WHERE id <= 10 after VACUUM FULL t: error 40001 | (1800, 90000) (0,);\
SELECT count(*) FROM (SELECT * FROM t WHERE id <= 10 FOR UPDATE) x after CLUSTER t USING t_pkey: error 40001 | (1800, 90000) (0,);\
INSERT INTO t VALUES (100002, 1, 'n') after VACUUM FULL t: error 40001 | (1800, 90000) (0,);\
UPDATE t SET a = a + 1 WHERE id <= 10 after REINDEX TABLE t: UPDATE 9 | (1800, 90009) (0,);\
ALTER TABLE t ALTER COLUMN a TYPE bigint after VACUUM FULL t: ALTER TABLE | (1800, Decimal('90000')) (0,);\
ALTER TABLE t ADD COLUMN z int DEFAULT 5 after VACUUM FULL t: ALTER TABLE | (1800, 90000) (0,);\
CREATE INDEX t_b ON t (b) after INSERT INTO t VALUES (5000, 500, 'late'): CREATE INDEX | (1801, 90500) (1,);\
ALTER TABLE t ALTER COLUMN a TYPE bigint after INSERT INTO t VALUES (5000, 500, 'late'): ALTER TABLE | (1801, Decimal('90500')) (1,);\
ALTER TABLE t ADD CONSTRAINT ca CHECK (a < 100) after INSERT INTO t VALUES (5000, 500, 'late'): error 23514 | (1801, 90500) (1,);" \
   "writes into a replaced tree refused with 40001; a DDL in the block reads the newest rows, as Postgres' does"

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
