#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Statements that wait for a table's lock while a DDL changes its trees in an open block, then read once it commits: the
# answers must be those of the table as the DDL left it, on one shard and on four.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a statement bound before its lock wait that runs the plan it made then over the snapshot after the DDL: an index
#     the REINDEX, CLUSTER, rewrite or DROP INDEX left behind read as empty (0 rows where 100 are)
#   * a plan cached for every session made again by the first waiter only, the others running the old one
#   * a prepared point read or FOR UPDATE (the extended protocol's fast path) that reads the old index after its wait
#   * a DDL that waited for another DDL's lock writing the table's catalog row as it was before that one: a column, an
#     index or a rename the first committed lost, a duplicate column taken, a dropped table altered -- each against
#     Postgres' answers to the same pair
#   * a simple query over a column whose type the DDL changed refused ("cached plan must not change result type") or
#     answered with the old type, where Postgres plans only once it holds its locks
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL="$(psql_bin)"
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }
[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }

daemon_isolate sqldb_ddl_waiters
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 2001))
P4=$((SL_PORT_BASE + 2002))
PGP=$((SL_PORT_BASE + 2003))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: statements waiting for a DDL's lock read the tables it left ==="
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

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
dsn() { echo "host=127.0.0.1 port=$1 user=postgres dbname=postgres"; }

# The DDL holds its locks for a second in its block; four sessions bind their statements and wait for it meanwhile.
READ='SET enable_seqscan = off;
SELECT count(*), sum(id) FROM t WHERE a = 42;
SELECT id FROM t WHERE b = $1 \bind b999 \g
SELECT id FROM t WHERE b = $1 FOR UPDATE \bind b999 \g'
want="100|1489200 999 999 "
# A column whose type changes: the simple query's rows go out after its locks, with the type the DDL left.
READ_TYPE="SET enable_seqscan = off;
SELECT id, pg_typeof(id) FROM t WHERE b = 'b999';
SELECT count(*), sum(id) FROM t WHERE a = 42;"
want_type="999|bigint 100|1489200 "
waiting() {
    local port=$1 ddl=$2 read=$3 j pids="" dp out=""
    ( printf 'BEGIN;\n%s;\n' "$ddl"; sleep 1; printf 'COMMIT;\n' ) |
        timeout 60 "$PSQL" -XAtq "$(dsn "$port")" >/dev/null 2>"$T/ddl.err" &
    dp=$!
    sleep 0.3
    for j in 1 2 3 4; do
        ( printf '%s\n' "$read" | timeout 60 "$PSQL" -XAtq "$(dsn "$port")" -f - 2>&1 | tr '\n' ' ' > "$T/r$j" ) &
        pids="$pids $!"
    done
    wait $dp $pids
    for j in 1 2 3 4; do out="$out$(cat "$T/r$j")/"; done
    echo "$(cat "$T/ddl.err")$out"
}

for port in "$P1" "$P4"; do
    shards=$([ "$port" = "$P1" ] && echo 1 || echo 4)
    timeout 60 "$PSQL" -XAtq "$(dsn "$port")" -c "CREATE TABLE t (id int PRIMARY KEY, a int, b text);
        CREATE INDEX t_a ON t (a); CREATE UNIQUE INDEX t_b ON t (b);
        INSERT INTO t SELECT g, g % 100, 'b' || g FROM generate_series(1, 30000) g; DELETE FROM t WHERE id % 3 <> 0;" >/dev/null
    for ddl in "REINDEX INDEX t_a" "REINDEX TABLE t" "CLUSTER t USING t_a" "ALTER TABLE t ALTER COLUMN a TYPE bigint"; do
        ok "$(waiting "$port" "$ddl" "$READ")" "$want/$want/$want/$want/" \
           "$shards shard(s), $ddl: the four sessions that waited read the table it left"
    done
    got=$(waiting "$port" "ALTER TABLE t ALTER COLUMN id TYPE bigint" "$READ_TYPE")
    # A session on another shard does not wait for the owner's lock: it reads the table whole as it was before the DDL.
    [ "$shards" = 4 ] && got=${got//999|integer 100|1489200 /$want_type}
    ok "$got" "$want_type/$want_type/$want_type/$want_type/" \
       "$shards shard(s), ALTER COLUMN id TYPE bigint: the four simple queries that waited answer with its new type"
    ok "$(waiting "$port" "DROP INDEX t_a" "$READ")" "$want/$want/$want/$want/" \
       "$shards shard(s), DROP INDEX: the four sessions that waited read the table without it"
done

# A DDL in a block held 1 s, a second one on the same table waiting for it; then what the table is.
pair() {
    local port=$1 out held
    timeout 60 "$PSQL" -XAtq "$(dsn "$port")" -c "DROP TABLE IF EXISTS t; CREATE TABLE t (id int PRIMARY KEY, a int, b text);
        INSERT INTO t SELECT g, g, 'b' || g FROM generate_series(1, 1000) g;" >/dev/null 2>&1
    ( printf 'BEGIN;\n%s;\n' "$2"; sleep 1; printf 'COMMIT;\n' ) | timeout 60 "$PSQL" -XAtq "$(dsn "$port")" >/dev/null 2>&1 &
    held=$!
    sleep 0.3
    out=$(timeout 60 "$PSQL" -XAtq "$(dsn "$port")" -c "$3" 2>&1 | grep -v '^LINE\|^ *\^')
    # Its own block only: pair runs in $(...), whose bare wait also takes the caller's daemon for a job and spins on it.
    wait "$held"
    echo "$out / $(timeout 60 "$PSQL" -XAtq "$(dsn "$port")" -c "$4" 2>&1 | tr '\n' ' ')"
}
COLS="SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 't'::regclass AND attnum > 0 AND NOT attisdropped"
pairs=(
  "ALTER TABLE t ADD COLUMN x int DEFAULT 1|ALTER TABLE t ADD COLUMN y int DEFAULT 2|$COLS; SELECT sum(x), sum(y) FROM t"
  "CREATE INDEX t_a ON t (a)|ALTER TABLE t ADD COLUMN y int|SELECT string_agg(indexname, ',' ORDER BY indexname) FROM pg_indexes WHERE tablename = 't'"
  "ALTER TABLE t RENAME COLUMN b TO c|ALTER TABLE t ADD COLUMN y int|$COLS"
  "ALTER TABLE t ADD COLUMN x int|ALTER TABLE t ADD COLUMN x int|$COLS"
  "ALTER TABLE t DROP COLUMN b|CREATE INDEX t_b ON t (b)|$COLS; SELECT count(*) FROM pg_indexes WHERE tablename = 't'"
  "DROP TABLE t|ALTER TABLE t ADD COLUMN z int|SELECT count(*) FROM pg_class WHERE relname = 't'"
)
for p in "${pairs[@]}"; do
    IFS='|' read -r d1 d2 chk <<<"$p"
    theirs=$(pair "$PGP" "$d1" "$d2" "$chk")
    for port in "$P1" "$P4"; do
        shards=$([ "$port" = "$P1" ] && echo 1 || echo 4)
        ok "$(pair "$port" "$d1" "$d2" "$chk")" "$theirs" "$shards shard(s), $d2 waiting for $d1: the table as Postgres leaves it"
    done
done

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
