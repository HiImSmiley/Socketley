#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime against Postgres itself -- the same psql scripts and asyncpg calls sent straight to
# the server and through the pooler, in session and in transaction pooling, and the two answers compared byte for byte:
# rows, NULLs, notices, errors with their SQLSTATE and position, several statements in one simple query, COPY out, a
# result of many rows, binary-format values and named prepared statements.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a message of the server's answer dropped, cut, reordered or doubled by the pooler (RowDescription, DataRow,
#     CommandComplete, NoticeResponse, ErrorResponse, ReadyForQuery), which a diff of psql's output shows
#   * an error's fields lost (SQLSTATE, position, detail, hint) or the session left unusable after it
#   * a multi-statement simple query answered as one statement, or its later statements dropped after an error
#   * a large result (DataRow over many receive buffers) or a COPY out whose bytes differ from the server's
#   * the extended protocol in binary format (asyncpg) answered otherwise than directly: types, NULLs, arrays, numerics
#   * a named prepared statement of asyncpg failing through transaction pooling (prepared statement "..." does not exist)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_pg_vs_postgres
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1984))
PS=$((SL_PORT_BASE + 1985))
PT=$((SL_PORT_BASE + 1986))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql against Postgres itself ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE t (id int PRIMARY KEY, name text, n numeric, tags text[], at timestamptz, b bytea);
        INSERT INTO t SELECT g, CASE WHEN g % 7 = 0 THEN NULL ELSE 'row ' || g END, g * 1.25, ARRAY['a' || g, 'b'],
               '2026-01-01 00:00:00+00'::timestamptz + g * interval '1 minute', decode(lpad(to_hex(g), 8, '0'), 'hex')
        FROM generate_series(1, 20000) g;
        ALTER TABLE t OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

if ! sql_direct; then
    daemon_start "$BIN"
    "$BIN" create sql ps -p "$PS" --backend "127.0.0.1:$PGP" --pool session --pool-size 2 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a session-pooling runtime starts"
    "$BIN" create sql pt -p "$PT" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 2 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a transaction-pooling runtime starts"
    sql_ready "$PS" && sql_ready "$PT" || { echo "  FAIL: the poolers never answered"; exit 1; }
else
    PS=$PGP; PT=$PGP
fi

cat > "$T/script.sql" <<'SQL'
\set VERBOSITY verbose
\pset null '<null>'
SELECT 1 AS one, 'two'::text AS two, NULL::int AS three;
SELECT id, name, n, tags, at, b FROM t WHERE id IN (1, 7, 14, 20000) ORDER BY id;
SELECT count(*), sum(n), max(name) FROM t;
SELECT 1; SELECT 2; SELECT 3;
DO $$ BEGIN RAISE NOTICE 'a notice with % in it', 42; END $$;
SELECT 1/0;
SELECT 'after an error' AS still_served;
SELECT * FROM no_such_table;
SELECT id FROM t WHERE id = 'x';
BEGIN; INSERT INTO t (id) VALUES (1); COMMIT;
SELECT 'after a failed transaction' AS still_served;
BEGIN; SELECT 1; SELECT 1/0; SELECT 2; ROLLBACK;
SELECT md5(string_agg(t::text, ',' ORDER BY id)) FROM t;
COPY (SELECT * FROM t WHERE id <= 500 ORDER BY id) TO STDOUT;
SELECT repeat('x', 200000) AS wide;
SELECT pg_typeof(now()), pg_typeof(1::smallint), E'tab\there' AS esc;
SQL

for port in "$PGP" "$PS" "$PT"; do
    PGPASSWORD=app-pw timeout 60 "$(pg_bin)/psql" -X -a "host=127.0.0.1 port=$port user=app dbname=app sslmode=disable" \
        -f "$T/script.sql" > "$T/out.$port" 2>&1
done
[ "$(wc -l < "$T/out.$PGP")" -gt 600 ] || { echo "  FAIL: the direct run is too short to compare against"; exit 1; }
ok "$(diff "$T/out.$PGP" "$T/out.$PS" | head -5 | tr '\n' ' ')" "" "session pooling answers the script exactly as Postgres does"
ok "$(diff "$T/out.$PGP" "$T/out.$PT" | head -5 | tr '\n' ' ')" "" "transaction pooling answers the script exactly as Postgres does"

# The whole table, one result of 20,000 rows over many receive buffers.
for port in "$PGP" "$PS" "$PT"; do
    PGPASSWORD=app-pw "$(pg_bin)/psql" -XAt "host=127.0.0.1 port=$port user=app dbname=app sslmode=disable" \
        -c "SELECT * FROM t ORDER BY id" | md5sum | cut -c1-32 > "$T/big.$port"
done
ok "$(cat "$T/big.$PS")" "$(cat "$T/big.$PGP")" "20,000 rows through session pooling, byte for byte"
ok "$(cat "$T/big.$PT")" "$(cat "$T/big.$PGP")" "20,000 rows through transaction pooling, byte for byte"

# asyncpg: the extended protocol in binary format, named prepared statements, a statement cache.
cat > "$T/apg.py" <<'PY'
import asyncio, sys, hashlib
import asyncpg
async def main(port):
    c = await asyncpg.connect(host="127.0.0.1", port=port, user="app", password="app-pw", database="app", ssl=False)
    out = []
    rows = await c.fetch("SELECT id, name, n, tags, at, b FROM t WHERE id = ANY($1::int[]) ORDER BY id", [1, 7, 14, 20000])
    out.append(repr([tuple(r) for r in rows]))
    st = await c.prepare("SELECT name FROM t WHERE id = $1")
    out.append(repr([await st.fetchval(i) for i in (2, 7, 3)]))
    for i in range(300):
        await c.fetchval(f"SELECT {i} + $1::int", i)
    out.append(repr(await c.fetchval("SELECT 299 + $1::int", 1)))
    async with c.transaction():
        await c.execute("CREATE TEMP TABLE IF NOT EXISTS x (a int) ON COMMIT DROP")
        await c.executemany("INSERT INTO x VALUES ($1)", [(i,) for i in range(100)])
        out.append(repr(await c.fetchval("SELECT sum(a) FROM x")))
    try:
        await c.fetchval("SELECT 1/0")
    except asyncpg.PostgresError as e:
        out.append(e.sqlstate)
    out.append(repr(await c.fetchval("SELECT $1::numeric * 2", 1.25)))
    h = hashlib.md5()
    async with c.transaction():
        async for r in c.cursor("SELECT * FROM t ORDER BY id", prefetch=1000):
            h.update(repr(tuple(r)).encode())
    out.append(h.hexdigest())
    await c.close()
    print("\n".join(out))
asyncio.run(main(int(sys.argv[1])))
PY
for port in "$PGP" "$PS" "$PT"; do timeout 120 python3 "$T/apg.py" "$port" > "$T/apg.$port" 2>&1; done
[ "$(wc -l < "$T/apg.$PGP")" -ge 8 ] || { echo "  FAIL: asyncpg against Postgres itself: $(tail -2 "$T/apg.$PGP")"; exit 1; }
ok "$(diff "$T/apg.$PGP" "$T/apg.$PS" | head -4 | tr '\n' ' ')" "" "asyncpg (binary, named statements, cursor) through session pooling as directly"
ok "$(diff "$T/apg.$PGP" "$T/apg.$PT" | head -4 | tr '\n' ' ')" "" "asyncpg through transaction pooling as directly"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
