#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: named prepared statements under transaction pooling in front of a real Postgres.  Clients prepare
# statements on one server connection and execute them on whichever server they land on next; the pooler maps each
# client's names to its own, prepares again where a server lacks one, and answers Describe and Close for the client's
# names.  Driven by pgbench -M prepared, asyncpg (named statements on every query) and psycopg's prepare=True, with
# --pool-size 2 under eight clients so statements are prepared on one server and executed on the other.
# Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a client's Bind on a server where its statement was never prepared: 26000 "prepared statement ... does not exist"
#   * two clients' statements of one name confused: each client gets its own statement's result
#   * a statement whose name is reused with other text (Close, then Parse under the same name) still running the old text
#   * Describe of a statement answered with another's parameter or row description
#   * DEALLOCATE ALL / Close not forgetting the client's statements, so a re-Parse of the name is refused (42P05)
#   * more distinct statements than a server holds (the plan's LRU of 500) failing instead of being prepared again
#   * SQL PREPARE / EXECUTE / DEALLOCATE not followed across servers (plan 6.4, P2)
#   * pgbench -M prepared failing a transaction, or the branch balances not matching the history
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_prepared_tx_mode
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1987))
P=$((SL_PORT_BASE + 1988))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql prepared statements in transaction pooling ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

if ! sql_direct; then
    daemon_start "$BIN"
    "$BIN" create sql pt -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 2 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a transaction-pooling runtime starts"
    sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }
else
    P=$PGP
fi

# ── pgbench -M prepared ────────────────────────────────────────────────────
PGB="$(pg_bin)/pgbench"
PGPASSWORD=app-pw "$PGB" -i -q -s 1 -h 127.0.0.1 -p "$P" -U app app >"$T/pgbinit.log" 2>&1
PGPASSWORD=app-pw "$PGB" -n -M prepared -c 8 -j 4 -T 5 -h 127.0.0.1 -p "$P" -U app app >"$T/pgb.log" 2>&1
ok "$?" 0 "pgbench -M prepared, 8 clients over 2 servers, 5 s ($(grep -o 'tps = [0-9.]*' "$T/pgb.log"))"
ok "$(grep -o 'number of failed transactions: [0-9]*' "$T/pgb.log")" "number of failed transactions: 0" "no transaction failed"
ok "$(pg_sql "SELECT (SELECT sum(bbalance) FROM pgbench_branches) = (SELECT coalesce(sum(delta),0) FROM pgbench_history)" app)" "t" \
   "the branch balances equal the history's deltas"
PGPASSWORD=app-pw "$PGB" -n -M prepared -S -c 8 -j 4 -T 3 -h 127.0.0.1 -p "$P" -U app app >"$T/pgbS.log" 2>&1
ok "$(grep -o 'number of failed transactions: [0-9]*' "$T/pgbS.log")" "number of failed transactions: 0" "pgbench -S -M prepared, no transaction failed"

# ── asyncpg and psycopg, eight clients interleaved over two servers ────────
python3 - "$P" <<'PY' > "$T/prep.out" 2>&1
import asyncio, sys, psycopg, asyncpg
port = int(sys.argv[1])
def say(k, v): print(k, v, flush=True)

async def apg():
    cs = [await asyncpg.connect(host="127.0.0.1", port=port, user="app", password="app-pw", database="app", ssl=False)
          for _ in range(8)]
    # every client prepares the same name-shaped statements with its own constant, then they run interleaved
    sts = [await c.prepare(f"SELECT {i} * 1000 + $1::int") for i, c in enumerate(cs)]
    wrong = 0
    for rnd in range(50):
        got = await asyncio.gather(*(st.fetchval(rnd) for st in sts))
        wrong += sum(1 for i, g in enumerate(got) if g != i * 1000 + rnd)
    say("asyncpg_wrong", wrong)
    # Describe: the statement's parameter and column types are its own
    st = await cs[0].prepare("SELECT $1::text AS label, $2::numeric AS amount")
    say("describe", ",".join(t.name for t in st.get_parameters()) + "|" + ",".join(a.name for a in st.get_attributes()))
    # 700 distinct statements on one client: more than a server keeps
    errs = 0
    for i in range(700):
        try:
            if await cs[1].fetchval(f"SELECT {i} + $1::int", 0) != i:
                errs += 1
        except Exception as e:
            errs += 1
    say("many_distinct_errors", errs)
    for c in cs:
        await c.close()
asyncio.run(apg())

dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable"
a = psycopg.connect(dsn, autocommit=True, prepare_threshold=0)
b = psycopg.connect(dsn, autocommit=True, prepare_threshold=0)
wrong = 0
for i in range(100):
    if a.execute("SELECT 'a' || %s::text", (i,), prepare=True).fetchone()[0] != f"a{i}": wrong += 1
    if b.execute("SELECT 'b' || %s::text", (i,), prepare=True).fetchone()[0] != f"b{i}": wrong += 1
say("psycopg_wrong", wrong)

# SQL-level PREPARE, then DEALLOCATE ALL, then the name again with other text
try:
    a.execute("PREPARE p1 (int) AS SELECT $1 + 1")
    say("sql_prepare", a.execute("EXECUTE p1 (41)").fetchone()[0])
    a.execute("DEALLOCATE ALL")
    a.execute("PREPARE p1 (int) AS SELECT $1 * 2")
    say("sql_reprepare", a.execute("EXECUTE p1 (21)").fetchone()[0])
except Exception as e:
    say("sql_prepare", getattr(e, "sqlstate", repr(e)))
PY
v() { sed -n "s/^$1 //p" "$T/prep.out" | head -1; }
ok "$(v asyncpg_wrong)" "0" "asyncpg: eight clients' named statements, 400 executions interleaved, each its own result"
ok "$(v describe)" "text,numeric|label,amount" "Describe answers the statement's own parameter and column types"
ok "$(v many_distinct_errors)" "0" "700 distinct statements on one client all answered"
ok "$(v psycopg_wrong)" "0" "psycopg prepare=True: two clients' statements of one shape kept apart"
ok "$(v sql_prepare)" "42" "a SQL PREPARE runs through the pooler (6.4, P2: PREPARE followed like the protocol's)"
ok "$(v sql_reprepare)" "42" "after DEALLOCATE ALL the name takes its new text"
grep -q Traceback "$T/prep.out" && { echo "  python said:"; tail -5 "$T/prep.out" | sed 's/^/    /'; }

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
