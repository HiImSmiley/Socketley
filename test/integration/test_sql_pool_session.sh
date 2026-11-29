#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's session pooling in front of a real Postgres, driven by psql, pgbench and psycopg.
# A client keeps one server connection for its whole session, a second session gets it back reset, and the pool never
# holds more server connections than --pool-size.  Skipped without an installed Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a query through the pooler answered otherwise than Postgres answers it (rows, user, database)
#   * a client's session state (SET, a temporary table) lost between its statements: a session handed another server
#   * the state of one session reaching the next client (DISCARD ALL not sent): its SET, its temporary table
#   * a finished session's server connection not reused (LIFO): every session would open its own
#   * more server connections than --pool-size, or a third client refused instead of queued until one is free
#   * a wrong password, or a user not in --users, let in; a refusal that is not SQLSTATE 28P01
#   * pgbench's tpcb-like load losing a transaction: the branch balances not equal to the history's deltas
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_pool_session
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1980))
P=$((SL_PORT_BASE + 1981))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql session pooling against a real Postgres ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" "$T/initdb.log" 2>/dev/null; exit 1; }
pg_role app app-server-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE kv (k int PRIMARY KEY, v text)" app >/dev/null
pg_sql "ALTER TABLE kv OWNER TO app" app >/dev/null

CPW=app-client-pw; sql_direct && CPW=app-server-pw
export CPW
sql_users "$T/users" app "$CPW" || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-server-pw

if ! sql_direct; then
    daemon_start "$BIN"
    out=$("$BIN" create sql pg -p "$P" --backend "127.0.0.1:$PGP" --pool session --pool-size 2 \
          --users "$T/users" --credentials "$T/creds" -s 2>&1)
    ok "$?" 0 "create sql with --pool session starts ($out)"
    sql_ready "$P" || { echo "  FAIL: the pooler never answered on $P"; exit 1; }
else
    P=$PGP
fi

q() { sql_psql "$P" app "$CPW" app "$@"; }

# ── answers ────────────────────────────────────────────────────────────────
ok "$(q 'SELECT 1')" "1" "SELECT 1 through the pooler"
ok "$(q 'SELECT current_user, current_database()')" "app|app" "the session is the client's user on its database"
q "INSERT INTO kv VALUES (1, 'one'), (2, 'two')" >/dev/null
ok "$(q 'SELECT k, v FROM kv ORDER BY k' | tr '\n' ' ')" "1|one 2|two " "rows written through the pooler read back"
ok "$(pg_sql 'SELECT count(*) FROM kv' app)" "2" "and Postgres holds them"

# ── one session keeps its server ───────────────────────────────────────────
R=$(q "SET work_mem = '77MB'" "CREATE TEMP TABLE scratch (a int)" "INSERT INTO scratch VALUES (7)" \
      "SELECT current_setting('work_mem') || ':' || (SELECT a FROM scratch) || ':' || pg_backend_pid()")
ok "${R%:*}" "77MB:7" "a session's SET and temporary table hold across its statements"
PID1=${R##*:}

# ── the next session gets the same server, reset ───────────────────────────
R=$(q "SELECT current_setting('work_mem') || ':' || (SELECT count(*) FROM pg_class WHERE relname = 'scratch') || ':' || pg_backend_pid()")
ok "${R%:*}" "4MB:0" "the next session sees neither the SET nor the temporary table of the last"
ok "${R##*:}" "$PID1" "and is served by the same server connection (reused, not opened anew)"

# ── the pool bound ─────────────────────────────────────────────────────────
python3 - "$P" "$PG_SOCK" "$PGP" <<'PY' > "$T/bound.out" 2>&1
import os, sys, threading, time, psycopg
port, sock, pgp = int(sys.argv[1]), sys.argv[2], sys.argv[3]
dsn = f"host=127.0.0.1 port={port} user=app password={os.environ['CPW']} dbname=app sslmode=disable connect_timeout=10"
start, seen, done = {}, [0], [False]
def sample():
    with psycopg.connect(f"host={sock} port={pgp} user=postgres password=postgres dbname=postgres", autocommit=True) as c:
        while not done[0]:
            n = c.execute("SELECT count(*) FROM pg_stat_activity WHERE usename = 'app' AND backend_type = 'client backend'").fetchone()[0]
            seen[0] = max(seen[0], n)
            time.sleep(0.05)
sm = threading.Thread(target=sample); sm.start()
def hold(i):
    with psycopg.connect(dsn, autocommit=True) as c:
        start[i] = time.time()
        c.execute("SELECT pg_sleep(1.5)")
ts = [threading.Thread(target=hold, args=(i,)) for i in range(3)]
t0 = time.time()
for t in ts: t.start()
for t in ts: t.join()
done[0] = True; sm.join()
print("max_server", seen[0])
waits = sorted(round(start[i] - t0, 1) for i in range(3))
print("third_waited", "yes" if waits[2] >= 1.2 else "no", waits)
PY
ok "$(grep -o 'third_waited [a-z]*' "$T/bound.out")" "third_waited yes" "with --pool-size 2 a third session waits for a server ($(tail -1 "$T/bound.out"))"
ok "$(grep -o 'max_server [0-9]*' "$T/bound.out")" "max_server 2" \
   "and Postgres sees exactly two connections of the pooler while three sessions run"

# ── refusals ───────────────────────────────────────────────────────────────
R=$(sql_psql "$P" app wrong-pw app 'SELECT 1')
case "$R" in *"password authentication failed"*) ok refused refused "a wrong password is refused";;
             *) ok "$R" "password authentication failed" "a wrong password";; esac
R=$(sql_psql "$P" nobody x app 'SELECT 1')
case "$R" in *"password authentication failed"*|*"authentication failed"*) ok refused refused "a user not in --users is refused alike";;
             *) ok "$R" "authentication failed" "an unknown user";; esac
R=$(python3 - "$P" <<'PY' 2>&1
import sys, psycopg
try:
    psycopg.connect(f"host=127.0.0.1 port={sys.argv[1]} user=app password=bad dbname=app sslmode=disable")
    print("let in")
except psycopg.OperationalError as e:
    print(getattr(e, "sqlstate", None) or str(e).split("\n")[0])
PY
)
ok "$R" "28P01" "and the refusal carries SQLSTATE 28P01"

# ── pgbench ────────────────────────────────────────────────────────────────
PGB="$(pg_bin)/pgbench"
PGPASSWORD="$CPW" "$PGB" -i -q -s 1 -h 127.0.0.1 -p "$P" -U app app >"$T/pgbinit.log" 2>&1
ok "$?" 0 "pgbench -i through the pooler"
PGPASSWORD="$CPW" "$PGB" -n -c 2 -j 2 -T 4 -h 127.0.0.1 -p "$P" -U app app >"$T/pgb.log" 2>&1
ok "$?" 0 "pgbench tpcb-like, 2 clients, 4 s ($(grep -o 'tps = [0-9.]*' "$T/pgb.log"))"
ok "$(grep -o 'number of failed transactions: [0-9]*' "$T/pgb.log")" "number of failed transactions: 0" "no transaction failed"
ok "$(pg_sql "SELECT (SELECT sum(bbalance) FROM pgbench_branches) = (SELECT coalesce(sum(delta),0) FROM pgbench_history)" app)" "t" \
   "the branch balances equal the history's deltas"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
