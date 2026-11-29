#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's transaction pooling in front of a real Postgres, driven by psql, pgbench and
# psycopg.  Many clients share one server connection a transaction at a time; a transaction keeps its server from
# BEGIN to COMMIT; a client's SET follows it to whichever server it lands on and reaches no other client; a failed or
# abandoned transaction is rolled back before the server serves anyone else.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * four clients over --pool-size 1 not served side by side (session pooling under the name of transaction pooling),
#     or more than one server connection opened for them
#   * a transaction split over two server connections (pg_backend_pid changes between BEGIN and COMMIT), so its
#     statements would not be one transaction
#   * COMMIT not visible or ROLLBACK not undone through the pooler
#   * a client's SET lost when its next transaction lands on the server another client used (the state not replayed)
#   * one client's SET seen by another client on the shared server connection
#   * an error inside a transaction leaving the server in an aborted transaction for the next client (25P02)
#   * a client gone in the middle of a transaction: its insert committed, or the server never given back
#   * pgbench -M simple / extended losing or failing a transaction; the branch balances not equal to the history
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_pool_transaction
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1982))
P=$((SL_PORT_BASE + 1983))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql transaction pooling against a real Postgres ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" "$T/initdb.log" 2>/dev/null; exit 1; }
pg_role app app-server-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE kv (k int PRIMARY KEY, v text); ALTER TABLE kv OWNER TO app" app >/dev/null

CPW=app-client-pw; sql_direct && CPW=app-server-pw
export CPW
sql_users "$T/users" app "$CPW" || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-server-pw

if ! sql_direct; then
    daemon_start "$BIN"
    out=$("$BIN" create sql pg -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 1 \
          --users "$T/users" --credentials "$T/creds" -s 2>&1)
    ok "$?" 0 "create sql with --pool transaction starts ($out)"
    sql_ready "$P" || { echo "  FAIL: the pooler never answered on $P"; exit 1; }
else
    P=$PGP
fi

q() { sql_psql "$P" app "$CPW" app "$@"; }
ok "$(q 'SELECT 1')" "1" "SELECT 1 through the pooler"

# Everything with interleaved clients runs in one psycopg script, each check printed as `name value`.
python3 - "$P" "$PG_SOCK" "$PGP" <<'PY' > "$T/tx.out" 2>&1
import os, sys, threading, time, psycopg
port, sock, pgp = int(sys.argv[1]), sys.argv[2], sys.argv[3]
dsn = f"host=127.0.0.1 port={port} user=app password={os.environ['CPW']} dbname=app sslmode=disable connect_timeout=10"
direct = psycopg.connect(f"host={sock} port={pgp} user=postgres password=postgres dbname=app", autocommit=True)
def say(k, v): print(k, v, flush=True)

# four clients over one server connection, each with 20 short transactions, all connected at once
seen, done, errs = [0], [False], []
def sample():
    with psycopg.connect(f"host={sock} port={pgp} user=postgres password=postgres dbname=postgres", autocommit=True) as c:
        while not done[0]:
            n = c.execute("SELECT count(*) FROM pg_stat_activity WHERE usename = 'app' AND backend_type = 'client backend'").fetchone()[0]
            seen[0] = max(seen[0], n); time.sleep(0.02)
cs = [psycopg.connect(dsn, autocommit=True) for _ in range(4)]
sm = threading.Thread(target=sample); sm.start()
def work(i):
    try:
        for j in range(20):
            with cs[i].transaction():
                cs[i].execute("INSERT INTO kv VALUES (%s, 'x')", (1000 + i * 100 + j,))
                cs[i].execute("SELECT pg_sleep(0.005)")
    except Exception as e:
        errs.append(repr(e))
ws = [threading.Thread(target=work, args=(i,)) for i in range(4)]
for w in ws: w.start()
for w in ws: w.join()
done[0] = True; sm.join()
say("multiplex_errors", len(errs))
say("multiplex_rows", direct.execute("SELECT count(*) FROM kv WHERE k >= 1000").fetchone()[0])
say("multiplex_servers", seen[0])

# a transaction keeps its server from BEGIN to COMMIT, while another client works between its statements
a, b = cs[0], cs[1]
with a.transaction():
    p1 = a.execute("SELECT pg_backend_pid()").fetchone()[0]
    t = threading.Thread(target=lambda: b.execute("SELECT 1")); t.start()
    time.sleep(0.3)
    p2 = a.execute("SELECT pg_backend_pid()").fetchone()[0]
    b_waiting = t.is_alive()
t.join(10)
say("tx_same_server", "yes" if p1 == p2 else f"no {p1} {p2}")
say("b_waited_for_commit", "yes" if b_waiting and not t.is_alive() else f"no waiting={b_waiting}")

# COMMIT and ROLLBACK
with a.transaction():
    a.execute("INSERT INTO kv VALUES (1, 'committed')")
try:
    with a.transaction():
        a.execute("INSERT INTO kv VALUES (2, 'rolled back')")
        raise RuntimeError("roll back")
except RuntimeError:
    pass
say("committed", direct.execute("SELECT count(*) FROM kv WHERE k = 1").fetchone()[0])
say("rolled_back", direct.execute("SELECT count(*) FROM kv WHERE k = 2").fetchone()[0])

# a SET follows its client to the shared server and reaches no other client
a.execute("SET application_name = 'client-a'")
b.execute("SET application_name = 'client-b'")
say("a_keeps_its_set", a.execute("SHOW application_name").fetchone()[0])
say("b_keeps_its_set", b.execute("SHOW application_name").fetchone()[0])
c3 = cs[2]
say("c_sees_neither", c3.execute("SHOW application_name").fetchone()[0])

# an error inside a transaction does not leave the server aborted for the next client
try:
    with a.transaction():
        a.execute("SELECT 1/0")
except psycopg.errors.DivisionByZero:
    pass
try:
    say("after_error_next_client", b.execute("SELECT 'served'").fetchone()[0])
except Exception as e:
    say("after_error_next_client", getattr(e, "sqlstate", repr(e)))

# a client gone in the middle of a transaction: rolled back, and the one server given back
gone = psycopg.connect(dsn)
gone.execute("INSERT INTO kv VALUES (3, 'abandoned')")
gone.pgconn.finish()
time.sleep(0.5)
try:
    with psycopg.connect(dsn, autocommit=True) as n:
        say("after_gone_next_client", n.execute("SELECT 'served'").fetchone()[0])
except Exception as e:
    say("after_gone_next_client", repr(e))
say("abandoned_rows", direct.execute("SELECT count(*) FROM kv WHERE k = 3").fetchone()[0])
PY
v() { sed -n "s/^$1 //p" "$T/tx.out" | head -1; }
ok "$(v multiplex_errors)" "0" "four clients, 80 transactions over --pool-size 1, no error"
ok "$(v multiplex_rows)" "80" "every one of them committed"
ok "$(v multiplex_servers)" "1" "over exactly one server connection"
ok "$(v tx_same_server)" "yes" "a transaction keeps its server connection from BEGIN to COMMIT"
ok "$(v b_waited_for_commit)" "yes" "and another client waits for its COMMIT, then is served"
ok "$(v committed)" "1" "a COMMIT through the pooler is in Postgres"
ok "$(v rolled_back)" "0" "a ROLLBACK through the pooler is undone"
ok "$(v a_keeps_its_set)" "client-a" "a client's SET follows it over the shared server"
ok "$(v b_keeps_its_set)" "client-b" "the other client's SET follows it"
ok "$(v c_sees_neither)" "" "a third client sees neither SET"
ok "$(v after_error_next_client)" "served" "an error in one client's transaction leaves the server clean for the next"
ok "$(v after_gone_next_client)" "served" "a client gone mid-transaction gives its server back"
ok "$(v abandoned_rows)" "0" "and its uncommitted insert is rolled back"
grep -q Traceback "$T/tx.out" && { echo "  python said:"; tail -5 "$T/tx.out" | sed 's/^/    /'; }

# ── pgbench, simple and extended query ─────────────────────────────────────
PGB="$(pg_bin)/pgbench"
PGPASSWORD="$CPW" "$PGB" -i -q -s 1 -h 127.0.0.1 -p "$P" -U app app >"$T/pgbinit.log" 2>&1
ok "$?" 0 "pgbench -i through the pooler"
for mode in simple extended; do
    PGPASSWORD="$CPW" "$PGB" -n -M "$mode" -c 8 -j 4 -T 4 -h 127.0.0.1 -p "$P" -U app app >"$T/pgb.$mode.log" 2>&1
    ok "$?" 0 "pgbench -M $mode, 8 clients over one server, 4 s ($(grep -o 'tps = [0-9.]*' "$T/pgb.$mode.log"))"
    ok "$(grep -o 'number of failed transactions: [0-9]*' "$T/pgb.$mode.log")" "number of failed transactions: 0" "-M $mode: no transaction failed"
done
ok "$(pg_sql "SELECT (SELECT sum(bbalance) FROM pgbench_branches) = (SELECT coalesce(sum(delta),0) FROM pgbench_history)" app)" "t" \
   "the branch balances equal the history's deltas"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
