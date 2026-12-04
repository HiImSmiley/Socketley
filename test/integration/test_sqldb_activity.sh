#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# pg_stat_activity and pg_cancel_backend/pg_terminate_backend as an ORM's test teardown uses them: each session with
# its state and statement, another role's statement hidden, a cancel that ends the running statement, a terminate
# that closes the session, and both refused for another role's session.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a session missing from pg_stat_activity, or its state not following its transaction
#   * another role's statement shown to a role that is not a superuser
#   * pg_terminate_backend answering t while the session stays open (SQLAlchemy's drop of its test database waits)
#   * pg_cancel_backend not reaching a statement that runs
#   * a role cancelling or terminating another role's session
#   * a long statement holding its shard's loop: another session's short statement answering only after it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL="$(pg_tool psql)"

daemon_isolate sqldb_activity
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1966))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'kill $(jobs -p) 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: pg_stat_activity, pg_cancel_backend, pg_terminate_backend ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
sql_psql "$P" postgres postgres postgres "CREATE ROLE alice LOGIN PASSWORD 'pw-a'" "CREATE ROLE bob LOGIN PASSWORD 'pw-b'" >/dev/null

as() { local u=$1 pw=$2; shift 2; sql_psql "$P" "$u" "$pw" postgres "$@"; }
alice() { as alice pw-a "$@"; }
bob() { as bob pw-b "$@"; }
others="FROM pg_stat_activity WHERE usename = 'alice' AND pid <> pg_backend_pid()"

# Session A: alice, idle in a transaction, held open by the pipe.
mkfifo "$T/a.in"
PGPASSWORD=pw-a timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=alice dbname=postgres sslmode=disable" \
    < "$T/a.in" > "$T/a.out" 2>&1 &
exec 7> "$T/a.in"
printf 'BEGIN;\nSELECT 41 + 1;\n' >&7
for _ in $(seq 1 50); do grep -q 42 "$T/a.out" && break; sleep 0.1; done

ok "$(alice "SELECT state, query, datname, client_addr, backend_type, xact_start IS NOT NULL, backend_start <= now() $others")" \
   "idle in transaction|SELECT 41 + 1;|postgres|127.0.0.1|client backend|t|t" "a session idle in its transaction, with its last statement"
ok "$(alice "SELECT count(*) FROM pg_stat_activity WHERE pid = pg_backend_pid() AND state = 'active'")" "1" \
   "the asking session is active"
ok "$(bob "SELECT query, state IS NULL, client_addr IS NULL FROM pg_stat_activity WHERE usename = 'alice'")" \
   "<insufficient privilege>|t|t" "another role's statement and state are hidden"
ok "$(as postgres postgres "SELECT query FROM pg_stat_activity WHERE usename = 'alice'")" "SELECT 41 + 1;" \
   "a superuser sees every statement"
r=$(bob "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'alice'")
ok "$(echo "$r" | grep -o 'permission denied to terminate process' | head -1)" "permission denied to terminate process" \
   "a role may not terminate another role's session"
r=$(bob "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE usename = 'alice'")
ok "$(echo "$r" | grep -o 'permission denied to cancel query' | head -1)" "permission denied to cancel query" \
   "a role may not cancel another role's statement"
ok "$(bob "SELECT pg_terminate_backend(2147483000)")" "f" "an unknown pid is f"

# Session C: alice, a statement that runs until it is cancelled.
PGPASSWORD=pw-a timeout 60 "$PSQL" -XAtq -c 'SELECT pg_sleep(30)' \
    "host=127.0.0.1 port=$P user=alice dbname=postgres sslmode=disable" > "$T/c.out" 2>&1 &
cpid=$!
for _ in $(seq 1 50); do [ "$(alice "SELECT count(*) $others AND state = 'active'")" = 1 ] && break; sleep 0.1; done
ok "$(alice "SELECT query $others AND state = 'active'")" "SELECT pg_sleep(30)" "a running statement is active"
ok "$(alice "SELECT pg_cancel_backend(pid) $others AND state = 'active'")" "t" "pg_cancel_backend answers t"
wait "$cpid"
ok "$(grep -o 'canceling statement due to user request' "$T/c.out")" "canceling statement due to user request" \
   "the cancelled statement ends with 57014"

# A long statement spends its turn's 2 ms and parks: another session's statement on the same database answers
# meanwhile, not after it.
PGPASSWORD=pw-a timeout 60 "$PSQL" -XAtq -c 'SELECT count(*) FROM generate_series(1, 400000000)' \
    "host=127.0.0.1 port=$P user=alice dbname=postgres sslmode=disable" > "$T/d.out" 2>&1 &
dpid=$!
for _ in $(seq 1 50); do [ "$(alice "SELECT count(*) $others AND state = 'active'")" = 1 ] && break; sleep 0.1; done
worst=0
for _ in $(seq 1 10); do
    t0=$(date +%s%N); bob "SELECT 1" >/dev/null; ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -gt "$worst" ] && worst=$ms
done
ok "$(alice "SELECT count(*) $others AND state = 'active'")" "1" "the long statement still runs after ten short ones"
ok "$([ "$worst" -lt 500 ] && echo fast || echo "slow: ${worst} ms")" "fast" \
   "a short statement beside a long one answers at once (slowest of ten under 500 ms)"
alice "SELECT pg_cancel_backend(pid) $others AND state = 'active'" >/dev/null
wait "$dpid"

# SQLAlchemy's teardown: every other session of the role ended, then none is left.
ok "$(alice "SELECT pg_terminate_backend(pid) $others AND datname = 'postgres'")" "t" "pg_terminate_backend answers t"
for _ in $(seq 1 50); do [ "$(alice "SELECT count(*) $others")" = 0 ] && break; sleep 0.1; done
ok "$(alice "SELECT count(*) $others")" "0" "the terminated session is gone"
printf 'SELECT 1;\n' >&7 2>/dev/null
exec 7>&-
for _ in $(seq 1 50); do grep -q 'administrator command' "$T/a.out" && break; sleep 0.1; done
ok "$(grep -o 'terminating connection due to administrator command' "$T/a.out" | head -1)" \
   "terminating connection due to administrator command" "the terminated session was told why"

echo ""
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
