#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A connection the runtime's limits turn away (--max-connections, the memory pressure on its cgroup) is told why in
# its protocol, as Postgres and MySQL tell it, and not closed without a word.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the refusal closing the socket unanswered: psql says "server closed the connection unexpectedly", which a gate
#     on 2026-12-06 read as a crash (memory_bound and orm_rails under the shared slice's memory pressure)
#   * the FATAL sent before the startup packet is read: libpq with sslmode=prefer reads it as the SSL answer
#   * MySQL's ERR sent with a SQLSTATE before any capability is agreed: the client prints "#08004" in the message
#   * a refused connection kept counted after it ends: no session is taken again once the first one leaves
#   * a runtime whose hooks answer no refusal (web) sent something it never asked to send
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(psql_bin)" ] || { echo "  SKIP: psql is required"; exit 0; }
MYSQL=$(command -v mysql)

daemon_isolate sql_turned_away
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a connection turned away is told why ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --max-connections 1 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

pq() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 20 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres $1" \
           -c "$2" 2>&1 | sed 's/^psql: error: connection to server at "127.0.0.1", port [0-9]* failed: //'; }

# One session holds the only place while the others knock; a holder turned away itself is started again.
for _ in $(seq 20); do
    pq sslmode=disable "SELECT pg_sleep(6)" >/dev/null &
    held=$!
    sleep 0.5
    kill -0 "$held" 2>/dev/null && break
done
ok "$(pq sslmode=disable 'SELECT 1')" "FATAL:  sorry, too many clients already" \
   "a session past --max-connections is told FATAL 53300, as Postgres says it"
ok "$(pq sslmode=prefer 'SELECT 1')" "FATAL:  sorry, too many clients already" \
   "and so is one that asks for TLS first: its SSLRequest is answered, the FATAL follows its startup packet"
# pg_isready reads a FATAL as a server that is up, a close without a word as none.
ok "$("$(pg_tool pg_isready)" -h 127.0.0.1 -p "$P" >/dev/null 2>&1; echo $?)" 0 "pg_isready counts the server as up"
wait "$held"
ok "$(pq sslmode=disable 'SELECT 1')" 1 "once the session leaves, the next one is taken: the refused ones hold no place"
"$BIN" stop db >/dev/null 2>&1

if [ -n "$MYSQL" ]; then
    "$BIN" create sql my -p "$((P + 1))" --protocol mysql --users "$T/users" --dir "$T/my" --max-connections 1 -s \
        >/dev/null 2>&1 || { echo "  FAIL: the mysql runtime did not start"; exit 1; }
    my() { timeout 20 "$MYSQL" -h127.0.0.1 -P"$((P + 1))" -uapp -papp-pw --ssl-mode=DISABLED --get-server-public-key \
               -N -B -e "$1" 2>&1 | grep -v 'Using a password'; }
    for _ in $(seq 100); do [ "$(my 'SELECT 1')" = 1 ] && break; sleep 0.1; done
    for _ in $(seq 20); do
        my "SELECT SLEEP(6)" >/dev/null &
        held=$!
        sleep 0.5
        kill -0 "$held" 2>/dev/null && break
    done
    ok "$(my 'SELECT 1')" "ERROR 1040 (HY000): Too many connections" \
       "a MySQL session past --max-connections gets ERR 1040 in place of the handshake, as mysqld sends it"
    wait "$held"
    ok "$(my 'SELECT 1')" 1 "and the next one is taken once the first leaves"
else
    echo "  SKIP: the mysql client is required for the MySQL half"
fi

# A runtime whose hooks answer no refusal keeps the close before a byte is read: web over the same conn_server.
mkdir -p "$T/site" && echo hi > "$T/site/index.html"
"$BIN" create web w -p "$((P + 2))" --root "$T/site" --max-connections 1 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the web runtime did not start"; exit 1; }
for _ in $(seq 100); do [ "$(curl -s "http://127.0.0.1:$((P + 2))/")" = hi ] && break; sleep 0.1; done
exec 3<>"/dev/tcp/127.0.0.1/$((P + 2))"
sleep 0.3
ok "$(curl -s -i --max-time 5 "http://127.0.0.1:$((P + 2))/" | wc -c)" 0 \
   "a web runtime past --max-connections still closes the connection unanswered"
exec 3>&-

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
