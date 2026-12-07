#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: COPY FROM STDIN whose statement waits (here on a row lock another session holds) stops reading the
# client once 8 MB of its data wait, so a sql runtime's memory does not grow with what the client still sends; the
# COPY goes on and ends whole once the wait is over.  psql drives both sessions as a user does.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the client's COPY data taken from the socket and kept while the statement cannot use it: the runtime's memory
#     grows by the 64 MB sent while it waits
#   * a session that stopped reading and is never woken again: the COPY hangs after the lock is let go
#   * rows lost or doubled across the pause: the count or the first and last row not what was sent
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_copy_backpressure
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2080))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'kill $HOLD $COPY 2>/dev/null; daemon_stop' EXIT
HOLD=""; COPY=""

echo "=== Integration: COPY FROM STDIN stops reading the client while its statement waits ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql s -p "$P" --users "$T/users" --dir "$T/s" --max-tx-bytes 64M -s >/dev/null 2>&1 ||
    { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$P" || { echo "  FATAL: sql does not answer"; exit 2; }
psq() { PGPASSWORD=app-pw timeout "${2:-30}" "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
          "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" -c "$1"; }
psq "CREATE TABLE t (a int PRIMARY KEY, b text)" >/dev/null || { echo "  FATAL: create table"; exit 2; }

pid=$("$BIN" stats s 2>/dev/null | sed -n 's/^pid: *\([0-9]*\).*/\1/p' | head -1)
[ -n "$pid" ] || { echo "  FATAL: no pid in stats"; exit 2; }
anon() { awk '/^RssAnon:/ {print int($2 / 1024)}' "/proc/$pid/status"; }

# Row 1 held by a transaction that sleeps, so the COPY's first row waits on its lock.
psq "BEGIN; INSERT INTO t VALUES (1, 'held'); SELECT pg_sleep(6); ROLLBACK" 40 >/dev/null 2>&1 &
HOLD=$!
sleep 0.5
before=$(anon)
python3 -c '
import sys
pad = "x" * 90
w = sys.stdout.write
for i in range(1, 640001):
    w(f"{i}\t{pad}\n")
' > "$T/rows"
PGPASSWORD=app-pw timeout 60 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" \
    -c "COPY t FROM STDIN" < "$T/rows" > "$T/copy.out" 2>&1 &
COPY=$!
# The 64 MB are sent while the lock is held; the most the runtime took of them is read at its peak.
peak=0
for i in $(seq 1 30); do a=$(anon); [ "${a:-0}" -gt "$peak" ] && peak=$a; sleep 0.1; done
grew=$((peak - before))
ok "$([ "$grew" -lt 32 ] && echo bounded || echo "grew ${grew} MB")" "bounded" \
   "while the statement waits the runtime holds at most its 8 MB of COPY data, not the 64 MB sent"

wait "$HOLD"; HOLD=""
wait "$COPY"; rc=$?; COPY=""
ok "$rc" "0" "the COPY goes on once the lock is let go, and ends ($(head -c 200 "$T/copy.out"))"
ok "$(psq 'SELECT count(*), min(a), max(a), count(DISTINCT a) FROM t')" "640000|1|640000|640000" \
   "every row once, the first and the last among them"

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
