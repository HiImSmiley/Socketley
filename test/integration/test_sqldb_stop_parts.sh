#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A stop under transfers between leaves on other shards: the participants' sessions, and the calls their end puts off
# to a later turn, go before the engines close, so no shard dies as it stops, and once the participants in doubt have
# settled the money adds up and no row stays locked.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a participant's session handed to a call put off to a later turn (part_end_here), run or destroyed after the
#     engines closed: its rollback reads the closed engine's transactions (MALLOC_PERTURB_ fills them), the shard dies
#     on SIGSEGV as it stops and the daemon's log names the signal
#   * a stop that keeps one side of a transfer and loses the other: the sum differs once every participant settled
#   * a participant left prepared, or an open transaction of one, that keeps its rows locked after the restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL=$(pg_tool psql); PGBENCH=$(pg_tool pgbench)
[ -n "$PSQL" ] && [ -n "$PGBENCH" ] || { echo "  SKIP: psql and pgbench (postgresql-NN) are required"; exit 0; }

daemon_isolate sqldb_stop_parts
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2328))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a stop under transfers over shards ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
# Freed memory filled, so a rollback that reads it faults rather than reading what was there.
export MALLOC_PERTURB_=165 PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
daemon_start "$BIN"
"$BIN" create sql sp -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/sp" --fsync always -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1
q() { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }

leaves=""; for i in 0 1 2 3 4 5 6 7; do leaves+="CREATE TABLE acc$i PARTITION OF acc FOR VALUES WITH (MODULUS 8, REMAINDER $i);"; done
q "CREATE TABLE acc (id int PRIMARY KEY, bal bigint NOT NULL) PARTITION BY HASH (id)" "$leaves" \
  "INSERT INTO acc SELECT g, 1000 FROM generate_series(1, 20000) g" >/dev/null
ok "$(q "SELECT count(*), sum(bal) FROM acc")" "20000|20000000" "the accounts are loaded"
cat > "$T/xfer.sql" <<'X'
\set a random(1, 20000)
\set b random(1, 20000)
\set d random(1, 100)
BEGIN;
UPDATE acc SET bal = bal - :d WHERE id = :a;
UPDATE acc SET bal = bal + :d WHERE id = :b;
END;
X

crashed0=$(grep -cE 'killed by signal (6|11)' "$SOCKETLEY_DLOG")
for i in 1 2 3 4; do
    "$PGBENCH" -n -c 16 -j 4 -T 15 --max-tries 50 -f "$T/xfer.sql" -h 127.0.0.1 -p "$P" -U postgres postgres \
        > "$T/pb.$i" 2>&1 &
    PB=$!
    sleep $((2 + i % 2))
    runtime_stop_reaped "$BIN" sp >/dev/null
    wait "$PB" 2>/dev/null
    "$BIN" start sp >/dev/null 2>&1
    sql_ready "$P" >/dev/null 2>&1
done
ok "$(( $(grep -cE 'killed by signal (6|11)' "$SOCKETLEY_DLOG") - crashed0 ))" 0 \
   "four stops under transfers over the shards end without a crash"
ok "$(grep -ho 'number of transactions actually processed: [1-9]' "$T"/pb.* | wc -l)" 4 "and transfers committed before each"
# The participants in doubt wait 30 s for their coordinator before they ask; every row is free once all have settled.
free=""
for _ in $(seq 1 90); do
    free=$(printf '%s\n' "SET lock_timeout = '300ms';" "UPDATE acc SET bal = bal;" | "$PSQL" -X -At -h 127.0.0.1 -p "$P" \
        -U postgres -d postgres -f - 2>&1 | sed 's/^psql:[^:]*:[0-9]*: //' | tr '\n' ' ')
    [ "$free" = "SET UPDATE 20000 " ] && break; sleep 1
done
ok "$free" "SET UPDATE 20000 " "no row stays locked once the participants settled"
ok "$(q "SELECT count(*), sum(bal) FROM acc")" "20000|20000000" "the money adds up"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
