#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A transaction that wrote a row in each leaf of a table over four shards, its coordinator's shard killed (kill -9)
# while it is open: the daemon starts that shard again, and the participants on the other shards end with it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * participants of a dead coordinator's session left open on the shards that lived: their rows stay locked until
#     the whole runtime stops, since nothing prepared them and no decision will come
#   * such a participant joined by a session of the shard started again, whose keys count from where its
#     predecessor's did: the dead transaction's writes committed with the new one, so the money changes
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL=$(pg_tool psql)
[ -n "$PSQL" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sqldb_part_coordinator_crash
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2329))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
HOLD=""
trap '[ -n "$HOLD" ] && kill "$HOLD" 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: a coordinator's shard killed while its participants are open ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
daemon_start "$BIN"
"$BIN" create sql pc -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/pc" -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1
q() { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }

leaves=""; for i in 0 1 2 3 4 5 6 7; do leaves+="CREATE TABLE acc$i PARTITION OF acc FOR VALUES WITH (MODULUS 8, REMAINDER $i);"; done
q "CREATE TABLE acc (id int PRIMARY KEY, bal int NOT NULL) PARTITION BY HASH (id)" "$leaves" \
  "INSERT INTO acc SELECT g, 1000 FROM generate_series(1, 800) g" >/dev/null
ok "$(q "SELECT count(*), sum(bal) FROM acc")" "800|800000" "the accounts are loaded"
ids=""; for i in 0 1 2 3 4 5 6 7; do ids+="${ids:+,}$(q "SELECT min(id) FROM acc$i")"; done

# The transaction stays open on a pipe until its shard is killed.
mkfifo "$T/hold"
"$PSQL" -X -qAt -h 127.0.0.1 -p "$P" -U postgres -d postgres -f "$T/hold" > "$T/hold.out" 2>&1 &
HOLD=$!
exec 3> "$T/hold"
printf '%s\n' "BEGIN;" "UPDATE acc SET bal = bal - 7 WHERE id IN ($ids);" "SELECT pg_backend_pid();" >&3
pid=""; for _ in $(seq 1 100); do pid=$(grep -E '^[0-9]+$' "$T/hold.out" | head -1); [ -n "$pid" ] && break; sleep 0.1; done
ok "$([ -n "$pid" ] && echo yes)" yes "the transaction wrote a row of every leaf and is open"
locked=$(printf '%s\n' "SET lock_timeout = '300ms';" "UPDATE acc SET bal = bal WHERE id IN ($ids);" | "$PSQL" -X -At \
    -h 127.0.0.1 -p "$P" -U postgres -d postgres -f - 2>&1 | grep -c 'lock timeout')
ok "$locked" 1 "and its rows are locked meanwhile"

shards=($("$BIN" stats pc 2>/dev/null | sed -n 's/^shard_pids://p' | tr ',' ' '))
coord=${shards[$(( ${pid:-0} >> 24 ))]:-}
ok "$([ -n "$coord" ] && kill -9 "$coord" 2>/dev/null && echo yes)" yes "its coordinator's shard is killed"
exec 3>&-
wait "$HOLD" 2>/dev/null; HOLD=""
back=""; for _ in $(seq 1 200); do
    now=$("$BIN" stats pc 2>/dev/null | sed -n 's/^shard_pids://p' | tr ',' ' ')
    n=0; for p in $now; do kill -0 "$p" 2>/dev/null && n=$((n + 1)); done
    [ "$n" = 4 ] && [[ " $now " != *" $coord "* ]] && { back=yes; break; }; sleep 0.1
done
ok "$back" yes "the daemon starts that shard again"
sql_ready "$P" >/dev/null 2>&1

# Nothing was prepared, so no participant waits for a decision: they end as the shard comes back.
free=""
for _ in $(seq 1 30); do
    free=$(printf '%s\n' "SET lock_timeout = '300ms';" "UPDATE acc SET bal = bal WHERE id IN ($ids);" | "$PSQL" -X -At \
        -h 127.0.0.1 -p "$P" -U postgres -d postgres -f - 2>&1 | sed 's/^psql:[^:]*:[0-9]*: //' | tr '\n' ' ')
    [ "$free" = "SET UPDATE 8 " ] && break; sleep 1
done
ok "$free" "SET UPDATE 8 " "no row of the dead transaction stays locked once its shard is back"
ok "$(q "SELECT count(*) FROM acc WHERE id IN ($ids) AND bal = 1000")" 8 "and none of its writes is kept"

# Sessions of the shard started again move money between the same leaves and commit it whole.
for k in 1 2 3 4 5 6 7 8; do
    printf '%s\n' "BEGIN;" "UPDATE acc SET bal = bal - $k WHERE id IN ($ids);" \
        "UPDATE acc SET bal = bal + 8 * $k WHERE id = $(echo "$ids" | cut -d, -f1);" "COMMIT;" \
        | "$PSQL" -X -qAt -h 127.0.0.1 -p "$P" -U postgres -d postgres -f - >/dev/null 2>&1
done
ok "$(q "SELECT sum(bal) FROM acc")" 800000 "transfers after the restart keep the money whole"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
