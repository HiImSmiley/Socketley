#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# A real Postgres 18 subscribes to the runtime over pgoutput: CREATE SUBSCRIPTION copies the published tables (one
# whole, one with a row filter, one with a column list), then follows INSERT, UPDATE, DELETE and TRUNCATE, a column
# added on both sides, the subscription disabled and enabled again, and the runtime's worker killed in the middle of a
# stream of commits. Each check reads the rows on the Postgres side and compares them with the runtime's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a replication connection, slot or tablesync step Postgres' subscriber needs and the runtime does not serve
#   * an initial copy that misses rows, ignores the row filter or sends columns the column list leaves out
#   * a change sent twice, lost, or sent with the wrong old key (an UPDATE of the key, a DELETE)
#   * an UPDATE across a row filter not turned into the INSERT or DELETE Postgres sends
#   * TRUNCATE not followed; a column added not described again in a Relation message
#   * a reconnect that starts anywhere but after what the subscriber confirmed
#   * a crash of the runtime losing the changes the subscriber had not confirmed yet (the slot's ring), or sending
#     ones it had confirmed again (a duplicate key on the subscriber stops its apply worker)
#   * a FOR ALL SEQUENCES publication whose sequences a Postgres 19 subscriber cannot copy, at its start or on refresh
#   * pg_stat_replication without the stream or its positions, pg_stat_replication_slots' counts wrong or not reset
#   * pg_replication_slots not showing the slot, or keeping it after DROP SUBSCRIPTION
#   * LSNs in another unit than the log's bytes: pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn) not the
#     bytes written since the subscriber confirmed, or not 0 once it caught up
#   * a confirmed position not reaching the slots file, or a worker killed after it starting from an older one
#   * a slot further behind than the changes kept in memory refused or served from a gap (the log not read)
#   * a transaction past the memory bound lost or invalidating the slots; a streaming subscriber's blocks or stream
#     commit malformed; the transaction's file kept after every slot confirmed it
#   * a replication connection on a shard that reads the database on a mirror kept there, where no slot can be made
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a Postgres 18 subscriber follows the runtime over pgoutput ==="
[ -n "$(pg_bin)" ] || { echo "  SKIP: no Postgres server to subscribe with"; exit 0; }
daemon_isolate sqldb_pgoutput
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2371)); PGP=$((SL_PORT_BASE + 2372))
trap 'pg_stop; daemon_stop' EXIT
pg_start "$PGP" || { echo "  SKIP: Postgres did not start"; exit 0; }
sql_users "$T/users" postgres postgres --admin; chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql pub -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" >/dev/null || { bad "the runtime answers" "no answer"; exit 1; }

on_pg()  { PGPASSWORD=postgres "$(pg_bin)/psql" -XAtq -v ON_ERROR_STOP=1 -h "$PG_SOCK" -p "$PGP" -U postgres -d postgres -c "$1" 2>&1; }
on_skl() { sql_psql "$P" postgres postgres postgres "$1"; }
# The same rows on both sides: the runtime's for `$1`, Postgres' for `$2` (default the same query).
same() { [ "$(on_skl "$1")" = "$(on_pg "${2:-$1}")" ]; }
# Until the rows agree, `$3` seconds at most; then a check that says how they differ.
agree() {  # <name> <runtime query> [postgres query] [seconds]
    local until=$(( SECONDS + ${4:-30} ))
    while [ "$SECONDS" -lt "$until" ]; do same "$2" "${3:-$2}" && { ok "$1"; return 0; }; sleep 0.5; done
    bad "$1" "runtime $(on_skl "$2" | wc -l) rows, Postgres $(on_pg "${3:-$2}" | wc -l); first difference: $(diff <(on_skl "$2") <(on_pg "${3:-$2}") | head -4 | tr '\n' ' ') -- subscriber log: $(grep -E 'ERROR|FATAL' "$SOCKETLEY_TMPD/pg.log" | tail -2 | tr '\n' ' ')"
    return 1
}
TQ="SELECT id, v, n FROM t ORDER BY id"
FQ="SELECT id, w FROM f ORDER BY id"
FQ_SKL="SELECT id, w FROM f WHERE id > 10 ORDER BY id"
CQ_SKL="SELECT id, a, NULL::text FROM c ORDER BY id"
CQ_PG="SELECT id, a, b FROM c ORDER BY id"

schema="CREATE TABLE t (id int PRIMARY KEY, v text, n int); CREATE TABLE f (id int PRIMARY KEY, w int); CREATE TABLE c (id int PRIMARY KEY, a text, b text)"
out=$(on_skl "$schema; INSERT INTO t SELECT g, 'v' || g, g * 2 FROM generate_series(1, 200) g; INSERT INTO f SELECT g, g FROM generate_series(1, 50) g; INSERT INTO c SELECT g, 'a' || g, 'b' || g FROM generate_series(1, 20) g; CREATE PUBLICATION p FOR TABLE t, f WHERE (id > 10), c (id, a)")
[ -z "$out" ] && ok "tables and a publication with a row filter and a column list are made" || bad "tables and a publication are made" "$out"
on_pg "$schema" >/dev/null
out=$(on_pg "CREATE SUBSCRIPTION s CONNECTION 'host=127.0.0.1 port=$P user=postgres password=postgres dbname=postgres sslmode=disable' PUBLICATION p")
grep -q "ERROR" <<<"$out" && bad "CREATE SUBSCRIPTION connects and makes its slot" "$out" || ok "CREATE SUBSCRIPTION connects and makes its slot"
synced() { [ "$(on_pg "SELECT count(*) FROM pg_subscription_rel WHERE srsubstate <> 'r'")" = 0 ] && [ "$(on_pg "SELECT count(*) FROM pg_subscription_rel")" = 3 ]; }
for _ in $(seq 1 120); do synced && break; sleep 0.5; done
synced && ok "the three tables are copied and ready" || bad "the three tables are copied and ready" "$(on_pg "SELECT srrelid::regclass, srsubstate FROM pg_subscription_rel") $(grep -E 'ERROR|FATAL' "$T/pg.log" | tail -3 | tr '\n' ' ')"
agree "the initial copy of t is whole" "$TQ"
agree "the copy of f holds only the rows its filter passes" "$FQ_SKL" "$FQ"
agree "the copy of c holds only its listed columns" "$CQ_SKL" "$CQ_PG"
out=$(on_skl "SELECT slot_name, plugin, slot_type, active FROM pg_replication_slots WHERE slot_name = 's'")
[ "$out" = "s|pgoutput|logical|t" ] && ok "pg_replication_slots shows the subscription's slot, active" || bad "pg_replication_slots shows the slot" "$out"

# Row changes, the key among them, and updates across f's filter.
on_skl "INSERT INTO t SELECT g, 'v' || g, g * 2 FROM generate_series(201, 300) g" >/dev/null
on_skl "UPDATE t SET v = v || 'x' WHERE id % 3 = 0" >/dev/null
on_skl "DELETE FROM t WHERE id % 7 = 0" >/dev/null
on_skl "UPDATE t SET id = id + 1000 WHERE id BETWEEN 10 AND 12" >/dev/null
on_skl "BEGIN; INSERT INTO t VALUES (5000, 'tx', 1); UPDATE t SET n = -1 WHERE id = 5000; DELETE FROM t WHERE id = 1; COMMIT" >/dev/null
agree "inserts, updates (of the key too) and deletes of t are followed" "$TQ"
# 5 fails the filter and 105 passes it: an insert there; 20 passes and 3 fails: a delete; 30 stays in and changes.
on_skl "UPDATE f SET id = 105 WHERE id = 5; UPDATE f SET id = 3 WHERE id = 20; UPDATE f SET w = -30 WHERE id = 30; INSERT INTO f VALUES (7, 7), (77, 77)" >/dev/null
agree "an update into f's filter arrives as an insert, one out of it as a delete" "$FQ_SKL" "$FQ"
on_skl "UPDATE c SET a = a || '!', b = 'not sent' WHERE id <= 5" >/dev/null
agree "an update of c sends its listed columns alone" "$CQ_SKL" "$CQ_PG"
on_skl "TRUNCATE f" >/dev/null
agree "TRUNCATE is followed" "$FQ_SKL" "$FQ"
on_skl "INSERT INTO f SELECT g, g FROM generate_series(1, 40) g" >/dev/null
agree "rows after the truncate are followed" "$FQ_SKL" "$FQ"

# A column added on both sides, the subscriber's first: the next Relation message names it.
on_pg "ALTER TABLE t ADD COLUMN z int" >/dev/null
on_skl "ALTER TABLE t ADD COLUMN z int" >/dev/null
on_skl "UPDATE t SET z = id * 10 WHERE id <= 50; INSERT INTO t VALUES (6000, 'z', 6, 60)" >/dev/null
agree "after ADD COLUMN the new column's values arrive" "SELECT id, v, n, z FROM t ORDER BY id"

# Disabled and enabled: the stream ends, changes go on, and the reconnect starts after what was confirmed.
on_pg "ALTER SUBSCRIPTION s DISABLE" >/dev/null
for _ in $(seq 1 40); do [ "$(on_skl "SELECT active FROM pg_replication_slots WHERE slot_name = 's'")" = f ] && break; sleep 0.25; done
on_skl "INSERT INTO t SELECT g, 'd' || g, g, g FROM generate_series(7001, 7100) g; DELETE FROM t WHERE id BETWEEN 7001 AND 7010" >/dev/null
on_pg "ALTER SUBSCRIPTION s ENABLE" >/dev/null
agree "after the subscription is enabled again it catches up, nothing twice" "SELECT id, v, n, z FROM t ORDER BY id"

# The runtime's worker killed in the middle of a stream of single-row commits: what the subscriber had not confirmed
# comes again from the slot after the restart, what it had does not. A lock on t on the subscriber holds its apply
# worker at the stream's first change, so none of the stream is confirmed when the worker goes.
( printf 'BEGIN;\nLOCK TABLE t IN ACCESS EXCLUSIVE MODE;\n'; while [ ! -e "$T/unlock" ]; do sleep 0.1; done; printf 'COMMIT;\n' ) |
    PGPASSWORD=postgres "$(pg_bin)/psql" -Xq -h "$PG_SOCK" -p "$PGP" -U postgres -d postgres >/dev/null 2>&1 &
locker=$!
for _ in $(seq 1 50); do [ "$(on_pg "SELECT count(*) FROM pg_locks WHERE relation = 't'::regclass AND mode = 'AccessExclusiveLock' AND granted")" = 1 ] && break; sleep 0.1; done
# Rows of 20 kB, so the stream outgrows the sockets' buffers: the walsender waits on a full socket, and most of the
# stream is still unsent when the worker goes.
for i in $(seq 8001 9500); do echo "INSERT INTO t VALUES ($i, repeat('k$i', 4000), $i, $i);"; done > "$T/stream.sql"
( PGPASSWORD=postgres "$(psql_bin)" -Xq "host=127.0.0.1 port=$P user=postgres dbname=postgres sslmode=disable" -f "$T/stream.sql" >"$T/stream.out" 2>&1 ) &
loader=$!
# Under load the loader takes its 300 rows in far more than the 10 s it takes alone (250 after 10 s, 12 files beside it).
for _ in $(seq 1 600); do [ "$(on_skl "SELECT count(*) FROM t WHERE id > 8000")" -gt 300 ] 2>/dev/null && break; sleep 0.1; done
w=$(ss -Hltnp "sport = :$P" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[ -n "$w" ] && kill -9 "$w"
wait "$loader"
for _ in $(seq 1 40); do sql_ready "$P" >/dev/null && break; sleep 0.25; done
sql_ready "$P" >/dev/null || "$BIN" start pub >/dev/null 2>&1
confirmed=$(on_skl "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 's'")
touch "$T/unlock"; wait "$locker"
w2=$(ss -Hltnp "sport = :$P" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[ -n "$w" ] && [ -n "$w2" ] && [ "$w" != "$w2" ] && sql_ready "$P" >/dev/null && ok "the runtime is back in a new worker after its worker was killed mid-stream" ||
    bad "the runtime is back in a new worker" "worker $w, now ${w2:-none}: $(tail -3 "$SOCKETLEY_DLOG")"
committed=$(on_skl "SELECT count(*) FROM t WHERE id > 8000")
[ "${committed:-0}" -gt 300 ] && ok "commits went on until the kill ($committed rows, the slot confirmed at $confirmed)" || bad "commits went on until the kill" "$committed"
agree "after the restart the subscriber holds every committed row once" "SELECT id, md5(v), n, z FROM t ORDER BY id" "" 60
on_skl "INSERT INTO t VALUES (9999, 'after', 1, 1)" >/dev/null
agree "and follows what comes after" "SELECT id, md5(v), n, z FROM t ORDER BY id"
grep -q "duplicate key" "$T/pg.log" && bad "no change was applied twice" "$(grep 'duplicate key' "$T/pg.log" | head -2)" || ok "no change was applied twice"

# A reader that stops reading: the walsender fills the socket and waits; once the reader drains it, the rest follows
# without waiting for the next commit or keepalive. pg_recvlogical sends its status once a minute here.
R="host=127.0.0.1 port=$P user=postgres dbname=postgres sslmode=disable replication=database"
PGPASSWORD=postgres "$(pg_bin)/pg_recvlogical" -d "$R" --slot r1 --create-slot -P pgoutput >"$T/r1.log" 2>&1
PGPASSWORD=postgres "$(pg_bin)/pg_recvlogical" -d "$R" --slot r1 --start -o proto_version=1 -o publication_names=p \
    -f "$T/r1.bin" -s 60 -F 0 -v >>"$T/r1.log" 2>&1 &
reader=$!
for _ in $(seq 1 50); do [ "$(on_skl "SELECT active FROM pg_replication_slots WHERE slot_name = 'r1'")" = t ] && break; sleep 0.1; done
kill -STOP "$reader"
# Commits one by one, so the sender stops between them once the socket's buffer is full.
for i in $(seq 20001 23000); do echo "INSERT INTO t VALUES ($i, repeat('r', 20000), $i, $i);"; done > "$T/fill.sql"
PGPASSWORD=postgres "$(psql_bin)" -Xq "host=127.0.0.1 port=$P user=postgres dbname=postgres sslmode=disable" -f "$T/fill.sql" >/dev/null 2>&1
sleep 1
kill -CONT "$reader"
t0=$(date +%s%N)
for _ in $(seq 1 1000); do [ "$(stat -c %s "$T/r1.bin" 2>/dev/null || echo 0)" -ge 60000000 ] && break; sleep 0.01; done
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
got=$(stat -c %s "$T/r1.bin" 2>/dev/null || echo 0)
# Drained in some 35 ms; a sender woken only by the 100 ms tick takes over a second for the 15 fills of its 4 MB.
[ "$got" -ge 60000000 ] && [ "$ms" -lt 600 ] && ok "a reader that drains a full socket gets the rest at once ($got bytes in $ms ms)" ||
    bad "a reader that drains a full socket gets the rest at once" "$got bytes after $ms ms; slot $(on_skl "SELECT active, confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 'r1'"); reader: $(tail -4 "$T/r1.log" | tr '\n' ' ')"
kill "$reader" 2>/dev/null; wait "$reader" 2>/dev/null
for _ in $(seq 1 40); do [ "$(on_skl "SELECT active FROM pg_replication_slots WHERE slot_name = 'r1'")" = f ] && break; sleep 0.1; done
PGPASSWORD=postgres "$(psql_bin)" -XAtq "$R" -c "DROP_REPLICATION_SLOT r1" >/dev/null 2>&1

# LSNs count the log's bytes, as Postgres' do: a subscriber held back lags by the bytes written since, which
# pg_wal_lsn_diff over pg_replication_slots says as a monitoring tool asks it.
TQ5="SELECT id, md5(v), n FROM t ORDER BY id"
on_pg "ALTER SUBSCRIPTION s DISABLE" >/dev/null
for _ in $(seq 1 40); do [ "$(on_skl "SELECT active FROM pg_replication_slots WHERE slot_name = 's'")" = f ] && break; sleep 0.25; done
before=$(on_skl "SELECT pg_current_wal_lsn()")
# 100 MB in single-row commits: far past the changes kept in memory (64 MB), so the slot reads them from the log.
for i in $(seq 30001 35000); do echo "INSERT INTO t VALUES ($i, repeat('w', 20000), $i, $i);"; done > "$T/far.sql"
PGPASSWORD=postgres "$(psql_bin)" -Xq "host=127.0.0.1 port=$P user=postgres dbname=postgres sslmode=disable" -f "$T/far.sql" >/dev/null 2>&1
wrote=$(on_skl "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '$before')::bigint")
lag=$(on_skl "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint FROM pg_replication_slots WHERE slot_name = 's'")
# 5000 rows of 20 kB are 100 MB of the log and a little more; counted in commits they would be 5000.
[ "${wrote:-0}" -ge 100000000 ] && [ "$wrote" -lt 120000000 ] && [ "${lag:-0}" -ge "$wrote" ] &&
    ok "the slot's lag is the bytes written since it was confirmed ($lag behind, $wrote written)" ||
    bad "the slot's lag is the bytes written since it was confirmed" "lag $lag, written $wrote since $before"
on_pg "ALTER SUBSCRIPTION s ENABLE" >/dev/null
agree "a slot 100 MB behind the changes in memory gets them from the log" "$TQ5" "" 120
lag=
for _ in $(seq 1 60); do
    lag=$(on_skl "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint FROM pg_replication_slots WHERE slot_name = 's'")
    [ "$lag" = 0 ] && break; sleep 0.5
done
[ "$lag" = 0 ] && ok "once the subscriber confirmed the last commit, the lag is 0" || bad "the lag after catching up is 0" "$lag"
# The stream as monitoring sees it: pg_stat_replication's walsender row, pg_stat_replication_slots' counts, and
# pg_stat_reset_replication_slot.
out=$(on_skl "SELECT application_name, usename, state, sent_lsn = flush_lsn, flush_lsn = (SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 's'), sync_state, reply_time IS NOT NULL FROM pg_stat_replication")
[ "$out" = "s|postgres|streaming|t|t|async|t" ] && ok "pg_stat_replication shows the subscriber's stream caught up" ||
    bad "pg_stat_replication shows the stream" "$out"
out=$(on_skl "SELECT total_txns > 5000, total_bytes > 100000000, stats_reset IS NULL FROM pg_stat_replication_slots WHERE slot_name = 's'")
[ "$out" = "t|t|t" ] && ok "pg_stat_replication_slots counts the transactions and bytes sent" ||
    bad "pg_stat_replication_slots counts what was sent" "$out: $(on_skl "SELECT * FROM pg_stat_replication_slots")"
out=$(on_skl "SELECT pg_stat_reset_replication_slot('s'); SELECT total_txns, total_bytes, stats_reset IS NOT NULL FROM pg_stat_replication_slots WHERE slot_name = 's'")
[ "$(tail -1 <<<"$out")" = "0|0|t" ] && ok "pg_stat_reset_replication_slot sets them to 0" || bad "the reset sets the counts to 0" "$out"
out=$(on_skl "SELECT pg_stat_reset_replication_slot('nosuch')")
grep -q 'replication slot "nosuch" does not exist' <<<"$out" && ok "a reset of a slot that is none is refused" || bad "a reset of no slot" "$out"

# The confirmed position reaches the slots file within a few seconds, written off the loop, and a worker killed after
# it starts from there: the subscriber, disabled meanwhile, would otherwise get from the slot what it already holds.
on_pg "ALTER SUBSCRIPTION s DISABLE" >/dev/null
for _ in $(seq 1 40); do [ "$(on_skl "SELECT active FROM pg_replication_slots WHERE slot_name = 's'")" = f ] && break; sleep 0.25; done
c=$(on_skl "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 's'")
IFS=/ read -r hi lo <<<"$c"; cn=$(( (16#${hi:-0} << 32) | 16#${lo:-0} ))
sf=$(find "$T/db" -name slots | head -1); held=
for _ in $(seq 1 60); do held=$(awk '$1 == "s" { print $3 }' "$sf" 2>/dev/null); [ "$held" = "$cn" ] && break; sleep 0.25; done
[ "$held" = "$cn" ] && ok "the slots file holds the confirmed position within seconds ($c)" ||
    bad "the slots file holds the confirmed position" "file ${held:-none} ($sf), slot $c = $cn"
[ -z "$(find "$T/db" -name 'slots.*.tmp')" ] && ok "no half-written slots file is left beside it" ||
    bad "no half-written slots file is left" "$(find "$T/db" -name 'slots.*.tmp')"
w=$(ss -Hltnp "sport = :$P" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[ -n "$w" ] && kill -9 "$w"
for _ in $(seq 1 40); do sleep 0.25; w2=$(ss -Hltnp "sport = :$P" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
    [ -n "$w2" ] && [ "$w2" != "$w" ] && sql_ready "$P" >/dev/null && break; done
sql_ready "$P" >/dev/null || "$BIN" start pub >/dev/null 2>&1
out=$(on_skl "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 's'")
[ "$out" = "$c" ] && ok "after the worker is killed the slot starts from the position confirmed before" ||
    bad "the slot starts from the position confirmed before the kill" "$out, confirmed $c"
on_pg "ALTER SUBSCRIPTION s ENABLE" >/dev/null

# One transaction of 110 MB: its changes go to a file past the memory bound and reach a subscriber with streaming on
# in blocks before the commit, and one without streaming whole after it; the file goes once both confirmed.
on_pgd() { PGPASSWORD=postgres "$(pg_bin)/psql" -XAtq -v ON_ERROR_STOP=1 -h "$PG_SOCK" -p "$PGP" -U postgres -d "$1" -c "$2" 2>&1; }
on_skl "CREATE TABLE big (id int PRIMARY KEY, v text); CREATE PUBLICATION pb FOR TABLE big" >/dev/null
on_pg "CREATE TABLE big (id int PRIMARY KEY, v text)" >/dev/null
on_pg "CREATE DATABASE sub2" >/dev/null
on_pgd sub2 "CREATE TABLE big (id int PRIMARY KEY, v text)" >/dev/null
CONN="host=127.0.0.1 port=$P user=postgres password=postgres dbname=postgres sslmode=disable"
out=$(on_pg "CREATE SUBSCRIPTION sb_on CONNECTION '$CONN' PUBLICATION pb WITH (streaming = on)")
out+=$(on_pgd sub2 "CREATE SUBSCRIPTION sb_off CONNECTION '$CONN' PUBLICATION pb WITH (streaming = off)")
grep -q ERROR <<<"$out" && bad "subscriptions with streaming on and off" "$out" || ok "subscriptions with streaming on and off"
for _ in $(seq 1 60); do [ "$(on_skl "SELECT count(*) FROM pg_replication_slots WHERE slot_name IN ('sb_on', 'sb_off') AND active")" = 2 ] && break; sleep 0.5; done
# A lock on big holds the streaming subscriber's apply at the commit, after it has every block of the transaction.
( printf 'BEGIN;\nLOCK TABLE big IN ACCESS EXCLUSIVE MODE;\n'; while [ ! -e "$T/unlock_big" ]; do sleep 0.1; done; printf 'COMMIT;\n' ) |
    PGPASSWORD=postgres "$(pg_bin)/psql" -Xq -h "$PG_SOCK" -p "$PGP" -U postgres -d postgres >/dev/null 2>&1 &
locker=$!
for _ in $(seq 1 50); do [ "$(on_pg "SELECT count(*) FROM pg_locks WHERE relation = 'big'::regclass AND mode = 'AccessExclusiveLock' AND granted")" = 1 ] && break; sleep 0.1; done
# The position inside the transaction, before its commit: what the slot may be confirmed up to until it is applied.
Lb=$(on_skl "INSERT INTO big SELECT g, repeat(md5(g::text), 32) FROM generate_series(1, 110000) g; SELECT pg_current_wal_lsn()")
spills=$(find "$T/db" -name '*.spill' | wc -l)
[ "$spills" -ge 1 ] && ok "the transaction's changes went to a file" || bad "the transaction's changes went to a file" "$spills files"
# A subscriber confirms the last position it received once nothing it applied waits for its disk: what the blocks of an
# uncommitted transaction say they reach must stay before that transaction, or its slot passes it unapplied.
# The apply waits on the lock once the commit has come, after every block before it.
for _ in $(seq 1 480); do [ "$(on_pg "SELECT count(*) FROM pg_locks WHERE relation = 'big'::regclass AND NOT granted")" -ge 1 ] && break; sleep 0.5; done
sleep 1
out="$(on_skl "SELECT confirmed_flush_lsn <= '$Lb' FROM pg_replication_slots WHERE slot_name = 'sb_on'")|$(on_pg "SELECT count(*) FROM pg_locks WHERE relation = 'big'::regclass AND NOT granted")"
[ "$out" = "t|1" ] && ok "a slot is not confirmed past a streamed transaction its subscriber has not applied" ||
    bad "a slot is not confirmed past a streamed transaction its subscriber has not applied" "$out: $(on_skl "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = 'sb_on'"), the transaction at $Lb, $(on_pg "SELECT received_lsn FROM pg_stat_subscription WHERE subname = 'sb_on' AND relid IS NULL") received"
touch "$T/unlock_big"; wait "$locker" 2>/dev/null
BQ="SELECT count(*), sum(length(v)), md5(string_agg(md5(v), ',' ORDER BY id)) FROM big"
agree "a transaction of 110 MB reaches a subscriber with streaming on whole" "$BQ" "" 240
until=$(( SECONDS + 240 ))
while [ "$SECONDS" -lt "$until" ] && [ "$(on_skl "$BQ")" != "$(on_pgd sub2 "$BQ")" ]; do sleep 1; done
[ "$(on_skl "$BQ")" = "$(on_pgd sub2 "$BQ")" ] && ok "and one without streaming whole after its commit" ||
    bad "a transaction of 110 MB reaches a subscriber without streaming" "runtime $(on_skl "$BQ"), Postgres $(on_pgd sub2 "$BQ"); $(grep -E 'ERROR|FATAL' "$T/pg.log" | tail -2 | tr '\n' ' ')"
out=$(on_skl "SELECT slot_name, spill_txns, spill_count > 1, spill_bytes > 50000000, stream_txns, stream_count > 1, stream_bytes > 100000000, mem_exceeded_count FROM pg_stat_replication_slots WHERE slot_name IN ('sb_on', 'sb_off') ORDER BY 1")
[ "$out" = "$(printf 'sb_off|1|t|t|0|f|f|1\nsb_on|0|f|f|1|t|t|1')" ] &&
    ok "the slots count the transaction past the bound: spilled to one subscriber, streamed to the other" ||
    bad "the slots count the transaction past the bound" "$out"
for _ in $(seq 1 60); do [ "$(find "$T/db" -name '*.spill' | wc -l)" = 0 ] && break; sleep 0.5; done
[ "$(find "$T/db" -name '*.spill' | wc -l)" = 0 ] && ok "the file goes once every slot confirmed the commit" ||
    bad "the file goes once every slot confirmed the commit" "$(find "$T/db" -name '*.spill'); $(on_skl "SELECT slot_name, confirmed_flush_lsn FROM pg_replication_slots")"
on_pgd sub2 "DROP SUBSCRIPTION sb_off" >/dev/null
on_pg "DROP SUBSCRIPTION sb_on" >/dev/null

# FOR ALL SEQUENCES: a Postgres 19 subscriber copies the sequences' values at CREATE SUBSCRIPTION, and again at
# ALTER SUBSCRIPTION ... REFRESH SEQUENCES, through its sequencesync worker's query on the runtime.
on_skl "CREATE SEQUENCE sq1 START 100; CREATE SEQUENCE sq2 AS int INCREMENT 5; SELECT nextval('sq1'), nextval('sq1'), nextval('sq2'); CREATE PUBLICATION pseq FOR ALL SEQUENCES" >/dev/null
on_pg "CREATE SEQUENCE sq1 START 100; CREATE SEQUENCE sq2 AS int INCREMENT 5" >/dev/null
out=$(on_pg "CREATE SUBSCRIPTION ssq CONNECTION '$CONN' PUBLICATION pseq")
grep -q ERROR <<<"$out" && bad "a subscription to FOR ALL SEQUENCES" "$out" || ok "a subscription to FOR ALL SEQUENCES"
SQ="SELECT last_value, is_called FROM sq1 UNION ALL SELECT last_value, is_called FROM sq2"
agree "the subscriber's sequences take the runtime's values" "$SQ" "" 60
on_skl "SELECT nextval('sq1') FROM generate_series(1, 40); SELECT nextval('sq2')" >/dev/null
on_pg "ALTER SUBSCRIPTION ssq REFRESH SEQUENCES" >/dev/null
agree "and again after REFRESH SEQUENCES" "$SQ" "" 60
on_pg "DROP SUBSCRIPTION ssq" >/dev/null

on_pg "DROP SUBSCRIPTION s" >/dev/null
out=$(on_skl "SELECT count(*) FROM pg_replication_slots")
[ "$out" = 0 ] && ok "DROP SUBSCRIPTION drops the slot on the runtime" || bad "DROP SUBSCRIPTION drops the slot" "$out"

# Four shards: a replication connection to a database whose pages another shard owns goes to that shard, even where
# this one already reads the database on a mirror, since only the owner has the log and the slots (W1 with a slot at
# --shards 4 was refused "served by a database of one node only", 2026-12-07).
P4=$((SL_PORT_BASE + 2373))
"$BIN" create sql pub4 -p "$P4" --shards 4 --users "$T/users" --dir "$T/db4" -s >/dev/null 2>&1 || bad "a runtime of four shards starts" "$(tail -3 "$SOCKETLEY_DLOG")"
sql_ready "$P4" >/dev/null || bad "the runtime of four shards answers" "no answer"
for d in s1 s2 s3 s4; do sql_psql "$P4" postgres postgres postgres "CREATE DATABASE $d" >/dev/null; done
# Sessions on every shard of every database, so the shards that do not own one read it on a ready mirror.
for _ in $(seq 1 6); do for d in s1 s2 s3 s4; do sql_psql "$P4" postgres postgres $d "SELECT 1" >/dev/null; done; done
made=0; why=""
for d in s1 s2 s3 s4; do
    for k in 1 2 3; do
        R4="host=127.0.0.1 port=$P4 user=postgres dbname=$d sslmode=disable replication=database"
        if out=$(PGPASSWORD=postgres "$(pg_bin)/pg_recvlogical" -d "$R4" --slot ${d}_$k --create-slot -P pgoutput 2>&1); then
            made=$((made + 1))
        else
            why="$d: $out"
        fi
    done
done
[ "$made" = 12 ] && ok "every database of four shards takes a slot on every connection (12 of 12)" ||
    bad "every database of four shards takes a slot on every connection" "$made of 12; $why"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
