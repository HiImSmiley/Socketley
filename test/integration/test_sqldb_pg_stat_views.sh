#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the statistics views and functions postgres_exporter's default collectors read, on a sql runtime:
# pg_stat_database, pg_locks, pg_stat_bgwriter, pg_stat_checkpointer, pg_stat_archiver, pg_statio_user_tables,
# pg_stat_progress_vacuum, pg_last_xact_replay_timestamp(), pg_ls_waldir() and pg_lsn('0/0'); then a metrics runtime
# scrapes the sql runtime over postgres:// and every one of its fifteen collectors succeeds; on MySQL's protocol,
# SHOW REPLICA STATUS and information_schema.innodb_cmp/_cmpmem, so mysqld_exporter's collectors succeed over
# mysql:// too.  psql, mysql and curl drive it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a view a monitoring tool reads missing (42P01), so its collector fails and its series are gone
#   * commits, rollbacks, buffer hits or inserted rows not counted, or counted for another database
#   * a lock held by a session not in pg_locks, or not under that session's pid
#   * pg_lsn('0/0') read as a numeric (22P02), as a function of the type's name was taken before the cast
#   * pg_ls_waldir() open to a role that is no superuser
#   * SHOW REPLICA STATUS refused (1235) or the InnoDB tables missing, so a mysql:// scrape reports an error
#   * MySQL's InnoDB tables seen by a Postgres session
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_pg_stat_views
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2470)); PM=$((SL_PORT_BASE + 2471)); PY=$((SL_PORT_BASE + 2472))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
HOLD=""
trap '[ -n "$HOLD" ] && kill $HOLD 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: the statistics views postgres_exporter reads, on a sql runtime ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
sql_users "$T/users" app app-pw --admin; sql_users "$T/users" plain plain-pw; chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql s -p "$P" --users "$T/users" --dir "$T/s" -s >/dev/null 2>&1 ||
    { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$P" || { echo "  FATAL: sql does not answer"; exit 2; }
q() { PGPASSWORD="${PW:-app-pw}" timeout 30 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=${U:-app} dbname=${DB:-shop} sslmode=disable" -c "$1" 2>&1; }
DB=postgres q "CREATE DATABASE shop" >/dev/null
q "CREATE TABLE t (a int PRIMARY KEY, b text)" >/dev/null
pc0=$(q "SELECT xact_commit FROM pg_stat_database WHERE datname = 'postgres'")
for i in $(seq 1 20); do q "INSERT INTO t VALUES ($i, 'r$i')" >/dev/null; done
q "BEGIN; INSERT INTO t VALUES (100, 'gone'); ROLLBACK" >/dev/null
q "SELECT count(*) FROM t WHERE a = 5" >/dev/null

ok "$(q "SELECT xact_commit >= 20, xact_rollback >= 1, tup_inserted >= 20, blks_hit > 0, numbackends >= 1 FROM pg_stat_database WHERE datname = 'shop'")" \
   "t|t|t|t|t" "pg_stat_database counts shop's commits, its rollback, its inserts, buffer hits and the session"
ok "$(q "SELECT count(*), count(*) FILTER (WHERE datid = 0 AND datname IS NULL) FROM pg_stat_database WHERE datname IN ('shop', 'postgres') OR datname IS NULL")" \
   "3|1" "a row per database and the shared catalogs' row, datid 0"
ok "$(q "SELECT xact_commit FROM pg_stat_database WHERE datname = 'postgres'")" "$pc0" \
   "postgres' commits stay its own while shop is written"

# A row lock and a table lock held by a session that waits, seen by another under the holder's pid.
PGPASSWORD=app-pw timeout 30 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=app dbname=shop sslmode=disable" \
    -c "BEGIN" -c "SELECT pg_backend_pid()" -c "LOCK TABLE t IN SHARE MODE" -c "SELECT pg_sleep(4)" -c "COMMIT" > "$T/holder" 2>&1 &
HOLD=$!
for _ in $(seq 1 50); do [ -s "$T/holder" ] && break; sleep 0.1; done
sleep 0.5
hp=$(head -1 "$T/holder")
ok "$(q "SELECT locktype, relation = 't'::regclass, mode, granted FROM pg_locks WHERE pid = $hp AND mode = 'ShareLock'")" \
   "relation|t|ShareLock|t" "pg_locks shows the holder's SHARE lock on t under its pid"
ok "$(q "SELECT count(*) > 0 FROM pg_locks l JOIN pg_database d ON d.oid = l.database WHERE d.datname = 'shop' AND l.pid = $hp")" \
   "t" "pg_locks names the database by its oid in pg_database"
wait "$HOLD"; HOLD=""

ok "$(q "SELECT count(*) FROM pg_stat_bgwriter") $(q "SELECT num_done >= 0 FROM pg_stat_checkpointer") $(q "SELECT archived_count, failed_count FROM pg_stat_archiver")" \
   "1 t 0|0" "pg_stat_bgwriter, pg_stat_checkpointer and pg_stat_archiver each one row"
ok "$(q "SELECT relname, heap_blks_read, idx_blks_hit, toast_blks_read IS NULL FROM pg_statio_user_tables")" "t|0|0|t" \
   "pg_statio_user_tables lists t, its TOAST columns NULL"
ok "$(q "SELECT count(*) FROM pg_stat_progress_vacuum")" "0" "pg_stat_progress_vacuum has no running VACUUM"
ok "$(q "SELECT pg_lsn('0/0'), pg_wal_lsn_diff(pg_current_wal_lsn(), pg_lsn('0/0')) > 0, pg_last_xact_replay_timestamp() IS NULL")" \
   "0/0|t|t" "pg_lsn('0/0') is a cast of the text, the replay time NULL on a primary"
ok "$(q "SELECT count(*) > 0, min(size) >= 0 FROM pg_ls_waldir()")" "t|t" "pg_ls_waldir() lists the database's log files"
ok "$(U=plain PW=plain-pw q "SELECT count(*) FROM pg_ls_waldir()" | grep -c 'permission denied for function pg_ls_waldir')" "1" \
   "pg_ls_waldir() refused to a role that is no superuser"

# The fifteen collectors of postgres_exporter against the runtime itself.
printf 'app-pw\n' > "$T/creds"; chmod 600 "$T/creds"
printf 'pg postgres://app@127.0.0.1:%s/shop?sslmode=disable credentials=%s every=1s\n' "$P" "$T/creds" > "$T/scrape"
"$BIN" create metrics m -p "$PM" --every 1s --scrape "$T/scrape" -s >/dev/null 2>&1 ||
    { echo "  FATAL: create metrics: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
val1() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$PM/api/v1/query" |
         python3 -c 'import sys,json; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "-")' 2>/dev/null; }
res() { curl -s --data-urlencode "query=$1" "http://127.0.0.1:$PM/api/v1/query" |
        python3 -c 'import sys,json; r=json.load(sys.stdin)["data"]["result"]; print(" ".join(sorted(x["metric"].get("collector","?") for x in r if float(x["value"][1]) == 0)) or "none", len(r))' 2>/dev/null; }
got=""; for _ in $(seq 1 100); do got=$(res 'pg_scrape_collector_success{job="pg"}'); [ "$got" = "none 15" ] && break; sleep 0.2; done
ok "$got" "none 15" "every one of the fifteen postgres_exporter collectors succeeds against the runtime"
ok "$(res 'pg_stat_database_xact_commit{job="pg",datname="shop"} > 0' | cut -d' ' -f2)" "1" \
   "pg_stat_database_xact_commit of shop scraped"
ok "$(q "SELECT count(*) FROM information_schema.innodb_cmp" | grep -c 'does not exist')" "1" \
   "a Postgres session does not see MySQL's information_schema.innodb_cmp"

# MySQL's protocol: what mysqld_exporter's default collectors ask.
if command -v mysql >/dev/null 2>&1; then
    "$BIN" create sql my -p "$PY" --protocol mysql --users "$T/users" --dir "$T/my" -s >/dev/null 2>&1 ||
        { echo "  FATAL: create sql --protocol mysql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PY") 2>/dev/null && break; sleep 0.1; done
    my() { timeout 20 mysql --no-defaults -h127.0.0.1 -P"$PY" -uapp -papp-pw --ssl-mode=DISABLED --get-server-public-key \
           -N -B -e "$1" 2>&1 | grep -v 'Using a password'; }
    ok "$(my 'SHOW REPLICA STATUS' | wc -l) $(my 'SHOW SLAVE STATUS' | wc -l)" "0 0" \
       "SHOW REPLICA STATUS and SHOW SLAVE STATUS: no row and no error, as a server that is no replica"
    ok "$(my 'SELECT count(*), sum(compress_ops) FROM information_schema.innodb_cmp' | tr '\t' '|') $(my 'SELECT count(*) FROM information_schema.innodb_cmpmem')" \
       "5|0 5" "information_schema.innodb_cmp and _cmpmem: a row per page size, nothing compressed"
    printf 'my mysql://app@127.0.0.1:%s?sslmode=disable credentials=%s every=1s\n' "$PY" "$T/creds" > "$T/scrape2"
    "$BIN" create metrics m2 -p "$((PM + 10))" --every 1s --scrape "$T/scrape2" -s >/dev/null 2>&1 ||
        { echo "  FATAL: create metrics m2: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
    PM=$((PM + 10))
    err=""; for _ in $(seq 1 100); do err=$(val1 'mysql_exporter_last_scrape_error{job="my"}'); [ "$err" = 0 ] && break; sleep 0.2; done
    ok "$err" \
       "0" "a mysql:// scrape of the runtime ends without an error, every collector answered"
else
    echo "  SKIP: no mysql client for the MySQL half"
fi

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
