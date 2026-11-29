#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster, PgBouncer and port window, so it runs beside the others
# Integration test: the sql runtime's admin console against PgBouncer 1.26's own (plan 6.11) -- both in front of one
# Postgres, the same SHOW commands sent to the virtual database pgbouncer of each with psql, and their column names
# compared in order, so pgbouncer_exporter and the scripts written for PgBouncer read ours unchanged.  The figures
# themselves are checked for sense: a pool row for the database and user that carries traffic, its server count
# within --pool-size, a client row per open client.  Skipped without Postgres or pgbouncer.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a SHOW command PgBouncer has (POOLS, STATS, STATS_TOTALS, STATS_AVERAGES, CLIENTS, SERVERS, DATABASES, USERS,
#     CONFIG, LISTS, STATE, VERSION) missing, or answering other columns or another order than PgBouncer 1.26
#   * the console reachable by a user not named on the console line of --databases
#   * a pool row missing for the pool in use, or a server count above --pool-size, or no row for an open client
#   * PAUSE/RESUME not answered as PgBouncer answers them (a command tag), or PAUSE not holding new queries back
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }
PGBOUNCER=${PGBOUNCER:-$(command -v pgbouncer)}
[ -n "$PGBOUNCER" ] || { echo "  SKIP: pgbouncer is required"; exit 0; }

daemon_isolate sql_console_vs_pgbouncer
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1976))
PB=$((SL_PORT_BASE + 1977))
P=$((SL_PORT_BASE + 1978))
PGB_PID=""

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap '[ -n "$PGB_PID" ] && kill "$PGB_PID" 2>/dev/null; pg_stop; daemon_stop' EXIT

echo "=== Integration: the sql console against PgBouncer's ($("$PGBOUNCER" --version | head -1)) ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
VER=$(pg_sql "SELECT rolpassword FROM pg_authid WHERE rolname = 'app'")
pg_sql "CREATE ROLE admin LOGIN PASSWORD 'admin-pw'" >/dev/null
VERA=$(pg_sql "SELECT rolpassword FROM pg_authid WHERE rolname = 'admin'")

mkdir -p "$T/pgb"
printf '"app" "%s"\n"admin" "%s"\n' "$VER" "$VERA" > "$T/pgb/userlist.txt"
cat > "$T/pgb/pgbouncer.ini" <<INI
[databases]
app = host=127.0.0.1 port=$PGP dbname=app
[pgbouncer]
listen_addr = 127.0.0.1
listen_port = $PB
unix_socket_dir =
auth_type = scram-sha-256
auth_file = $T/pgb/userlist.txt
admin_users = admin
pool_mode = transaction
default_pool_size = 2
logfile = $T/pgb/pgb.log
pidfile = $T/pgb/pgb.pid
INI
"$PGBOUNCER" "$T/pgb/pgbouncer.ini" >/dev/null 2>&1 &
PGB_PID=$!

sql_users "$T/users" app app-pw && sql_users "$T/users" admin admin-pw || { echo "  FAIL: no users lines"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw
printf 'app  db=app\nconsole  admin\n' > "$T/databases"
daemon_start "$BIN"
"$BIN" create sql pc -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 2 --users "$T/users" \
      --credentials "$T/creds" --databases "$T/databases" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with a console line starts"
sql_ready "$P" && sql_ready "$PB" || { echo "  FAIL: a pooler never answered"; exit 1; }

# Traffic on both, one client left open on each, so pools, clients and servers have rows.
for port in "$PB" "$P"; do
    PGPASSWORD=app-pw "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$port user=app dbname=app sslmode=disable" \
        -c "SELECT 1" >/dev/null 2>&1
    PGPASSWORD=app-pw "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$port user=app dbname=app sslmode=disable" \
        -c "SELECT pg_sleep(10)" >/dev/null 2>&1 &
    SLEEPERS="${SLEEPERS:-} $!"
done
sleep 1
adm() { PGPASSWORD=admin-pw timeout 10 "$(pg_bin)/psql" -X -A -F '|' -P footer=off \
            "host=127.0.0.1 port=$1 user=admin dbname=pgbouncer sslmode=disable" -c "$2" 2>&1; }
for cmd in POOLS STATS STATS_TOTALS STATS_AVERAGES CLIENTS SERVERS DATABASES USERS CONFIG LISTS STATE VERSION; do
    want=$(adm "$PB" "SHOW $cmd" | head -1)
    got=$(adm "$P" "SHOW $cmd" | head -1)
    ok "$got" "$want" "SHOW $cmd: the columns of PgBouncer 1.26, in its order"
done

# Sense of the figures, read by column name.
col() { awk -F'|' -v c="$2" 'NR==1{for(i=1;i<=NF;i++) if($i==c) k=i; next} {print $k}' <<<"$1"; }
POOLS=$(adm "$P" "SHOW POOLS")
row=$(awk -F'|' 'NR>1 && $1=="app" && $2=="app"' <<<"$POOLS")
ok "$([ -n "$row" ] && echo yes)" "yes" "SHOW POOLS has a row for app/app"
srv=$(awk -F'|' 'NR==1{for(i=1;i<=NF;i++){if($i=="sv_active")a=i;if($i=="sv_idle")b=i;if($i=="sv_used")c=i}} NR>1 && $1=="app" && $2=="app"{print $a+$b+$c}' <<<"$POOLS")
ok "$([ -n "$srv" ] && [ "$srv" -ge 1 ] && [ "$srv" -le 2 ] && echo yes)" "yes" "its servers are 1 or 2 with --pool-size 2 ($srv)"
ok "$(adm "$P" "SHOW CLIENTS" | awk -F'|' 'NR>1 && $2=="app"' | wc -l | tr -d ' ')" "1" "SHOW CLIENTS lists the one open client"

# Who may: app is not on the console line.
R=$(PGPASSWORD=app-pw timeout 10 "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$P user=app dbname=pgbouncer sslmode=disable" -c "SHOW POOLS" 2>&1)
case "$R" in *"not allowed"*|*"permission denied"*|*"28000"*|*"no such database"*) ok refused refused "a user off the console line is refused the console";;
             *) ok "$R" "refused" "the console for app";; esac

# PAUSE and RESUME answer as PgBouncer's, and PAUSE holds a new query back until RESUME.
ok "$(adm "$P" "PAUSE app" | tail -1)" "$(adm "$PB" "PAUSE app" | tail -1)" "PAUSE answers as PgBouncer's"
( PGPASSWORD=app-pw timeout 10 "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$P user=app dbname=app sslmode=disable" \
      -c "SELECT 'after resume'" > "$T/held.out" 2>&1 ) &
held=$!
sleep 1.5
ok "$(cat "$T/held.out")" "" "a query during PAUSE is held"
ok "$(adm "$P" "RESUME app" | tail -1)" "$(adm "$PB" "RESUME app" | tail -1)" "RESUME answers as PgBouncer's"
wait "$held"
ok "$(cat "$T/held.out")" "after resume" "and the held query runs after RESUME"
# a bare wait would wait for the daemon daemon_start put in the background
for p in $SLEEPERS; do wait "$p" 2>/dev/null; done

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
