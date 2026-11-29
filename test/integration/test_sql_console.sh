#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's own console commands and CLI verbs (plan 6.11, 8.12) in front of a real
# Postgres -- SHOW STATEMENTS counting calls per fingerprint with literals taken out, SHOW PINNED naming a session
# pinned by a temporary table, SHOW RULES listing the rules file; the verbs pools, clients, servers and top answering
# what the console answers; pause/resume holding and releasing a query; kill-client ending one client and no other;
# stats carrying pools, clients, servers and pinned counts; the console summing over shards.
# Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * calls of one statement shape counted under several fingerprints (literals left in) or not counted at all
#   * a pinned session (CREATE TEMP) not shown, or not pinned (its next transaction on another server loses the table)
#   * a verb answering otherwise than the console it mirrors, or a verb missing
#   * kill-client ending the wrong client, or none
#   * a sharded runtime's console answering for one shard only (calls from clients on other shards missing)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_console
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1942))
P=$((SL_PORT_BASE + 1943))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql console and verbs ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE kv (k int PRIMARY KEY, v text); INSERT INTO kv SELECT g, 'v' || g FROM generate_series(1, 100) g;
        ALTER TABLE kv OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw
printf '*  db=*\nconsole  app\n' > "$T/databases"
printf 'table  nothing_here  log=all\n' > "$T/rules"

daemon_start "$BIN"
"$BIN" create sql pc -p "$P" --shards 2 --backend "127.0.0.1:$PGP" --pool transaction --pool-size 4 \
      --users "$T/users" --credentials "$T/creds" --databases "$T/databases" --rules "$T/rules" -s >/dev/null 2>&1
ok "$?" 0 "a two-shard runtime with a console line starts"
sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }

q() { PGPASSWORD=app-pw timeout 20 "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$P user=app dbname=app sslmode=disable" -c "$1" 2>&1; }
adm() { PGPASSWORD=app-pw timeout 10 "$(pg_bin)/psql" -X -A -F '|' -P footer=off "host=127.0.0.1 port=$P user=app dbname=socketley sslmode=disable" -c "$1" 2>&1; }

# 40 connections (so both shards serve some), each one statement of one shape with another literal
for i in $(seq 1 40); do q "SELECT v FROM kv WHERE k = $i" >/dev/null; done
sleep 1
ST=$(adm "SHOW STATEMENTS")
row=$(grep -i 'FROM kv WHERE k' <<<"$ST")
ok "$(grep -c . <<<"$row")" "1" "SHOW STATEMENTS: forty literals of one shape are one fingerprint"
calls=$(awk -F'|' 'NR==1{for(i=1;i<=NF;i++) if($i=="calls") c=i} /FROM kv WHERE k/{print $c}' <<<"$ST")
ok "$calls" "40" "counted forty times, over both shards"
ok "$(grep -c "= 17" <<<"$row")" "0" "with its literals taken out"

# a pinned session
python3 - "$P" <<'PY' > "$T/pin.out" 2>&1 &
import sys, time, psycopg
c = psycopg.connect(f"host=127.0.0.1 port={sys.argv[1]} user=app password=app-pw dbname=app sslmode=disable", autocommit=True)
c.execute("CREATE TEMP TABLE mine (a int)"); c.execute("INSERT INTO mine VALUES (1)")
ok = all(c.execute("SELECT count(*) FROM mine").fetchone()[0] == 1 for _ in range(20))
print("temp_kept", ok, flush=True)
time.sleep(4)
PY
PINNER=$!
sleep 1.5
ok "$(adm "SHOW PINNED" | grep -ci 'temp')" "1" "SHOW PINNED names the session pinned by a temporary table"
wait "$PINNER" 2>/dev/null
ok "$(sed -n 's/^temp_kept //p' "$T/pin.out")" "True" "and the pinned session keeps its table over twenty transactions"
ok "$(adm "SHOW RULES" | grep -c 'nothing_here')" "1" "SHOW RULES lists the rules file"

# verbs mirror the console
ok "$("$BIN" pc pools 2>&1 | grep -c 'app')" "$(adm "SHOW POOLS" | awk -F'|' 'NR>1 && $1=="app"' | wc -l | tr -d ' ')" "pools answers the console's pool rows"
ok "$("$BIN" pc top 2>&1 | grep -ci 'FROM kv WHERE k')" "1" "top lists the statement"
"$BIN" pc servers >/dev/null 2>&1; ok "$?" 0 "servers answers"
"$BIN" pc clients >/dev/null 2>&1; ok "$?" 0 "clients answers"

# pause, resume
"$BIN" pc pause app >/dev/null 2>&1; ok "$?" 0 "pause app"
( q "SELECT 'after resume'" > "$T/held.out" ) &
HELD=$!
sleep 1.5
ok "$(cat "$T/held.out")" "" "a query during pause is held"
"$BIN" pc resume app >/dev/null 2>&1; ok "$?" 0 "resume app"
wait "$HELD" 2>/dev/null
ok "$(cat "$T/held.out")" "after resume" "and runs after resume"

# kill-client: the one named, no other
python3 - "$P" "$BIN" <<'PY' > "$T/kill.out" 2>&1
import subprocess, sys, time, psycopg
port, bin_ = int(sys.argv[1]), sys.argv[2]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable"
a = psycopg.connect(dsn + " application_name=victim", autocommit=True)
b = psycopg.connect(dsn + " application_name=bystander", autocommit=True)
a.execute("SELECT 1"); b.execute("SELECT 1")
out = subprocess.run([bin_, "pc", "clients"], capture_output=True, text=True).stdout
cid = next((ln.split()[0] for ln in out.splitlines() if "victim" in ln), None)
print("found", cid is not None, flush=True)
subprocess.run([bin_, "pc", "kill-client", str(cid)], capture_output=True)
time.sleep(0.5)
for name, c in (("victim", a), ("bystander", b)):
    try:
        c.execute("SELECT 1"); print(name, "open")
    except Exception:
        print(name, "closed")
PY
v() { sed -n "s/^$1 //p" "$T/kill.out" | head -1; }
ok "$(v found)" "True" "clients lists a client by its application with an id"
ok "$(v victim)" "closed" "kill-client ends the client it names"
ok "$(v bystander)" "open" "and no other"

STATS=$("$BIN" stats pc 2>&1)
for f in pools clients servers pinned; do
    ok "$(grep -ci "$f" <<<"$STATS" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes" "stats carries $f"
done

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
