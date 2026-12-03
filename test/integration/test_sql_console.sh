#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: the sql runtime's console (the database socketley) and its CLI verbs (sqldb_P61 8.12) -- SHOW
# STATEMENTS counting calls per fingerprint with literals taken out, and the verb top joining both shards' counts;
# SHOW SESSIONS and the verb
# sessions naming a session by its application; kill-session ending the one it names and no other; SHOW VERSION, SHOW
# CONFIG and SHOW STATS; top answering what the console answers; stats carrying its figures.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * calls of one statement shape counted under several fingerprints (literals left in) or not counted at all
#   * a sharded runtime's top answering for one shard only (calls from clients on the other shard missing)
#   * a verb answering otherwise than the console it mirrors, or a verb missing
#   * kill-session ending the wrong session, or none
#   * a console statement handed to the engine (0A000) instead of answered by the runtime
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required"; exit 0; }

daemon_isolate sql_console
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1943))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql console and verbs ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"

daemon_start "$BIN"
"$BIN" create sql pc -p "$P" --shards 2 --users "$T/users" -s >/dev/null 2>&1
ok "$?" 0 "a two-shard runtime starts"
sql_ready "$P" || { echo "  FAIL: the runtime never answered"; exit 1; }

q() { PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" -c "$1" 2>&1; }
adm() { PGPASSWORD=app-pw timeout 10 "$(pg_tool psql)" -X -A -F '|' -P footer=off "host=127.0.0.1 port=$P user=app dbname=socketley sslmode=disable" -c "$1" 2>&1; }

# 40 connections (so both shards serve some), each one statement of one shape with another literal
for i in $(seq 1 40); do q "SELECT v FROM kv WHERE k = $i" >/dev/null; done
ST=$(adm "SHOW STATEMENTS")
row=$(grep -i 'FROM kv WHERE k' <<<"$ST")
ok "$(grep -c . <<<"$row")" "1" "SHOW STATEMENTS lists the statement once, under one fingerprint"
ok "$(grep -c "= 17" <<<"$row")" "0" "with its literals taken out"
TOP=$("$BIN" pc top 100 2>&1)
calls=$(awk -F'\t' 'NR==1{for(i=1;i<=NF;i++) if($i=="calls") c=i} tolower($0) ~ /from kv where k/{s+=$c} END{print s+0}' <<<"$TOP")
ok "$calls" "40" "top counts it forty times over both shards"

ok "$(adm "SHOW VERSION" | sed -n 2p | cut -d' ' -f1-2)" "socketley sql" "SHOW VERSION names the runtime"
ok "$(adm "SHOW CONFIG" | grep -c '^query_timeout_s|')" "1" "SHOW CONFIG lists the deadline"
ok "$(adm "SHOW STATS" | grep -c '^queries|')" "1" "SHOW STATS carries the statements' count"
ok "$(adm "SHOW NOTHING" | grep -c 'SHOW takes')" "1" "an unknown SHOW is refused by the console"
ok "$(adm "SELECT 1" | grep -c "$SQL_NO_TABLES")" "0" "a console statement never reaches the engine"

# kill-session: the one named, no other
"$PY" - "$P" "$BIN" <<'PY' > "$T/kill.out" 2>&1
import subprocess, sys, time, psycopg
port, bin_ = int(sys.argv[1]), sys.argv[2]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable"
a = psycopg.connect(dsn + " application_name=victim", autocommit=True)
b = psycopg.connect(dsn + " application_name=bystander", autocommit=True)
out = subprocess.run([bin_, "pc", "sessions"], capture_output=True, text=True).stdout
sid = next((ln.split()[0] for ln in out.splitlines() if "victim" in ln), None)
print("found", sid is not None, flush=True)
subprocess.run([bin_, "pc", "kill-session", str(sid)], capture_output=True)
time.sleep(0.5)
for name, c in (("victim", a), ("bystander", b)):
    try:
        c.execute("SELECT 1"); print(name, "open")
    except psycopg.errors.FeatureNotSupported:
        print(name, "open")
    except Exception:
        print(name, "closed")
PY
v() { sed -n "s/^$1 //p" "$T/kill.out" | head -1; }
ok "$(v found)" "True" "sessions lists a session by its application with an id"
ok "$(v victim)" "closed" "kill-session ends the session it names"
ok "$(v bystander)" "open" "and no other"
grep -q Traceback "$T/kill.out" && tail -4 "$T/kill.out" | sed 's/^/    /'

STATS=$("$BIN" stats pc 2>&1)
for f in clients signed_in queries kills; do
    ok "$(grep -c "^$f:" <<<"$STATS" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes" "stats carries $f"
done

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
