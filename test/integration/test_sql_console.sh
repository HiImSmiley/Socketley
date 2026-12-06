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
#   * databases missing a database or listing it on both shards; locks without the holder's row lock or the wait
#     behind it, or under another session's id; checkpoint answered without a checkpoint run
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
# public gives app USAGE alone, as since Postgres 15: its tables are a GRANT's, given as the runtime itself.
"$BIN" pc query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1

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

# databases, locks and checkpoint: each shard's own under one header
DBS=$("$BIN" pc databases 2>&1)
ok "$(head -1 <<<"$DBS" | cut -f1,10)" "$(printf 'database\tstate')" "databases answers under its header"
ok "$(awk -F'\t' '$1 == "postgres" {print $10}' <<<"$DBS")" "ok" "databases lists postgres once, ok"
q "CREATE TABLE lk (id int PRIMARY KEY, v int)" >/dev/null
q "INSERT INTO lk VALUES (1, 0)" >/dev/null
"$PY" - "$P" "$BIN" <<'PY' > "$T/locks.out" 2>&1
import subprocess, sys, threading, time, psycopg
port, bin_ = int(sys.argv[1]), sys.argv[2]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable"
a = psycopg.connect(dsn + " application_name=holder")
b = psycopg.connect(dsn + " application_name=waiter")
a.execute("SELECT * FROM lk WHERE id = 1 FOR UPDATE").fetchall()
t = threading.Thread(target=lambda: (b.execute("UPDATE lk SET v = 1 WHERE id = 1"), b.commit()))
t.start()
time.sleep(0.5)
sessions = subprocess.run([bin_, "pc", "sessions"], capture_output=True, text=True).stdout
ids = {ln.split("\t")[3]: ln.split("\t")[0] for ln in sessions.splitlines()[1:] if len(ln.split("\t")) > 3}
for ln in subprocess.run([bin_, "pc", "locks"], capture_output=True, text=True).stdout.splitlines()[1:]:
    f = ln.split("\t")
    if f[2] == "row" and f[3] == "lk":
        who = "holder" if f[1] == ids.get("holder") else "waiter" if f[1] == ids.get("waiter") else "?"
        print("row", who, f[4], f[5], flush=True)
a.commit()
t.join(5)
print("waiter done", not t.is_alive(), flush=True)
PY
ok "$(grep -c '^row holder ForUpdateLock granted$' "$T/locks.out")" "1" "locks shows the holder's FOR UPDATE row lock, granted"
ok "$(grep -c '^row waiter ForNoKeyUpdateLock waiting$' "$T/locks.out")" "1" "and the UPDATE waiting for it, by its session"
ok "$(sed -n 's/^waiter done //p' "$T/locks.out")" "True" "the waiter goes on once the holder commits"
grep -q Traceback "$T/locks.out" && tail -4 "$T/locks.out" | sed 's/^/    /'
c0=$(awk -F'\t' '$1 == "postgres" {print $9}' <<<"$("$BIN" pc databases)")
"$BIN" pc checkpoint postgres
ok "$?" "0" "checkpoint is answered"
c1=$c0
for i in $(seq 1 50); do
    c1=$(awk -F'\t' '$1 == "postgres" {print $9}' <<<"$("$BIN" pc databases)")
    [ "${c1:-0}" -gt "${c0:-0}" ] && break; sleep 0.1
done
ok "$([ "${c1:-0}" -gt "${c0:-0}" ] && echo yes || echo "no ($c0 -> $c1)")" "yes" "checkpoint runs one on postgres"

# A statement prepared once and run in transactions of its own counts under its own text, not under the BEGIN before it.
"$PY" - "$P" <<'PY' > "$T/prep.out" 2>&1
import sys, psycopg
c = psycopg.connect(f"host=127.0.0.1 port={sys.argv[1]} user=app password=app-pw dbname=postgres sslmode=disable")
for i in range(10):
    with c.transaction():
        c.execute("SELECT v FROM lk WHERE id = %s", (1,), prepare=True).fetchall()
print("ran", flush=True)
PY
grep -q Traceback "$T/prep.out" && tail -4 "$T/prep.out" | sed 's/^/    /'
TOP=$("$BIN" pc top 100 2>&1)
ok "$(awk -F'\t' '$NF ~ /^select v from lk where id = \$1$/ {print $2}' <<<"$TOP")" "10" \
   "a prepared statement run ten times after a BEGIN each counts ten calls under its own text"

STATS=$("$BIN" stats pc 2>&1)
for f in clients signed_in queries kills; do
    ok "$(grep -c "^$f:" <<<"$STATS" | awk '{print ($1 > 0) ? "yes" : "no"}')" "yes" "stats carries $f"
done

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
