#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: `--drain` on a sql runtime's stop (plan 6.3, 15.1) -- a transaction running when stop comes is
# let finish and its COMMIT answered, no new client is taken meanwhile, an idle client is told the pooler is shutting
# down (57P01), and stop returns within its bound.  The same stop without --drain cuts the running transaction and
# Postgres keeps none of it, which is what makes the drained case mean something.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a running transaction cut by a drained stop (its COMMIT never answered, its row missing)
#   * a new client taken while draining, or a stop that never ends because an idle client is waited for
#   * the idle client closed without the 57P01 a Postgres shutdown sends
#   * without --drain: the cut transaction's row committed anyway (the pooler finishing it on the client's behalf)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_drain
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1970))
PD=$((SL_PORT_BASE + 1971))
PN=$((SL_PORT_BASE + 1972))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql --drain on stop ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE done (who text); ALTER TABLE done OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

daemon_start "$BIN"
"$BIN" create sql pd -p "$PD" --drain --backend "127.0.0.1:$PGP" --pool transaction \
      --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --drain starts"
"$BIN" create sql pn -p "$PN" --backend "127.0.0.1:$PGP" --pool transaction \
      --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "and one without"
sql_ready "$PD" && sql_ready "$PN" || { echo "  FAIL: the poolers never answered"; exit 1; }

for arm in drained:$PD:pd cut:$PN:pn; do
name=${arm%%:*}; rest=${arm#*:}; port=${rest%%:*}; rt=${rest##*:}
python3 - "$port" "$name" "$BIN" "$rt" <<'PY' > "$T/$name.out" 2>&1
import os, subprocess, sys, threading, time, psycopg
port, name, bin_, rt = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable connect_timeout=3"
def say(k, v): print(k, v, flush=True)
busy = psycopg.connect(dsn)
idle = psycopg.connect(dsn, autocommit=True)
res = {}
def tx():
    try:
        busy.execute("INSERT INTO done VALUES (%s)", (name,))
        busy.execute("SELECT pg_sleep(1.5)")
        busy.commit()
        res["commit"] = "answered"
    except Exception as e:
        res["commit"] = type(e).__name__
t = threading.Thread(target=tx); t.start()
time.sleep(0.4)
t0 = time.time()
stop = subprocess.Popen([bin_, "stop", rt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.3)
try:
    psycopg.connect(dsn).close(); say("new_client", "taken")
except Exception:
    say("new_client", "refused")
t.join(10)
stop.wait(15)
say("stop_secs", round(time.time() - t0, 1))
say("commit", res.get("commit"))
try:
    idle.execute("SELECT 1"); say("idle", "still served")
except Exception as e:
    say("idle", getattr(e, "sqlstate", None) or type(e).__name__)
PY
done
v() { sed -n "s/^$2 //p" "$T/$1.out" | head -1; }
ok "$(v drained commit)" "answered" "--drain: the running transaction's COMMIT is answered"
ok "$(pg_sql "SELECT count(*) FROM done WHERE who = 'drained'" app)" "1" "--drain: and its row is in Postgres"
ok "$(v drained new_client)" "refused" "--drain: no new client is taken while draining"
ok "$(v drained idle)" "57P01" "--drain: the idle client is told the pooler shuts down (57P01)"
ok "$(awk -v s="$(v drained stop_secs)" 'BEGIN{print (s != "" && s <= 4.0) ? "yes" : "no"}')" "yes" \
   "--drain: stop returns within its bound ($(v drained stop_secs) s)"
ok "$( [ "$(v cut commit)" != answered ] && echo cut)" "cut" "without --drain the running transaction is cut ($(v cut commit))"
ok "$(pg_sql "SELECT count(*) FROM done WHERE who = 'cut'" app)" "0" "and Postgres keeps none of it"
grep -h Traceback "$T"/drained.out "$T"/cut.out >/dev/null 2>&1 && tail -4 "$T"/*.out | sed 's/^/    /'

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
