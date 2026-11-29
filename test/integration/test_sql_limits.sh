#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's bounds in front of a real Postgres (plan 6.3, 6.6, 14.5) -- --max-connections
# refusing the client past it with 53300, a client waiting for a server ending with 57014 at --query-timeout (the wait
# counted), --idle-timeout closing an idle client and not a busy one, --rate-limit holding statements a second per
# connection, and a sharded start that fails (the port held without SO_REUSEPORT) leaving nothing behind and coming up
# as one shard after the port is freed (AGENTS.md a_failed_sharded_start_does_not_come_back).
# Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the client past --max-connections let in, or refused with another SQLSTATE than 53300 (libpq shows it as such)
#   * the wait for a server not counted in --query-timeout, so a queued client waits for ever
#   * --idle-timeout closing a client in the middle of a statement, or not closing an idle one
#   * --rate-limit not limiting, or limiting a connection that is under it
#   * a failed sharded start leaving a shard holding the port, or the runtime not starting again as one shard
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_limits
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1950))
PM=$((SL_PORT_BASE + 1951))
PQ=$((SL_PORT_BASE + 1952))
PI=$((SL_PORT_BASE + 1953))
PR=$((SL_PORT_BASE + 1954))
PF=$((SL_PORT_BASE + 1955))
HOLDER=""

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap '[ -n "$HOLDER" ] && kill "$HOLDER" 2>/dev/null; pg_stop; daemon_stop' EXIT

echo "=== Integration: sql bounds ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

daemon_start "$BIN"
mk() { local n=$1 p=$2; shift 2
       "$BIN" create sql "$n" -p "$p" --backend "127.0.0.1:$PGP" --pool transaction --users "$T/users" \
           --credentials "$T/creds" "$@" -s >/dev/null 2>&1; }
mk pm "$PM" --max-connections 3;                 ok "$?" 0 "--max-connections 3 starts"
mk pq "$PQ" --pool-size 1 --query-timeout 1s;    ok "$?" 0 "--pool-size 1 --query-timeout 1s starts"
mk pi "$PI" --idle-timeout 2s;                   ok "$?" 0 "--idle-timeout 2s starts"
mk pr "$PR" --rate-limit 20;                     ok "$?" 0 "--rate-limit 20 starts"
for p in "$PM" "$PQ" "$PI" "$PR"; do sql_ready "$p" || { echo "  FAIL: $p never answered"; exit 1; }; done

python3 - "$PM" "$PQ" "$PI" "$PR" <<'PY' > "$T/lim.out" 2>&1
import sys, threading, time, psycopg
pm, pq, pi, pr = map(int, sys.argv[1:5])
def dsn(p): return f"host=127.0.0.1 port={p} user=app password=app-pw dbname=app sslmode=disable connect_timeout=5"
def say(k, v): print(k, v, flush=True)
# max-connections
held = [psycopg.connect(dsn(pm), autocommit=True) for _ in range(3)]
try:
    psycopg.connect(dsn(pm)).close(); say("fourth", "let in")
except psycopg.OperationalError as e:
    say("fourth", getattr(e, "sqlstate", None) or ("53300" if "too many" in str(e) else str(e).splitlines()[0]))
held[0].close(); time.sleep(0.3)
try:
    psycopg.connect(dsn(pm)).close(); say("after_close", "let in")
except Exception as e:
    say("after_close", type(e).__name__)
# query-timeout counts the wait for the one server
a = psycopg.connect(dsn(pq), autocommit=True); b = psycopg.connect(dsn(pq), autocommit=True)
t = threading.Thread(target=lambda: a.execute("SELECT pg_sleep(0.9)")); t.start(); time.sleep(0.1)
t0 = time.time()
try:
    b.execute("SELECT pg_sleep(0.5)"); say("queued", "served")
except psycopg.errors.QueryCanceled:
    say("queued", "57014")
say("queued_secs", round(time.time() - t0, 1))
t.join()
# idle-timeout
idle = psycopg.connect(dsn(pi), autocommit=True); busy = psycopg.connect(dsn(pi), autocommit=True)
r = {}
def long():
    try: r["busy"] = busy.execute("SELECT 'busy done' FROM pg_sleep(3)").fetchone()[0]
    except Exception as e: r["busy"] = type(e).__name__
t = threading.Thread(target=long); t.start(); time.sleep(3.5); t.join()
try:
    idle.execute("SELECT 1"); say("idle", "still open")
except Exception:
    say("idle", "closed")
say("busy", r.get("busy"))
# rate-limit: 100 statements as fast as one connection can send them
c = psycopg.connect(dsn(pr), autocommit=True)
t0 = time.time(); done = 0
for i in range(60):
    try:
        c.execute("SELECT 1"); done += 1
    except Exception as e:
        say("rate_error", type(e).__name__); break
el = time.time() - t0
say("rate_secs", round(el, 1))
slow = psycopg.connect(dsn(pr), autocommit=True)
t0 = time.time()
for i in range(10):
    slow.execute("SELECT 1"); time.sleep(0.1)
say("under_rate_secs", round(time.time() - t0, 1))
PY
v() { sed -n "s/^$1 //p" "$T/lim.out" | head -1; }
ok "$(v fourth)" "53300" "--max-connections 3: the fourth client is refused with 53300"
ok "$(v after_close)" "let in" "and one is let in again once a client leaves"
ok "$(v queued)" "57014" "--query-timeout 1s counts the wait for the one server: the queued statement ends with 57014"
ok "$(awk -v s="$(v queued_secs)" 'BEGIN{print (s >= 0.8 && s <= 1.6) ? "yes" : "no"}')" "yes" "at about one second ($(v queued_secs) s)"
ok "$(v idle)" "closed" "--idle-timeout 2s closes the idle client"
ok "$(v busy)" "busy done" "and not the one running a 3 s statement"
ok "$(awk -v s="$(v rate_secs)" 'BEGIN{print (s >= 2.0) ? "yes" : "no"}')" "yes" "--rate-limit 20: 60 statements on one connection take 2 s or more ($(v rate_secs) s)"
ok "$(awk -v s="$(v under_rate_secs)" 'BEGIN{print (s < 1.6) ? "yes" : "no"}')" "yes" "a connection under the rate is not slowed ($(v under_rate_secs) s for 10 at 10/s)"
grep -q Traceback "$T/lim.out" && tail -4 "$T/lim.out" | sed 's/^/    /'

# a sharded start on a port another process holds without SO_REUSEPORT
python3 -c "
import socket, time
s = socket.socket(); s.bind(('127.0.0.1', $PF)); s.listen(1); time.sleep(600)" &
HOLDER=$!
for _ in $(seq 1 50); do [ "$(ss -ltnH "sport = :$PF" | wc -l)" -ge 1 ] && break; sleep 0.1; done
mk pf "$PF" --shards 4
sleep 2
state=$("$BIN" ls 2>/dev/null | awk '$2 == "pf" {print $7}')
case "$state" in running) ok "$state" "not running" "--shards 4 on a held port fails";; *) ok failed failed "--shards 4 on a held port fails ($state)";; esac
ok "$(ss -ltnpH "sport = :$PF" | grep -c socketley)" "0" "and no shard holds the port"
procs=$(pgrep -c -P "$SOCKETLEY_DPID" 2>/dev/null); sleep 4; later=$(pgrep -c -P "$SOCKETLEY_DPID" 2>/dev/null)
ok "$([ "${later:-0}" -le "${procs:-0}" ] && echo yes)" "yes" "and no shard comes back while nobody starts it ($procs then $later children)"
kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null; HOLDER=""
"$BIN" stop pf >/dev/null 2>&1
"$BIN" edit pf --shards 1 >/dev/null 2>&1
"$BIN" start pf >/dev/null 2>&1
ok "$(sql_ready "$PF" && PGPASSWORD=app-pw "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$PF user=app dbname=app sslmode=disable" -c "SELECT 'one shard'" 2>&1)" \
   "one shard" "with the port freed it starts again as one shard and serves"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
