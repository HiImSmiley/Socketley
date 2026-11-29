#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime's slow log (plan 6.11, 9.5) -- a statement over --slow is logged once with its
# fingerprint, normalised text, duration, rows, user, database and application, a faster one not at all, `--slow 0`
# logs nothing, and a literal of a statement (a password in an UPDATE) is in no line the runtime writes: not the slow
# log, not `<rt> slow`, not SHOW SLOW, not the daemon's log -- unless a rule says log=full for that statement.
# Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a slow statement not logged, logged twice, or logged without its fingerprint, duration, user or database
#   * a fast statement logged, or anything logged with --slow 0
#   * the raw text logged: a literal (personal data, a password) in the log, the verb's answer or the console
#   * log=full not showing the literal for the statement it names, or showing it for another
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_slowlog
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1946))
P=$((SL_PORT_BASE + 1947))
P0=$((SL_PORT_BASE + 1948))
SECRET="hunter2-$$-zz"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql slow log ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE TABLE logins (who text, pw text); INSERT INTO logins VALUES ('a', 'x'), ('b', 'y');
        CREATE TABLE audit_full (note text); ALTER TABLE logins OWNER TO app; ALTER TABLE audit_full OWNER TO app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw
printf 'table  audit_full  log=full\n' > "$T/rules"
printf '*  db=*\nconsole  app\n' > "$T/databases"

daemon_start "$BIN"
"$BIN" create sql ps -p "$P" --slow 200ms --log "$T/ps.log" --backend "127.0.0.1:$PGP" --pool transaction \
      --users "$T/users" --credentials "$T/creds" --rules "$T/rules" --databases "$T/databases" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --slow 200ms starts"
"$BIN" create sql p0 -p "$P0" --slow 0 --backend "127.0.0.1:$PGP" --pool transaction \
      --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "and one with --slow 0"
sql_ready "$P" && sql_ready "$P0" || { echo "  FAIL: the poolers never answered"; exit 1; }

q() { PGAPPNAME=slowtest PGPASSWORD=app-pw timeout 20 "$(pg_bin)/psql" -XAtq "host=127.0.0.1 port=$1 user=app dbname=app sslmode=disable" -c "$2" 2>&1; }
q "$P" "SELECT 'fast'" >/dev/null
q "$P" "UPDATE logins SET pw = '$SECRET' WHERE who = 'a' AND pg_sleep(0.3) IS NOT NULL" >/dev/null
q "$P" "INSERT INTO audit_full SELECT '$SECRET-full' FROM pg_sleep(0.3)" >/dev/null
q "$P0" "SELECT pg_sleep(0.3)" >/dev/null
sleep 1.5

SLOW=$("$BIN" ps slow 2>&1)
ok "$(grep -c 'UPDATE logins' <<<"$SLOW")" "1" "the slow UPDATE is logged once ($(grep 'UPDATE logins' <<<"$SLOW" | head -1 | cut -c1-140))"
LINE=$(grep 'UPDATE logins' <<<"$SLOW" | head -1)
ok "$(grep -c 'fast' <<<"$SLOW")" "0" "the fast statement is not"
for f in app slowtest; do
    ok "$(grep -c -- "$f" <<<"$LINE")" "1" "the line names $f"
done
ok "$(grep -cE '[0-9a-f]{16}' <<<"$LINE")" "1" "the line carries the fingerprint"
ok "$(grep -cE '(3[0-9]{2}|[0-9]\.[0-9]+ ?s|[0-9]{3} ?ms)' <<<"$LINE")" "1" "the line carries the duration"
ok "$(grep -c '\$1' <<<"$LINE")" "1" "the text is normalised (literals as \$1...)"

ADM=$(PGPASSWORD=app-pw "$(pg_bin)/psql" -XAt "host=127.0.0.1 port=$P user=app dbname=socketley sslmode=disable" -c "SHOW SLOW" 2>&1)
ok "$(grep -c 'UPDATE logins' <<<"$ADM")" "1" "SHOW SLOW on the console lists it too"
leaks=0
for where in "$SLOW" "$ADM" "$(cat "$T/ps.log" 2>/dev/null)" "$(cat "$SOCKETLEY_DLOG" 2>/dev/null)"; do
    grep -qF -- "$SECRET'" <<<"$where" && leaks=$((leaks+1))
    grep -qF -- "= '$SECRET" <<<"$where" && leaks=$((leaks+1))
done
ok "$leaks" "0" "the UPDATE's literal is in no slow line, verb answer, console row or log"
ok "$(grep -cF -- "$SECRET-full" <<<"$SLOW")" "1" "log=full shows the literal of the statement its rule names"
ok "$("$BIN" p0 slow 2>&1 | grep -c 'pg_sleep')" "0" "--slow 0 logs nothing"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
