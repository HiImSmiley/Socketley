#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: the sql runtime on a Unix socket (sqldb_P61 6.1) -- `--listen unix:<dir>` lays its socket out as
# <dir>/.s.PGSQL.<port> so `psql -h <dir>` finds it, with one shard and with two; a connection there is local, so it
# may use the console without an admin account.  Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the socket not named as libpq looks for it (.s.PGSQL.<port> in the directory), so psql -h <dir> finds nothing
#   * a sharded runtime whose libpq name is not served (no shard bound it) or answered by only some connections
#   * two shards opening one directory: a table made through one shard's socket missing through the other's
#   * a socket connection not counted local (the console refused to it)
#   * the socket left behind after the runtime stops, which the next start would trip over
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_unix_socket
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1975))
P2=$((SL_PORT_BASE + 1973))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql on Unix sockets ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
# The two-shard runtime's app is an admin, which CREATE DATABASE needs.
sed 's/^\(app:.*\)$/\1 admin/' "$T/users" > "$T/users2"
chmod 600 "$T/users2"
mkdir -p "$T/s1" "$T/s2"

daemon_start "$BIN"
"$BIN" create sql u1 -p "$P1" --listen "unix:$T/s1" --users "$T/users" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --listen unix:<dir> starts"
"$BIN" create sql u2 -p "$P2" --listen "unix:$T/s2" --shards 2 --users "$T/users2" -s >/dev/null 2>&1
ok "$?" 0 "and one with two shards"
for _ in $(seq 1 100); do [ -S "$T/s1/.s.PGSQL.$P1" ] && [ -S "$T/s2/.s.PGSQL.$P2" ] && break; sleep 0.1; done
ok "$([ -S "$T/s1/.s.PGSQL.$P1" ] && echo yes)" "yes" "the socket is <dir>/.s.PGSQL.<port>"

q() { sql_in "$(PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq -h "$1" -p "$2" -U app -d "${4:-postgres}" -c "$3" 2>&1)"; }
ok "$(q "$T/s1" "$P1" "SELECT 'unix'")" "in" "psql -h <dir> -p <port> signs in"
ok "$(PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq -h "$T/s1" -p "$P1" -U app -d socketley -c "SHOW SESSIONS" 2>&1 | grep -c '|local|')" "1" "and is local: the console takes it and names it so"
n=0
for _ in $(seq 1 20); do [ "$(q "$T/s2" "$P2" "SELECT 1")" = in ] && n=$((n+1)); done
ok "$n" "20" "twenty connections to the two-shard runtime's libpq name are all served"
# Shard 1's own socket, reached through a directory where libpq looks: its connections are handed to the shard that
# owns their database, so both shards' sockets see the same data, which two shards opening one directory would not.
mkdir -p "$T/s2b"
ln -sf "$T/s2/.s.PGSQL.$P2#1" "$T/s2b/.s.PGSQL.$P2"
qa() { PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq -h "$1" -p "$P2" -U app -d "$2" -c "$3" 2>&1; }
qa "$T/s2" postgres "CREATE DATABASE u2a" >/dev/null
qa "$T/s2" postgres "CREATE DATABASE u2b" >/dev/null
for d in postgres u2a u2b; do qa "$T/s2b" "$d" "CREATE TABLE t (v text); INSERT INTO t VALUES ('$d')" >/dev/null; done
seen=""
for d in postgres u2a u2b; do seen="$seen $(qa "$T/s2" "$d" "SELECT v FROM t")"; done
ok "$seen" " postgres u2a u2b" "tables made through shard 1's socket are read through shard 0's, in each database"
ok "$(qa "$T/s2b" postgres "SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database")" \
   "postgres template0 template1 u2a u2b" "and shard 1 lists the databases shard 0 made"

"$BIN" stop u1 >/dev/null 2>&1
for _ in $(seq 1 50); do [ -e "$T/s1/.s.PGSQL.$P1" ] || break; sleep 0.1; done
ok "$([ -e "$T/s1/.s.PGSQL.$P1" ] && echo left || echo gone)" "gone" "stop removes the socket"
"$BIN" start u1 >/dev/null 2>&1
for _ in $(seq 1 100); do [ -S "$T/s1/.s.PGSQL.$P1" ] && break; sleep 0.1; done
ok "$(q "$T/s1" "$P1" "SELECT 'again'")" "in" "and a start serves it again"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
