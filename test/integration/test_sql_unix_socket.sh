#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: the sql runtime on Unix sockets at both ends (plan 6.1, 4.5) -- `--listen unix:<dir>` lays its
# socket out as <dir>/.s.PGSQL.<port> so `psql -h <dir>` finds it, with one shard and with two, and `--backend
# unix:<path>` reaches Postgres over its own socket.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the socket not named as libpq looks for it (.s.PGSQL.<port> in the directory), so psql -h <dir> finds nothing
#   * a sharded runtime whose libpq name is not served (no shard bound it) or answered by only some connections
#   * --backend unix: not dialled, or dialled as TCP: Postgres would see a host connection, not a local one
#   * the socket left behind after the runtime stops, which the next start would trip over
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_unix_socket
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1974))
P1=$((SL_PORT_BASE + 1975))
P2=$((SL_PORT_BASE + 1973))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql on Unix sockets ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw
mkdir -p "$T/s1" "$T/s2"

daemon_start "$BIN"
"$BIN" create sql u1 -p "$P1" --listen "unix:$T/s1" --backend "unix:$PG_SOCK/.s.PGSQL.$PGP" --pool transaction \
      --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --listen unix:<dir> and --backend unix: starts"
"$BIN" create sql u2 -p "$P2" --listen "unix:$T/s2" --shards 2 --backend "unix:$PG_SOCK/.s.PGSQL.$PGP" \
      --pool transaction --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "and one with two shards"
for _ in $(seq 1 100); do [ -S "$T/s1/.s.PGSQL.$P1" ] && [ -S "$T/s2/.s.PGSQL.$P2" ] && break; sleep 0.1; done
ok "$([ -S "$T/s1/.s.PGSQL.$P1" ] && echo yes)" "yes" "the socket is <dir>/.s.PGSQL.<port>"

q() { PGPASSWORD=app-pw timeout 20 "$(pg_bin)/psql" -XAtq -h "$1" -p "$2" -U app -d app -c "$3" 2>&1; }
ok "$(q "$T/s1" "$P1" "SELECT 'unix'")" "unix" "psql -h <dir> -p <port> reaches the pooler"
ok "$(q "$T/s1" "$P1" "SELECT coalesce(client_addr::text, 'local') FROM pg_stat_activity WHERE pid = pg_backend_pid()")" "local" \
   "and the pooler reaches Postgres over its Unix socket"
n=0
for _ in $(seq 1 20); do [ "$(q "$T/s2" "$P2" "SELECT 1")" = 1 ] && n=$((n+1)); done
ok "$n" "20" "twenty connections to the two-shard runtime's libpq name are all served"

"$BIN" stop u1 >/dev/null 2>&1
for _ in $(seq 1 50); do [ -e "$T/s1/.s.PGSQL.$P1" ] || break; sleep 0.1; done
ok "$([ -e "$T/s1/.s.PGSQL.$P1" ] && echo left || echo gone)" "gone" "stop removes the socket"
"$BIN" start u1 >/dev/null 2>&1
for _ in $(seq 1 100); do [ -S "$T/s1/.s.PGSQL.$P1" ] && break; sleep 0.1; done
ok "$(q "$T/s1" "$P1" "SELECT 'again'")" "again" "and a start serves it again"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
