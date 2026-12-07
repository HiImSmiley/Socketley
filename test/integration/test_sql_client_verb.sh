#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# `socketley <sql runtime> psql|mysql [database] [user]`: the real psql and mysql clients started at the runtime's own
# address, and a statement answered through them, for a runtime on its TCP port, one bound to an address, one on a
# unix socket's directory (with one shard and two), one on a socket file, and runtimes of --protocol mysql on a port
# and on a directory.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * host=unix:<dir> handed to libpq, which looks it up as a host name, where psql needs the directory
#   * psql started at a runtime of --protocol mysql, whose port it cannot speak to, instead of the mysql client
#   * the mysql client given no socket, port or password prompt, or failing its first sign-in over TCP without TLS
#     for want of the server's RSA key
#   * a socket file psql cannot find started anyway, where the refusal should name the directory form
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL=$(psql_bin)
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }
command -v mysql >/dev/null || { echo "  SKIP: the mysql client is required"; exit 0; }
# The verb runs the psql the PATH names first: the one the other tests use.
export PATH="$(dirname "$PSQL"):$PATH"

daemon_isolate sql_client_verb
T="$SOCKETLEY_TMPD"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: socketley <sql> psql|mysql with the real clients ==="
sql_users "$T/users" u1 pw1 || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
mkdir -p "$T/s1" "$T/s2" "$T/s3" "$T/s4"
daemon_start "$BIN"
mk() { local name=$1 port=$2; shift 2
       "$BIN" create sql "$name" -p "$port" --users "$T/users" --dir "$T/$name" "$@" -s >/dev/null 2>&1 ||
           echo "  FAIL: runtime $name did not start"; }
mk tcp $((SL_PORT_BASE + 2115))
mk bound $((SL_PORT_BASE + 2116)) --bind 127.0.0.1
mk dir $((SL_PORT_BASE + 2117)) --listen "unix:$T/s1"
mk dir2 $((SL_PORT_BASE + 2118)) --listen "unix:$T/s2" --shards 2
mk file $((SL_PORT_BASE + 2119)) --listen "unix:$T/s3/db.sock"
mk my $((SL_PORT_BASE + 2120)) --protocol mysql
mk mydir $((SL_PORT_BASE + 2121)) --protocol mysql --listen "unix:$T/s4"
sql_ready $((SL_PORT_BASE + 2115)) && sql_ready $((SL_PORT_BASE + 2116)) || echo "  (a port does not answer)"
for i in $(seq 1 50); do [ -S "$T/s2/.s.PGSQL.$((SL_PORT_BASE + 2118))" ] && [ -S "$T/s4/.s.PGSQL.$((SL_PORT_BASE + 2121))" ] && break; sleep 0.1; done

# The client reads the statement from stdin and prints its answer: the one line that holds 42 alone.
via() { echo "SELECT 40 + 2 AS answer;" | PGPASSWORD=pw1 MYSQL_PWD=pw1 PGCONNECT_TIMEOUT=5 timeout 20 "$BIN" "$1" "$2" "$3" u1 2>&1 |
        grep -cx ' *42'; }
ok "$(via tcp psql postgres)" 1 "psql at a runtime on its port"
ok "$(via bound psql postgres)" 1 "psql at a runtime bound to 127.0.0.1"
ok "$(via dir psql postgres)" 1 "psql at a runtime on a unix socket's directory"
ok "$(via dir2 psql postgres)" 1 "psql at a runtime of two shards on a unix socket's directory"
ok "$(via my mysql "")" 1 "the mysql client at a runtime of --protocol mysql on its port, its first sign-in without TLS"
ok "$(via mydir mysql "")" 1 "the mysql client at a runtime of --protocol mysql on a unix socket's directory"
ok "$(via my psql "")" 1 "the word psql at a runtime of --protocol mysql opens the mysql client as well"
ok "$(via tcp mysql postgres)" 1 "and the word mysql at a Postgres runtime opens psql"
ok "$(PGPASSWORD=pw1 timeout 20 "$BIN" file psql postgres u1 </dev/null 2>&1)" \
   "psql finds a unix socket only as .s.PGSQL.<port> in a directory, and the runtime listens on $T/s3/db.sock: --listen unix:<directory> gives it that name" \
   "psql at a socket file of another name is refused with the directory form"
ok "$(PGPASSWORD=pw1 timeout 20 "$BIN" file psql postgres u1 </dev/null >/dev/null 2>&1; echo $?)" 1 "and exits 1"

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
