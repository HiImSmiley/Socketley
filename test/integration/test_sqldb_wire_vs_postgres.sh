#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# The frontend/backend protocol against Postgres 18 as the oracle: the same bytes to both (simple and extended
# queries, a pipeline with an error in its middle, a portal read in parts, Close and Flush, a failed transaction,
# COPY in and out, CopyFail, a cancel, the startup of protocol 3.0 and 3.2), and what comes back compared message by
# message (sql_wire_diff.py).  Masked by design: the cancel key, a table's OID in RowDescription, server_version, and
# an error's F/L/R fields (Postgres' C source file, line and routine).
#
# What it catches:
#   * a message missing, added or in another order (a ParameterStatus after SET, ErrorResponse before the rows sent)
#   * a pipeline that runs on after its error, or does not resume at Sync
#   * a field of an error or notice a client reads (code, message, detail, hint, position) that differs

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_wire_vs_postgres
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1962))
PG_PID=""
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: the wire against Postgres ==="
pg_start $((SL_PORT_BASE + 1963)) || { echo "  SKIP: no Postgres to run as the oracle"; exit 0; }
# The same superuser on both, and the runtime's TimeZone (Postgres' initdb takes the machine's).
pg_sql "CREATE ROLE app LOGIN SUPERUSER PASSWORD 'app-pw'" >/dev/null || { echo "  FAIL: no role on the oracle"; exit 1; }
pg_sql "ALTER SYSTEM SET timezone = 'UTC'" >/dev/null && pg_sql "SELECT pg_reload_conf()" >/dev/null
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

python3 "$HERE/sql_wire_diff.py" 127.0.0.1 "$PG_PORT" app app-pw "$P" app app-pw "$@" > "$T/report.txt" 2>&1
rc=$?
sed 's/^/  /' "$T/report.txt"
pass=$(grep -c '^PASS' "$T/report.txt"); fail=$(grep -c '^FAIL' "$T/report.txt")
echo ""
echo "  $pass/$((pass + fail)) passed"
[ $rc = 0 ] && [ "$fail" = 0 ] && [ "$pass" -gt 0 ]
