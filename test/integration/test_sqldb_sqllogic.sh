#!/bin/bash
# sqllogictest's corpus (SQLite's select1-5, evidence, index, random) against the sql runtime with Postgres as the
# oracle: every record runs on both, and the runtime must answer what Postgres answers.  SLT_DIR names the corpus's
# test directory (default ~/.local/share/socketley-test/sqllogictest/test, beside run_all.sh's other corpora),
# SLT_ORACLE a Postgres 18 DSN (else a local Postgres is started), SLT_FILES the files to run relative to SLT_DIR
# (default: select1-5 and evidence).
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
SLT_DIR=${SLT_DIR:-$HOME/.local/share/socketley-test/sqllogictest/test}
[ -d "$SLT_DIR" ] || { echo "  SKIP: SLT_DIR names no sqllogictest corpus"; exit 0; }

daemon_isolate sqldb_sqllogic
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1954))
PG_PID=""
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sqllogictest against Postgres ==="
ORACLE=${SLT_ORACLE:-}
if [ -z "$ORACLE" ]; then
    pg_start $((SL_PORT_BASE + 1955)) || { echo "  SKIP: no Postgres to run as the oracle"; exit 0; }
    ORACLE="host=127.0.0.1 port=$PG_PORT user=postgres password=postgres dbname=postgres"
fi
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
OURS="host=127.0.0.1 port=$P user=app password=app-pw dbname=postgres sslmode=disable"
for _ in $(seq 100); do
    "$PY" -c "import psycopg,sys; psycopg.connect(sys.argv[1]).close()" "$OURS" 2>/dev/null && break
    sleep 0.1
done

cd "$SLT_DIR" || exit 1
# shellcheck disable=SC2086
FILES=$(ls ${SLT_FILES:-select1.test select2.test select3.test select4.test select5.test evidence/*.test} 2>/dev/null)
[ -n "$FILES" ] || { echo "  FAIL: SLT_FILES names no file"; exit 1; }
# shellcheck disable=SC2086
"$PY" "$HERE/sql_logic.py" --oracle "$ORACLE" --ours "$OURS" --jobs "${SLT_JOBS:-2}" \
    --detail "${SLT_DETAIL:-$T/detail.txt}" $FILES > "$T/report.txt" 2>&1
rc=$?
grep -vE '^ +[0-9]+  ' "$T/report.txt" | grep -v '^TOTAL' | while read -r f n a d s rest; do
    if [ "${d:-1}" = 0 ] && [ -z "$rest" ]; then echo "  PASS: $f ($a of $n records, $s skipped)"
    else echo "  FAIL: $f ($d of $n records differ${rest:+, $rest})"; fi
done
grep -A40 '^TOTAL' "$T/report.txt"
[ -n "${SLT_REPORT:-}" ] && cp "$T/report.txt" "$SLT_REPORT"
[ $rc = 0 ] && grep -q '^TOTAL' "$T/report.txt" || { echo "  FAIL: the runner stopped"; exit 1; }
total=$(awk '/^TOTAL/{print $3}' "$T/report.txt"); green=$(awk '/^TOTAL/{print $5}' "$T/report.txt")
echo ""
echo "  $green/$total files agree with Postgres"
[ "$green" = "$total" ]
