#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Postgres' own isolation tests of SERIALIZABLE (src/test/isolation, the specs of predicate.c's anomalies): every
# permutation of each spec runs on the sql runtime through sql_isolation.py, and its output must be Postgres'
# expected/<spec>.out line for line.  ISO_DIR names Postgres 18's src/test/isolation (default
# ~/.local/share/socketley-test/postgres-isolation, beside the other corpora); ISO_SPECS the specs to run.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an anomaly let through: write skew, phantoms, the read-only anomaly, a broken foreign key or exclusion by two
#     transactions that each checked the other's absence
#   * a cancel at another step or of another transaction than Postgres', or one where Postgres commits
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
ISO_DIR=${ISO_DIR:-$HOME/.local/share/socketley-test/postgres-isolation}
[ -d "$ISO_DIR/specs" ] || { echo "  SKIP: ISO_DIR names no Postgres src/test/isolation"; exit 0; }
# read-write-unique-3 calls a LANGUAGE sql function whose body is an INSERT from a SELECT, which runs here only
# through CALL or DO; prepared-transactions needs PREPARE TRANSACTION, predicate-gist a GiST index.
SPECS=${ISO_SPECS:-simple-write-skew classroom-scheduling total-cash referential-integrity ri-trigger receipt-report
temporal-range-integrity project-manager two-ids read-only-anomaly read-only-anomaly-2 read-only-anomaly-3
read-write-unique read-write-unique-2 read-write-unique-4 predicate-lock-hot-tuple predicate-gin predicate-hash
matview-write-skew serializable-parallel serializable-parallel-2 serializable-parallel-3}

daemon_isolate sqldb_isolation_specs
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2391))
trap 'daemon_stop' EXIT

echo "=== Integration: Postgres' isolation specs of SERIALIZABLE ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
DSN="host=127.0.0.1 port=$P user=app password=app-pw dbname=postgres sslmode=disable"

# GIN's pending list (fastupdate on) makes every reader of the index conflict with every insert in Postgres; here a
# read conflicts with the keys it read alone, so those permutations commit where Postgres cancels.
# shellcheck disable=SC2086
"$PY" "$HERE/sql_isolation.py" --dsn "$DSN" --dir "$ISO_DIR" --diff "$T/iso.diff" --fewer-cancels predicate-gin $SPECS \
    > "$T/report.txt" 2>&1
PASS=$(grep -c '^PASS ' "$T/report.txt"); TOTAL=$(grep -cE '^(PASS|FAIL) ' "$T/report.txt")
grep -E '^(PASS|FAIL) ' "$T/report.txt" | sed 's/^PASS /  PASS: /; s/^FAIL /  FAIL: /'
grep -vE '^(PASS|FAIL) ' "$T/report.txt" | head -20
[ "$PASS" = "$TOTAL" ] || head -150 "$T/iso.diff"
echo "=== $PASS/$TOTAL passed ==="
[ "$PASS" = "$TOTAL" ] && [ "$TOTAL" -gt 0 ]
