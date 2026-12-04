#!/bin/bash
# A query nested or chained too deep is refused with 54001 before any stage recurses over it, and a statement whose
# work never fills a batch still ends at statement_timeout; the worker answers after each, driven by psycopg.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_depth
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1953))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql depth limit and statement_timeout inside a batch ==="
daemon_start "$BIN"
"$BIN" create sql deep -p "$P" --anonymous --dir "$T/deep" -s >/dev/null 2>&1
ok "$?" 0 "a sql runtime starts"

cat > "$T/drive.py" <<'PY'
import sys, time, psycopg
port = int(sys.argv[1])
def connect():
    for _ in range(100):
        try:
            return psycopg.connect(f"host=127.0.0.1 port={port} user=app dbname=postgres sslmode=disable connect_timeout=3",
                                   autocommit=True)
        except psycopg.OperationalError as e:
            last = e
            time.sleep(0.05)
    raise last
def out(k, v):
    print(f"{k}|{v}", flush=True)
c = connect()
def state(sql):
    global c
    try:
        c.execute(sql).fetchall()
        return "ok"
    except psycopg.Error as e:
        # psycopg raises 54001 and 57014 as OperationalError too; a lost connection is the one without a SQLSTATE.
        if e.sqlstate and not c.closed:
            return e.sqlstate
        c = connect()
        return "lost: " + str(e)[:60]
def alive():
    try:
        return str(c.execute("SELECT 1 + 1").fetchone()[0])
    except psycopg.Error as e:
        return "dead: " + str(e)[:60]
out("parens", state("SELECT " + "(" * 20000 + "1" + ")" * 20000))
out("parens_alive", alive())
out("chain", state("SELECT 1" + " + 1" * 100000))
out("chain_alive", alive())
out("concat", state("SELECT 'a'" + " || 'a'" * 100000))
out("subqueries", state("SELECT " + "(SELECT " * 5000 + "1" + ")" * 5000))
out("subqueries_alive", alive())
out("unions", state("SELECT 1" + " UNION ALL SELECT 1" * 50000))
out("unions_alive", alive())
out("ors", state("SELECT count(*) FROM generate_series(1, 3) g WHERE " + " OR ".join(f"g = {i}" for i in range(5000))))
out("short_chain", c.execute("SELECT 1" + " + 1" * 300).fetchone()[0])
c.execute("SET statement_timeout = '300ms'")
t0 = time.monotonic()
out("timeout", state("SELECT (SELECT count(*) FROM generate_series(1, 200) a WHERE NOT EXISTS (SELECT 1 FROM "
                     "generate_series(1, 200) b WHERE EXISTS (SELECT 1 FROM generate_series(1, 200) d "
                     "WHERE md5((a * 40000 + b * 200 + d)::text) = 'x')))"))
out("timeout_fast", "yes" if time.monotonic() - t0 < 3 else f"no ({time.monotonic() - t0:.1f} s)")
c.execute("RESET statement_timeout")
out("timeout_alive", alive())
PY

declare -A got
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" 2>&1)
ok "${got[parens]:-}" 54001 "20000 parentheses are refused with 54001"
ok "${got[parens_alive]:-}" 2 "and the worker answers after"
ok "${got[chain]:-}" 54001 "1 + 1 + ... of 100000 terms, a chain as deep as its parentheses, is refused with 54001"
ok "${got[chain_alive]:-}" 2 "and the worker answers after"
ok "${got[concat]:-}" 54001 "so is a chain of 100000 ||"
ok "${got[subqueries]:-}" 54001 "5000 nested subqueries are refused with 54001"
ok "${got[subqueries_alive]:-}" 2 "and the worker answers after"
ok "${got[unions]:-}" 54001 "a chain of 50000 UNION ALL is refused with 54001"
ok "${got[unions_alive]:-}" 2 "and the worker answers after"
ok "${got[ors]:-}" ok "5000 ORs, one flat list, still run"
ok "${got[short_chain]:-}" 301 "a chain of 300 terms still runs"
ok "${got[timeout]:-}" 57014 "sublinks whose rows never fill a batch end at statement_timeout with 57014"
ok "${got[timeout_fast]:-}" yes "within a few seconds of it, not after their work"
ok "${got[timeout_alive]:-}" 2 "and the worker answers after"
# The seventh field of `ls` is the status, as CREATED is several words.
ok "$("$BIN" ls 2>/dev/null | awk '$2 == "deep" {print tolower($7)}' || true)" up "the runtime is still up"

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
