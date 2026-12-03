#!/bin/bash
# LISTEN, NOTIFY and UNLISTEN through the sql runtime as an application uses them with psycopg: a notification
# reaches the listening sessions when its transaction commits and never after a rollback, the same channel and
# payload once per transaction, in commit order, the sender too when it listens; pg_notify, pg_listening_channels,
# UNLISTEN and Postgres' limits.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sqldb_notify
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1954))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: LISTEN and NOTIFY through the sql runtime ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1
ok "$?" 0 "a runtime starts"

# Each check prints "name|value"; the shell compares the value.
cat > "$T/drive.py" <<'PY'
import sys, time, psycopg
port = int(sys.argv[1])
dsn = sys.argv[2] if len(sys.argv) > 2 else f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable"
def connect():
    for _ in range(100):
        try:
            return psycopg.connect(dsn, autocommit=True)
        except psycopg.OperationalError:
            time.sleep(0.1)
    return psycopg.connect(dsn, autocommit=True)
a, b = connect(), connect()
def got(c, wait=0.3):
    # What reached `c` within `wait` seconds, as "channel:payload:from-the-sender" words.
    out = []
    for n in c.notifies(timeout=wait, stop_after=None):
        out.append("%s:%s:%s" % (n.channel, n.payload, "self" if n.pid == c.info.backend_pid else "other"))
    return " ".join(out) or "-"
def say(name, v): print("%s|%s" % (name, v), flush=True)

a.execute("LISTEN jobs")
say("listening", ",".join(r[0] for r in a.execute("SELECT * FROM pg_listening_channels()").fetchall()))
b.execute("NOTIFY jobs, 'one'")
say("autocommit", got(a))
with b.transaction():
    b.execute("NOTIFY jobs, 'two'")
    b.execute("NOTIFY jobs, 'two'")
    b.execute("NOTIFY jobs, 'three'")
    say("before commit", got(a, 0.2))
say("after commit", got(a))
try:
    with b.transaction():
        b.execute("NOTIFY jobs, 'lost'")
        raise RuntimeError("roll back")
except RuntimeError:
    pass
say("rolled back", got(a))
b.execute("SELECT pg_notify('jobs', 'by function')")
say("pg_notify", got(a))
a.execute("NOTIFY jobs, 'mine'")
say("self", got(a))
b.execute("NOTIFY other, 'x'")
say("other channel", got(a))
a.execute("LISTEN other")
a.execute("UNLISTEN jobs")
b.execute("NOTIFY jobs, 'gone'; NOTIFY other, 'kept'")
say("after unlisten", got(a))
a.execute("UNLISTEN *")
say("unlisten all", ",".join(r[0] for r in a.execute("SELECT * FROM pg_listening_channels()").fetchall()) or "-")
for sql in ["NOTIFY jobs, '" + "x" * 8000 + "'", "SELECT pg_notify('', 'x')"]:
    try:
        b.execute(sql)
        say("limit", "accepted")
    except psycopg.Error as e:
        say("limit", e.diag.sqlstate)
PY

declare -A want=(
  [listening]="jobs"
  [autocommit]="jobs:one:other"
  ["before commit"]="-"
  ["after commit"]="jobs:two:other jobs:three:other"
  ["rolled back"]="-"
  [pg_notify]="jobs:by function:other"
  [self]="jobs:mine:self"
  ["other channel"]="-"
  ["after unlisten"]="other:kept:other"
  ["unlisten all"]="-"
)
limits=()
while IFS='|' read -r name value; do
    if [ "$name" = limit ]; then limits+=("$value"); continue; fi
    ok "$value" "${want[$name]:-?}" "$name"
done < <("$PY" "$T/drive.py" "$P" 2>&1)
ok "${limits[*]:-none}" "22023 22023" "a payload past 7999 bytes and an empty channel are refused"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
