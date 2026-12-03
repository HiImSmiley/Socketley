#!/bin/bash
# The sql runtime's --anonymous and --max-bytes, driven by psycopg: a local connection signs in by its name alone, a
# remote one still needs a password; past --max-bytes INSERT, UPDATE, COPY and CREATE end with 53100 while SELECT,
# DELETE, TRUNCATE and DROP still run, and an edit of the bound takes effect without a restart.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_limits
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1955))
P2=$((SL_PORT_BASE + 1954))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql --anonymous and --max-bytes ==="
daemon_start "$BIN"
# Every address of this machine, so a connection to one that is not loopback is a remote one.
"$BIN" create sql anon -p "$P" --bind 0.0.0.0 --anonymous --dir "$T/anon" --max-bytes 2M -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --anonymous and --max-bytes and without --users starts"

cat > "$T/drive.py" <<'PY'
import sys, time, psycopg
port, host, phase = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def connect(h=host, user="whoever"):
    for _ in range(100):
        try:
            return psycopg.connect(f"host={h} port={port} user={user} dbname=postgres sslmode=disable connect_timeout=3",
                                   autocommit=True)
        except psycopg.OperationalError as e:
            last = e
            if "password" in str(e) or "authentication" in str(e):
                raise
            time.sleep(0.05)
    raise last
def out(k, v):
    print(f"{k}|{v}", flush=True)
def state(c, sql, *a):
    try:
        c.execute(sql, *a)
        return "ok"
    except psycopg.Error as e:
        return e.sqlstate
if phase == "anon":
    c = connect()
    out("user", c.execute("SELECT current_user").fetchone()[0])
    out("super", c.execute("SHOW is_superuser").fetchone()[0])
    try:
        psycopg.connect(f"host={sys.argv[4]} port={port} user=whoever dbname=postgres sslmode=disable connect_timeout=3")
        out("remote", "in")
    except psycopg.OperationalError as e:
        out("remote", "refused" if "authentication failed" in str(e) or "password" in str(e) else str(e)[:80])
elif phase == "fill":
    c = connect()
    c.execute("CREATE TABLE big (id int PRIMARY KEY, pad text)")
    n, st = 0, "ok"
    while st == "ok" and n < 2000:
        st = state(c, "INSERT INTO big SELECT g, repeat('x', 1000) FROM generate_series(%s::int, %s::int) g", (n * 100 + 1, n * 100 + 100))
        n += 1
    out("insert_refused", st)
    out("update", state(c, "UPDATE big SET pad = 'y' WHERE id = 1"))
    out("create", state(c, "CREATE TABLE more (a int)"))
    with c.cursor() as cur:
        try:
            with cur.copy("COPY big FROM STDIN") as cp:
                cp.write_row((999999, "z"))
            out("copy", "ok")
        except psycopg.Error as e:
            out("copy", e.sqlstate)
    out("select", state(c, "SELECT count(*) FROM big"))
    out("delete", state(c, "DELETE FROM big WHERE id > 10"))
    out("truncate", state(c, "TRUNCATE big"))
else:
    c = connect()
    out("after_edit", state(c, "INSERT INTO big VALUES (1, 'back')"))
PY

declare -A got
LAN=$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" 127.0.0.1 anon "${LAN:-127.0.0.1}" 2>&1)
ok "${got[user]:-}" whoever "a loopback connection signs in by its name alone"
ok "${got[super]:-}" on "and is a superuser when there is no --users"
if [ -n "$LAN" ]; then
    ok "${got[remote]:-}" refused "a connection to $LAN, not loopback, is not let in without a password"
else
    echo "  SKIP: no address but loopback to try a remote connection from"
fi

unset got; declare -A got
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" 127.0.0.1 fill 2>&1)
ok "${got[insert_refused]:-}" 53100 "INSERT past --max-bytes ends with 53100"
ok "${got[update]:-}" 53100 "so does UPDATE"
ok "${got[create]:-}" 53100 "and CREATE TABLE"
ok "${got[copy]:-}" 53100 "and COPY FROM STDIN"
ok "${got[select]:-}" ok "SELECT still runs"
ok "${got[delete]:-}" ok "DELETE still runs"
ok "${got[truncate]:-}" ok "TRUNCATE still runs"

"$BIN" edit anon --max-bytes 1G >/dev/null 2>&1
sleep 0.5
unset got; declare -A got
while IFS='|' read -r k v; do got[$k]=$v; done < <("$PY" "$T/drive.py" "$P" 127.0.0.1 edit 2>&1)
ok "${got[after_edit]:-}" ok "an edit of --max-bytes takes effect while it runs"

"$BIN" stop anon >/dev/null 2>&1
"$BIN" start anon >/dev/null 2>&1
ok "$("$BIN" show anon 2>/dev/null | grep -cE '"?(anonymous|max_bytes)"?')" 2 "both flags persist"

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
