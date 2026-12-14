#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# An sql database whose disk refuses a write while statvfs still shows free blocks -- a user's quota (EDQUOT), or a
# filesystem out of inodes as here -- is full, not damaged: the commit ends with 53100, reads go on, and commits are
# taken again once there is room.  The disk is a tmpfs of few inodes in a private mount namespace (`unshare -rm`, no
# privilege), its inodes taken from outside, so the log's next segment cannot be made while gigabytes are free.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refusal statvfs does not explain taken for damage: XX000 "a read failed" and no commit again until a restart
#   * reads refused while the disk refuses writes
#   * commits refused for good after the disk has room again
#   * a commit answered and gone after the restart (the counts)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_NS:-}" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "=== Integration: an sql database whose disk refuses writes statvfs says it has room for ==="
        echo "  SKIP: unshare -rm is not permitted here, so there is no private mount for the disk"
        exit 0
    fi
    exec env SL_IN_NS=1 BIN="$BIN" unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

echo "=== Integration: an sql database whose disk refuses writes statvfs says it has room for ==="
daemon_isolate sql_inodes_full
T="$SOCKETLEY_TMPD"
FULL="$T/full"
P=$((SL_PORT_BASE + 2187))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
cleanup() { daemon_stop; umount "$FULL" 2>/dev/null || umount -l "$FULL" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
mkdir -p "$FULL" && mount -t tmpfs -o size=1g,nr_inodes=4096 tmpfs "$FULL" || { echo "  FAIL: could not mount a tmpfs"; exit 1; }

sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql inf -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$FULL/db" --cache 4M -s >/dev/null 2>&1
ok "$?" 0 "a runtime on a tmpfs of 4096 inodes starts"
sql_ready "$P" >/dev/null 2>&1

cat > "$T/drive.py" <<'PY'
import sys, os, time, psycopg
port, phase, fillers, acked_file = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db="b"):
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=disable "
                           "connect_timeout=5", autocommit=True)
def acked():
    return int(open(acked_file).read()) if os.path.exists(acked_file) else 0
def batch(c, n):
    # One transaction of 100 rows of 2 KB: its rows are all there or none.
    c.execute("INSERT INTO t SELECT g, repeat('x', 2000) FROM generate_series(%s::int, %s::int) g", (n, n + 99))
def write_until_refused(c, n, most):
    for _ in range(most):
        try:
            batch(c, n)
        except psycopg.Error as e:
            return n, e.diag.sqlstate
        n += 100
    return n, None
def count(c):
    return c.execute("SELECT count(*) FROM t").fetchone()[0]

if phase == "fill":
    connect("postgres").execute("CREATE DATABASE b")
    c = connect()
    c.execute("CREATE TABLE t (k int PRIMARY KEY, pad text)")
    n, st = write_until_refused(c, 0, 20)
    # Every inode left taken by an empty file, the blocks all free.
    os.makedirs(fillers, exist_ok=True)
    i = 0
    try:
        while True:
            open(os.path.join(fillers, str(i)), "w").close()
            i += 1
    except OSError:
        pass
    st_ = os.statvfs(fillers)
    say("blocks free while the inodes are gone", "yes" if st_.f_bavail * st_.f_frsize > (512 << 20) else "no")
    # Past a log segment of 16 MiB, so the next one is wanted.
    n, st = write_until_refused(c, n, 1000)
    open(acked_file, "w").write(str(n))
    say("refused", st)
    say("reads while refused", "right" if count(c) == n else f"{count(c)} of {n}")
    _, st = write_until_refused(c, n, 1)
    say("refused again", st)
elif phase == "room":
    for f in os.listdir(fillers):
        os.unlink(os.path.join(fillers, f))
    c = connect()
    n, st = acked(), "none"
    for _ in range(100):
        try:
            batch(c, n)
            st = None
            break
        except psycopg.Error as e:
            st = e.diag.sqlstate
            time.sleep(0.1)
    if st is None:
        n += 100
        n, _ = write_until_refused(c, n, 30)
    open(acked_file, "w").write(str(n))
    say("taken again", "yes" if st is None else st)
    say("reads after", "right" if count(c) == n else f"{count(c)} of {n}")
elif phase == "check":
    c = connect()
    n = acked()
    say("every answered commit after the restart", "right" if count(c) == n else f"{count(c)} of {n}")
PY

phase() {   # phase <name>
    out=$("$PY" "$T/drive.py" "$P" "$1" "$FULL/fillers" "$T/acked" 2>&1)
    echo "$out" | grep -E 'Traceback|Error' | head -3 | sed 's/^/    /'
}
check() {   # check <name> <want>
    local got
    got=$(printf '%s\n' "$out" | awk -F'|' -v k="$1" '$1 == k { print substr($0, length(k) + 2); exit }')
    ok "$got" "$2" "$1"
}

phase fill
check "blocks free while the inodes are gone" yes
check refused 53100
check "reads while refused" right
check "refused again" 53100
ro=$("$BIN" stats inf 2>/dev/null | grep -c '^db_read_only:')
ok "$ro" 1 "stats says the database is read-only"

phase room
check "taken again" yes
check "reads after" right

"$BIN" stop inf >/dev/null 2>&1
"$BIN" start inf >/dev/null 2>&1
sql_ready "$P" >/dev/null 2>&1
phase check
check "every answered commit after the restart" right

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
