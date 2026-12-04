#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# An sql database whose disk fills (sqldb_P61 8.5): a write the disk refuses ends its transaction with 53100 and leaves
# the database read-only -- reads still answered, `stats` saying so -- until the disk has room, when commits are taken
# again without a restart.  A start on a full disk recovers what the log holds and serves it read-only.  The disk is
# a 128 MiB tmpfs in a private mount namespace (`unshare -rm`, no privilege), filled from outside by a file.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refused write answered as written, or a commit answered and gone after the restart (the counts)
#   * reads refused while the disk is full (the database broken rather than read-only)
#   * commits refused for good after the disk has room again (no way back short of a restart)
#   * a start on a full disk refused, because the checkpoint after recovery cannot be written
#   * a database that does not open when recovery replays more than --cache on a full disk, because the pages it
#     writes early to stay within the cache find no room
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_NS:-}" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "=== Integration: an sql database whose disk fills ==="
        echo "  SKIP: unshare -rm is not permitted here, so there is no private mount for the full disk"
        exit 0
    fi
    exec env SL_IN_NS=1 BIN="$BIN" unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

echo "=== Integration: an sql database whose disk fills ==="
daemon_isolate sql_disk_full
T="$SOCKETLEY_TMPD"
FULL="$T/full"
P=$((SL_PORT_BASE + 1993))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
# The tmpfs let go before the directory it is mounted on is removed, or the directory is left in TMPDIR.
cleanup() { daemon_stop; umount "$FULL" 2>/dev/null || umount -l "$FULL" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT
mkdir -p "$FULL" && mount -t tmpfs -o size=128m tmpfs "$FULL" || { echo "  FAIL: could not mount a small tmpfs"; exit 1; }

sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql df -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$FULL/db" --cache 4M -s >/dev/null 2>&1
ok "$?" 0 "a runtime on a 128 MiB disk starts"
sql_ready "$P" >/dev/null 2>&1

cat > "$T/drive.py" <<'PY'
import sys, os, time, psycopg
port, phase, filler, acked_file = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db="b"):
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=disable "
                           "connect_timeout=5", autocommit=True)
def fill():
    # The rest of the disk taken from outside, to the last block it gives.
    fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    for size in (1 << 20, 4096):
        try:
            while True:
                os.write(fd, b"\0" * size)
        except OSError:
            pass
    os.close(fd)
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
    n, st = write_until_refused(c, 0, 50)
    fill()
    n, st = write_until_refused(c, n, 1000)
    open(acked_file, "w").write(str(n))
    say("refused", st)
    say("reads on the full disk", "right" if count(c) == n else f"{count(c)} of {n}")
    _, st = write_until_refused(c, n, 1)
    say("refused again", st)
elif phase == "room":
    os.unlink(filler)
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
        # Enough for the next phase to find in the log only.
        n, _ = write_until_refused(c, n, 30)
    open(acked_file, "w").write(str(n))
    say("taken again", "yes" if st is None else st)
    say("reads after", "right" if count(c) == n else f"{count(c)} of {n}")
elif phase == "fill-only":
    fill()
elif phase == "full-start":
    c = connect()
    n = acked()
    say("reads after a start on the full disk", "right" if count(c) == n else f"{count(c)} of {n}")
    # The log's segment was made whole before: commits go on until it is full, then are refused.
    n, st = write_until_refused(c, n, 1000)
    open(acked_file, "w").write(str(n))
    say("refused after the start", st)
elif phase == "full-again":
    c = connect()
    n = acked()
    say("reads after a second start on the full disk", "right" if count(c) == n else f"{count(c)} of {n}")
elif phase == "check":
    c = connect()
    n = acked()
    say("every answered commit after the restart", "right" if count(c) == n else f"{count(c)} of {n}")
PY

phase() {   # phase <name>
    out=$("$PY" "$T/drive.py" "$P" "$1" "$FULL/filler" "$T/acked" 2>&1)
    echo "$out" | grep -E 'Traceback|Error' | head -3 | sed 's/^/    /'
}
check() {   # check <name> <want>
    local got
    got=$(printf '%s\n' "$out" | awk -F'|' -v k="$1" '$1 == k { print substr($0, length(k) + 2); exit }')
    ok "$got" "$2" "$1"
}

phase fill
check refused 53100
check "reads on the full disk" right
check "refused again" 53100
ro=$("$BIN" stats df 2>/dev/null | grep -c '^db_read_only:')
ok "$ro" 1 "stats says the database is read-only"

phase room
check "taken again" yes
check "reads after" right
ro=$("$BIN" stats df 2>/dev/null | grep -c '^db_read_only:')
ok "$ro" 0 "stats no longer says read-only"

phase fill-only
"$BIN" stop df >/dev/null 2>&1
"$BIN" start df >/dev/null 2>&1
sql_ready "$P" >/dev/null 2>&1
ok "$?" 0 "a start on the full disk answers"
phase full-start
check "reads after a start on the full disk" right
check "refused after the start" 53100

# Still full: the log written since the last checkpoint is replayed past --cache, with no room for its pages early.
"$BIN" stop df >/dev/null 2>&1
"$BIN" start df >/dev/null 2>&1
sql_ready "$P" >/dev/null 2>&1
phase full-again
check "reads after a second start on the full disk" right

rm -f "$FULL/filler"
"$BIN" stop df >/dev/null 2>&1
"$BIN" start df >/dev/null 2>&1
sql_ready "$P" >/dev/null 2>&1
phase check
check "every answered commit after the restart" right

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
