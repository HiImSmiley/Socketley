#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, database directory on a device of its own, and port window
# Integration test: what sql answered before a power cut is there after it, with its locks given up at the log.
#
# A commit's row locks go once its bundle is in the log (early lock release); the next writer of the row reads the
# pending row and is answered after the bundle before it, as the log is one; a transaction that only read a pending
# row under a lock is answered once that row is durable. Writers increment one hot row, readers take it FOR UPDATE,
# all on a dm-flakey device (lib_power_cut.sh) that drops every write from the cut on, under a dm-delay that holds
# each flush 200 ms, so an answer ahead of its sync is ahead by that much; then the processes are killed and the
# filesystem comes back as the disk held it. An answer received before the cut was durable before it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a commit answered once in the log rather than on the disk: an increment answered before the cut is missing
#   * a read under a lock answered before the row it read is durable: a value read before the cut is missing
#   * a waiter reading the published row instead of the pending one: two increments answer the same count
#   * recovery that does not come back or refuses new writes
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
. "$HERE/lib_power_cut.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: sql's answers survive a power cut, locks given up at the log ==="
PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
export PC_FLUSH_DELAY_MS=${PC_FLUSH_DELAY_MS:-200}
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_power_cut
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))
cleanup() {
    [ -n "${LOAD:-}" ] && kill "$LOAD" 2>/dev/null
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
mkdir -p "$T/pc"
pc_make db "$T/pc" || { bad "the device" "dm-flakey"; exit 1; }
sql_users "$T/users" app app-pw || { bad "users" "no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"

daemon_start "$BIN"
"$BIN" create sql pc -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$T/pc/db" --cache 16M -s >/dev/null 2>&1 \
    || { bad "the runtime" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" >/dev/null 2>&1   # a small cache: checkpoints come often, as on the 256 MiB device they must

cat > "$T/load.py" <<'PY'
import sys, threading, time, psycopg
port, log, mode = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def connect():
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable "
                           "connect_timeout=3", autocommit=True)
def ready():
    # The database answers 57P03 while it starts, which takes a few delayed flushes here.
    for _ in range(300):
        try:
            return connect()
        except psycopg.OperationalError as e:
            last = e
            time.sleep(0.1)
    raise last
if mode == "setup":
    c = ready()
    c.execute("CREATE TABLE hot (id int PRIMARY KEY, n bigint NOT NULL)")
    c.execute("INSERT INTO hot VALUES (1, 0)")
    sys.exit(0)
if mode == "count":
    # Recovery replays the log before the database takes sessions.
    print(ready().execute("SELECT n FROM hot WHERE id = 1").fetchone()[0])
    sys.exit(0)
lock = threading.Lock()
out = open(log, "a", buffering=1)
def note(kind, n):
    # The time an answer arrived and what it said, one line each.
    with lock:
        out.write(f"{kind} {time.time():.6f} {n}\n")
def writer():
    c = connect()
    while True:
        try:
            note("w", c.execute("UPDATE hot SET n = n + 1 WHERE id = 1 RETURNING n").fetchone()[0])
        except Exception:
            return
def reader():
    c = connect()
    while True:
        try:
            note("r", c.execute("SELECT n FROM hot WHERE id = 1 FOR UPDATE").fetchone()[0])
        except Exception:
            return
ts = [threading.Thread(target=writer) for _ in range(12)] + [threading.Thread(target=reader) for _ in range(4)]
for t in ts: t.start()
for t in ts: t.join()
PY

"$PY" "$T/load.py" "$P" "$T/acks" setup || bad "setup" "the table"
sync   # the table settled, so what the cut takes is the increments after
"$PY" "$T/load.py" "$P" "$T/acks" load 2>/dev/null &
LOAD=$!
sleep 4
CUT=$(date +%s.%N)
pc_cut db || bad "drop writes" "dmsetup"
sleep 0.5
kill -9 "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_sweep "$SOCKETLEY_SOCKET"
kill "$LOAD" 2>/dev/null; wait "$LOAD" 2>/dev/null; LOAD=""
pc_unmount db || bad "unmount" "the mount stayed busy"
pc_restore db || bad "mount again" "the device did not mount after the cut"

before() { awk -v k="$1" -v c="$CUT" '$1 == k && $2 < c { if ($3 > m) m = $3; n++ } END { print (n + 0) " " (m + 0) }' "$T/acks"; }
read -r wn wmax <<<"$(before w)"
read -r rn rmax <<<"$(before r)"
expect "no increment answered twice with the same count (none lost to a stale row)" \
    "$(awk '$1 == "w" { print $3 }' "$T/acks" | sort | uniq -d | wc -l)" 0
expect "increments and reads answered before the cut" "$([ "$wn" -ge 50 ] && [ "$rn" -ge 10 ] && echo yes || echo "w $wn r $rn")" yes

rm -f "$SOCKETLEY_SOCKET"
daemon_start "$BIN"
"$BIN" start pc >/dev/null 2>&1
if sql_ready "$P" >/dev/null 2>&1; then ok "the runtime comes back on the disk after the cut"
else bad "the runtime comes back on the disk after the cut" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
n=$("$PY" "$T/load.py" "$P" "$T/acks" count 2>&1 | tail -1)
expect "every increment answered before the cut is there ($wmax)" "$([ "${n:-0}" -ge "$wmax" ] 2>/dev/null && echo yes || echo "n $n")" yes
expect "every value read under a lock before the cut is there ($rmax)" "$([ "${n:-0}" -ge "$rmax" ] 2>/dev/null && echo yes || echo "n $n")" yes
expect "and it takes a new increment" "$("$PY" - "$P" <<'PY' 2>&1 | tail -1
import sys, psycopg
c = psycopg.connect(f"host=127.0.0.1 port={sys.argv[1]} user=app password=app-pw dbname=postgres sslmode=disable", autocommit=True)
a = c.execute("SELECT n FROM hot WHERE id = 1").fetchone()[0]
b = c.execute("UPDATE hot SET n = n + 1 WHERE id = 1 RETURNING n").fetchone()[0]
print("yes" if b == a + 1 else f"{a} then {b}")
PY
)" yes
[ "$FAIL" -eq 0 ] || tail -5 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
