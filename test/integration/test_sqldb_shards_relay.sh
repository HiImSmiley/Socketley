#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A sql runtime of four shards with TLS kept in user space (SOCKETLEY_KERNEL_TLS=0): a session read on a mirror whose
# write moves it to its database's shard goes there through a relay, and its client goes on with it there -- a COPY
# FROM STDIN, whose rows the client sends only after the owner answered the COPY, and the statements after it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the mirror's shard not reading its client again once the move went by a relay: the COPY's rows never reach the
#     owner and the client hangs (seen with psql and pgbench -i on 2026-12-15)
#   * the relay losing or reordering the rows: the owner's count differs
#   * the test passing without the path: no session moved, or none relayed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
command -v openssl >/dev/null || { echo "  SKIP: openssl is required"; exit 0; }

daemon_isolate sql_shards_relay
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2513))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a sql session moved through a relay goes on there ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
SOCKETLEY_KERNEL_TLS=0 daemon_start "$BIN"
"$BIN" create sql sh -p "$P" --shards 4 --bind 127.0.0.1 --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1

cat > "$T/drive.py" <<'PY'
import sys, threading, time, psycopg
port = int(sys.argv[1])
dbs, per, rows = [f"r{i}" for i in range(4)], 6, 3000
def connect(db):
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=require "
                           "connect_timeout=30", autocommit=True)
pg = connect("postgres")
for d in dbs:
    pg.execute(f"CREATE DATABASE {d}")
for d in dbs:
    with connect(d) as c:
        c.execute("CREATE TABLE t (a int, b text)")
# Reads on every shard first, so each has its mirror of every database ready before the sessions that move.
for _ in range(3):
    for d in dbs:
        for _ in range(4):
            with connect(d) as c:
                c.execute("SELECT count(*) FROM t").fetchone()
    time.sleep(0.5)
done = []
def session(d, k):
    c = connect(d)
    c.execute("SELECT count(*) FROM t").fetchone()
    with c.cursor().copy("COPY t FROM STDIN") as cp:
        for i in range(rows):
            cp.write_row((k * rows + i, "abcdefghij"))
    c.execute("INSERT INTO t VALUES (-1, 'after')")
    done.append(c.execute("SELECT count(*) FROM t WHERE b = 'after'").fetchone()[0] >= 1)
    c.close()
ts = [threading.Thread(target=session, args=(d, k), daemon=True) for d in dbs for k in range(per)]
for t in ts:
    t.start()
deadline = time.time() + 60
for t in ts:
    t.join(max(0.1, deadline - time.time()))
print(f"finished|{sum(done)}/{len(ts)}", flush=True)
counts = []
for d in dbs:
    with connect(d) as c:
        c.execute("DELETE FROM t WHERE a = -2")   # a write first, so the count is the owner's
        counts.append(c.execute("SELECT count(*) FROM t WHERE a >= 0").fetchone()[0])
print(f"rows|{','.join(map(str, counts))}", flush=True)
PY

declare -A got
while IFS='|' read -r name value; do got[$name]=$value; done < <(timeout 150 "$PY" "$T/drive.py" "$P" 2>&1)
ok "${got[finished]:-none}" "24/24" "24 sessions on mirrors each COPY 3000 rows and write after it, through a relay"
ok "${got[rows]:-none}" "18000,18000,18000,18000" "every database holds every row its six sessions copied"
STATS=$("$BIN" stats sh 2>&1)
ok "$(echo "$STATS" | awk -F: '$1=="moved_in"{s+=$2} END{print (s>=1)}')" 1 "sessions moved to their database's shard"
ok "$(echo "$STATS" | awk -F: '$1=="relayed"{s+=$2} END{print (s>=1)}')" 1 "TLS connections went through a relay"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
