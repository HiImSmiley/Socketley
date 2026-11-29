#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: CancelRequest through a sharded sql runtime in front of a real Postgres (plan 6.6).  Twelve clients
# over --shards 4 each run pg_sleep(30); each is cancelled in turn by libpq's own cancel (a CancelRequest on a new
# connection, which SO_REUSEPORT hands to any shard), under protocol 3.0 and 3.2.  Each cancelled statement must end
# with 57014 within two seconds while every other one sleeps on; a key nobody holds cancels nothing; a cancel while a
# client is idle cancels nothing of the next client on that server.  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a CancelRequest landing on a shard that does not own the client dropped instead of handed to its owner
#   * the server's own key given to the client (BackendKeyData not replaced), so a cancel reaches a server connection
#     that serves someone else by then
#   * the wrong statement cancelled: another client's sleep ending with 57014
#   * a 3.2 key (longer than 4 bytes) cut or refused
#   * a key nobody holds cancelling something, or a cancel of an idle client cancelling the next client's statement
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_cancel_shards
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1994))
P=$((SL_PORT_BASE + 1995))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql cancel across shards ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

if ! sql_direct; then
    daemon_start "$BIN"
    "$BIN" create sql pt -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 16 --shards 4 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a transaction-pooling runtime with four shards starts"
    for _ in $(seq 1 100); do [ "$(ss -ltnH "sport = :$P" | wc -l)" -ge 4 ] && break; sleep 0.1; done
    ok "$(ss -ltnH "sport = :$P" | wc -l | tr -d ' ')" "4" "four shards listen on the one port"
    sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }
else
    P=$PGP
fi

for proto in 3.0 3.2; do
python3 - "$P" "$proto" <<'PY' > "$T/cancel.$proto.out" 2>&1
import sys, threading, time, psycopg
from psycopg import errors
port, proto = int(sys.argv[1]), sys.argv[2]
extra = f" max_protocol_version={proto}" if psycopg.pq.version() >= 180000 else ""
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable{extra}"
def say(k, v): print(k, v, flush=True)
say("libpq", psycopg.pq.version())
cs = [psycopg.connect(dsn, autocommit=True) for _ in range(12)]
say("key_bytes", len(cs[0].pgconn.backend_key) if hasattr(cs[0].pgconn, "backend_key") else "n/a")
res, ends = {}, {}
def run(i):
    try:
        cs[i].execute("SELECT pg_sleep(30)")
        res[i] = "finished"
    except errors.QueryCanceled:
        res[i] = "57014"
    except Exception as e:
        res[i] = type(e).__name__
    ends[i] = time.time()
ts = [threading.Thread(target=run, args=(i,)) for i in range(12)]
for t in ts: t.start()
time.sleep(1.0)
wrong, slow = 0, 0
for i in range(12):
    t0 = time.time()
    cs[i].cancel_safe() if hasattr(cs[i], "cancel_safe") else cs[i].cancel()
    ts[i].join(5)
    if res.get(i) != "57014": wrong += 1
    elif ends[i] - t0 > 2.0: slow += 1
    still = sum(1 for j in range(i + 1, 12) if j in res)
    if still: wrong += still
say("cancelled_right", 12 - wrong)
say("cancelled_slow", slow)
# a cancel of an idle client: the next statement of every client still runs
c = cs[0]
c.cancel_safe() if hasattr(c, "cancel_safe") else c.cancel()
time.sleep(0.3)
try:
    say("after_idle_cancel", cs[1].execute("SELECT 'served' FROM pg_sleep(0.5)").fetchone()[0])
except Exception as e:
    say("after_idle_cancel", type(e).__name__)
PY
v() { sed -n "s/^$1 //p" "$T/cancel.$proto.out" | head -1; }
ok "$(v cancelled_right)" "12" "protocol $proto: each of twelve sleeps cancelled by its own client's key and no other (libpq $(v libpq), key $(v key_bytes) bytes)"
ok "$(v cancelled_slow)" "0" "protocol $proto: and each within two seconds"
ok "$(v after_idle_cancel)" "served" "protocol $proto: a cancel of an idle client cancels nothing of the next"
grep -q Traceback "$T/cancel.$proto.out" && tail -4 "$T/cancel.$proto.out" | sed 's/^/    /'
done

# A key nobody holds: a raw CancelRequest with a made-up key, then a running statement must finish.
python3 - "$P" <<'PY' > "$T/forged.out" 2>&1
import socket, struct, sys, threading, time, psycopg
port = int(sys.argv[1])
c = psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable", autocommit=True)
out = {}
t = threading.Thread(target=lambda: out.setdefault("r", c.execute("SELECT 'finished' FROM pg_sleep(1.5)").fetchone()[0]))
t.start(); time.sleep(0.3)
for pid in range(1, 200):
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(struct.pack("!III", 16, 80877102, pid) + struct.pack("!I", 0x5eed + pid))
    s.close()
t.join(10)
print("forged", out.get("r", "cancelled"))
PY
ok "$(sed -n 's/^forged //p' "$T/forged.out")" "finished" "199 CancelRequests with keys nobody holds cancel nothing"

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
