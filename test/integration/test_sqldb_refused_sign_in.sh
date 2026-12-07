#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A client that answers the password request with something else: a query, a Terminate, a message of no length. The
# runtime refuses it with 08P01 and closes, from inside the session's own reading of those bytes, many times while
# other clients work beside it; then it still answers, the same process.
#
# Catches:
#   * the session freed by its own close while its reading of the client's bytes is still on the stack: the worker
#     dies on a later byte or allocation (the test's runtime gone, "server closed the connection unexpectedly")
#   * a refusal that is not 08P01 "expected a password message", or none at all
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_refused_sign_in
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1979))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a sign-in answered with something else than a password ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
# Every allocation of a session's size its own mapping, given back at its free: a read of a freed session faults.
MALLOC_MMAP_THRESHOLD_=256 daemon_start "$BIN"
"$BIN" create sql db -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 30 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
# The runtime's process: the daemon's child, a dead one not yet reaped left out.
worker() { ps --ppid "$SOCKETLEY_DPID" -o pid=,stat= 2>/dev/null | awk '$2 !~ /Z/ {print $1}' | sort | tr '\n' ' '; }
before=$(worker)

# Beside them, a client whose statements allocate and free rows the whole time.
q "CREATE TABLE churn (id int PRIMARY KEY, pad text)" >/dev/null
( for i in $(seq 1 40); do
      echo "INSERT INTO churn SELECT g, repeat('x', 200 + g % 3000) FROM generate_series($((i * 1000)), $((i * 1000 + 999))) g;"
      echo "SELECT count(*), sum(length(pad)) FROM churn;"
      echo "DELETE FROM churn WHERE id % 2 = 0;"
  done | timeout 120 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" > "$T/churn.out" 2>&1 ) &
churn=$!

python3 - "$P" > "$T/refused.out" 2>&1 <<'PY'
import socket, struct, sys
port = int(sys.argv[1])
def msgs(buf):
    out = []
    while len(buf) >= 5:
        n = struct.unpack('!I', buf[1:5])[0]
        if len(buf) < 1 + n:
            break
        out.append((buf[0:1], buf[5:1 + n])); buf = buf[1 + n:]
    return out, buf
def one(answer):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    body = struct.pack('!I', 196608) + b'user\0postgres\0database\0postgres\0\0'
    s.sendall(struct.pack('!I', len(body) + 4) + body)
    buf = b''
    while True:
        got, buf = msgs(buf)
        if any(t == b'R' for t, _ in got):
            break
        d = s.recv(65536)
        if not d:
            return 'closed before the password request'
        buf += d
    s.sendall(answer)
    code = msg = ''
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    except OSError:
        pass
    for t, b in msgs(buf)[0]:
        if t == b'E':
            f = dict((x[:1], x[1:].decode()) for x in b.split(b'\0') if x)
            code, msg = f.get(b'C', ''), f.get(b'M', '')
    s.close()
    return code + ' ' + msg
q = b'SELECT 1\0'
answers = [b'Q' + struct.pack('!I', len(q) + 4) + q, b'X\0\0\0\4', b'Q\0\0\0\1']
seen = {}
for i in range(900):
    r = one(answers[i % 3])
    seen[r] = seen.get(r, 0) + 1
for k in sorted(seen):
    print('%d %s' % (seen[k], k))
PY
wait $churn

ok "$(grep -c 'expected a password message' "$T/refused.out")|$(awk '{s += $1} END {print s}' "$T/refused.out")" "1|900" \
   "900 sign-ins answered with a query or a Terminate are each refused ($(tr '\n' ';' < "$T/refused.out"))"
ok "$(grep -E '^[0-9]+ 08P01' "$T/refused.out" | awk '{s += $1} END {print s}')" "900" \
   "every one of them with 08P01, a message of no length too"
ok "$(grep -c '^ERROR\|closed the connection\|could not connect' "$T/churn.out")" "0" "the client beside them worked throughout"
ok "$(q "SELECT 1")" "1" "the runtime answers after them"
ok "$( [ -n "$before" ] && [ "$(worker)" = "$before" ] && echo same || echo "$before -> $(worker)")" "same" \
   "and it is the same process"

echo
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" = 0 ]
