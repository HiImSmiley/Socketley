#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# Prepared statements across DDL: statements parsed and described through the extended protocol, then executed after
# ADD, DROP and RENAME COLUMN, ALTER COLUMN TYPE, REINDEX, DROP and CREATE INDEX, a table renamed and another made in
# its name -- each answer against Postgres 19's to the same psql script, on one shard and on four; and MySQL's binary
# protocol (COM_STMT_PREPARE, COM_STMT_EXECUTE) across the same kind of change, the columns each execution describes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a statement described before ADD COLUMN that sends rows with more fields than it described (psql: "unexpected
#     field count in D message") where Postgres refuses 0A000 "cached plan must not change result type"
#   * one described before ALTER COLUMN TYPE that sends values of the new type under the old description
#   * a bind error of a statement planned again (a column dropped since) without its position, where Postgres has one
#   * ALTER COLUMN ... SET STATISTICS or SET STORAGE (pg_dump writes them) refused as a CLUSTER's index name
#   * MySQL: an execution that describes the columns as they were prepared and sends rows of the table as it is now
#     (a bigint read by the client as the int it was described as, a dropped column's name and type kept)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL="$(psql_bin)"
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }
[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }

daemon_isolate sqldb_prepared_ddl
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 2095))
P4=$((SL_PORT_BASE + 2096))
PGP=$((SL_PORT_BASE + 2097))
PM=$((SL_PORT_BASE + 2098))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: prepared statements across DDL ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db1 -p "$P1" --users "$T/users" --dir "$T/db1" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql db4 -p "$P4" --users "$T/users" --dir "$T/db4" --fsync never --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime with 4 shards did not start"; exit 1; }
"$BIN" create sql my -p "$PM" --protocol mysql --users "$T/users" --dir "$T/my" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the MySQL runtime did not start"; exit 1; }
sql_ready "$P1" && sql_ready "$P4" || { echo "  FAIL: the runtime does not answer"; exit 1; }
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
dsn() { echo "host=127.0.0.1 port=$1 user=postgres dbname=postgres"; }

cat > "$T/prep.sql" <<'SQL'
CREATE TABLE p (id int PRIMARY KEY, a int, c text);
INSERT INTO p SELECT g, g * 10, 'c' || g FROM generate_series(1, 50) g;
CREATE INDEX p_a ON p (a);
SELECT * FROM p WHERE id = $1 \parse s1
SELECT id, a FROM p WHERE a = $1 \parse s2
INSERT INTO p (id, a, c) VALUES ($1, $2, $3) \parse s3
UPDATE p SET a = a + 1 WHERE id = $1 RETURNING * \parse s4
SELECT count(*) FROM p WHERE a > $1 \parse s5
\bind_named s1 1 \g
\bind_named s2 20 \g
\bind_named s5 100 \g
ALTER TABLE p ADD COLUMN b int DEFAULT 7;
\bind_named s1 1 \g
\bind_named s2 20 \g
\bind_named s3 100 1000 x \g
\bind_named s4 2 \g
REINDEX INDEX p_a;
\bind_named s2 30 \g
DROP INDEX p_a;
\bind_named s2 40 \g
CREATE INDEX p_a2 ON p (a);
\bind_named s2 50 \g
ALTER TABLE p ALTER COLUMN a TYPE bigint;
\bind_named s2 60 \g
\bind_named s5 100 \g
ALTER TABLE p DROP COLUMN c;
\bind_named s3 101 1010 y \g
\bind_named s5 100 \g
ALTER TABLE p RENAME COLUMN a TO aa;
\bind_named s2 70 \g
\bind_named s5 100 \g
ALTER TABLE p RENAME TO p_old;
\bind_named s5 100 \g
CREATE TABLE p (id int PRIMARY KEY, a int);
INSERT INTO p VALUES (1, 500);
\bind_named s5 100 \g
\bind_named s2 500 \g
DROP TABLE p;
\bind_named s5 100 \g
VACUUM FULL p_old;
CLUSTER p_old USING p_old_pkey;
TRUNCATE p_old;
SELECT count(*) FROM p_old WHERE id = $1 \parse s6
\bind_named s6 1 \g
INSERT INTO p_old (id, zz) VALUES (1, 2);
ALTER TABLE p_old ALTER COLUMN aa SET STATISTICS 200;
ALTER TABLE p_old ALTER COLUMN aa SET STORAGE plain;
ALTER TABLE p_old ALTER COLUMN nope SET STATISTICS 5;
SQL
run() { "$PSQL" -X -a "$(dsn "$1")" -f "$T/prep.sql" 2>&1 | sed 's/^psql:[^:]*:[0-9]*: //'; }
run "$PGP" > "$T/pg.out"
run "$P1" > "$T/one.out"
run "$P4" > "$T/four.out"
ok "$(grep -c 'cached plan must not change result type' "$T/pg.out")" 3 "Postgres refuses three executions (the script tests what it means to)"
ok "$(diff "$T/pg.out" "$T/one.out" | head -8 | tr '\n' ' ')" "" \
   "each execution answers as Postgres': rows, 0A000 where the described columns changed, errors with their position"
ok "$(diff "$T/pg.out" "$T/four.out" | head -8 | tr '\n' ' ')" "" "the same on four shards"

# MySQL's binary protocol by hand: the columns and values of each execution, as the client decodes them.
if command -v mysql >/dev/null 2>&1; then
    for _ in $(seq 1 50); do
        mysql --no-defaults -h127.0.0.1 -P"$PM" -upostgres -ppostgres --ssl-mode=DISABLED --get-server-public-key \
            -e 'CREATE DATABASE d' >/dev/null 2>&1 && break
        sleep 0.2
    done
    cat > "$T/myps.py" <<'PY'
import socket, struct, hashlib, sys
port, user, pw, db = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
s = socket.create_connection(('127.0.0.1', port)); s.settimeout(10); seq = 0
def rd(n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError
        b += c
    return b
def get():
    global seq
    h = rd(4); n = h[0] | h[1] << 8 | h[2] << 16; seq = (h[3] + 1) & 255; return rd(n)
def put(b, reset=False):
    global seq
    if reset: seq = 0
    s.sendall(struct.pack('<I', len(b))[:3] + bytes([seq]) + b); seq = (seq + 1) & 255
def lenenc(b, i):
    c = b[i]
    if c < 0xfb: return c, i + 1
    if c == 0xfc: return struct.unpack_from('<H', b, i + 1)[0], i + 3
    if c == 0xfd: return int.from_bytes(b[i + 1:i + 4], 'little'), i + 4
    return struct.unpack_from('<Q', b, i + 1)[0], i + 9
def lstr(b, i):
    n, i = lenenc(b, i); return b[i:i + n], i + n
g = get(); i = g.index(b'\0', 1) + 1 + 4; nonce = g[i:i + 8]; i += 8 + 1 + 2 + 1 + 2 + 2
alen = g[i]; i += 11; nonce += g[i:i + max(13, alen - 8) - 1]
caps = 0x200 | 0x8000 | 0x80000 | 0x8 | 0x2000 | 0x1000000 | 0x200000
h1 = hashlib.sha256(pw.encode()).digest(); h2 = hashlib.sha256(hashlib.sha256(h1).digest() + nonce[:20]).digest()
scr = bytes(a ^ b for a, b in zip(h1, h2))
put(struct.pack('<IIB', caps, 1 << 24, 255) + b'\0' * 23 + user.encode() + b'\0' + bytes([len(scr)]) + scr +
    db.encode() + b'\0' + b'caching_sha2_password\0')
while True:
    r = get()
    if r[0] == 0: break
    if r[0] == 0xff or r[:2] == b'\x01\x04': print('no sign-in'); sys.exit(1)
TYPES = {3: 'long', 8: 'longlong', 253: 'varstring', 246: 'decimal'}
def coldef(b):
    i = 0
    for _ in range(4): _, i = lstr(b, i)
    name, i = lstr(b, i); _, i = lstr(b, i); i += 1
    return name.decode(), struct.unpack_from('<HIB', b, i)[2]
def err(r): return 'ERROR %d' % struct.unpack_from('<H', r, 1)[0]
def binval(ty, b, i):
    if ty == 3: return str(struct.unpack_from('<i', b, i)[0]), i + 4
    if ty == 8: return str(struct.unpack_from('<q', b, i)[0]), i + 8
    v, i = lstr(b, i); return v.decode(errors='replace'), i
def result(r, binary):
    if r[0] == 0xff: return err(r)
    if r[0] == 0: return 'OK'
    n, _ = lenenc(r, 0); cols = [coldef(get()) for _ in range(n)]
    out = [' '.join('%s:%s' % (c, TYPES.get(t, t)) for c, t in cols)]
    while True:
        r = get()
        if r[0] == 0xfe and len(r) < 0xffffff: break
        if r[0] == 0xff: out.append(err(r)); break
        nb = (n + 9) // 8; bm = r[1:1 + nb]; i = 1 + nb; vals = []
        for k, (c, t) in enumerate(cols):
            if bm[(k + 2) // 8] >> ((k + 2) % 8) & 1: vals.append('NULL'); continue
            v, i = binval(t, r, i); vals.append(v)
        out.append('(' + ', '.join(vals) + ')')
    return ' '.join(out)
stmts = {}
for line in sys.stdin:
    op, rest = line.rstrip('\n').split(' ', 1)
    if op == 'q':
        put(b'\x03' + rest.encode(), True); r = get()
        if r[0] == 0xff: print('q', err(r))
        elif r[0] != 0: print('q rows'); result(r, False)
    elif op == 'p':
        name, sql = rest.split(' ', 1); put(b'\x16' + sql.encode(), True); r = get()
        sid, nc, np = struct.unpack_from('<IHH', r, 1)
        for _ in range(np + nc): get()
        stmts[name] = (sid, np)
    else:
        parts = rest.split(); sid, np = stmts[parts[0]]; args = [int(a) for a in parts[1:]]
        b = b'\x17' + struct.pack('<IBI', sid, 0, 1)
        if np: b += b'\0' * ((np + 7) // 8) + b'\x01' + b'\x08\x00' * np + b''.join(struct.pack('<q', a) for a in args)
        put(b, True); print(parts[0], result(get(), True))
PY
    got=$(timeout 30 python3 -I "$T/myps.py" "$PM" postgres postgres d 2>&1 <<'SCRIPT' | tr '\n' ';'
q CREATE TABLE p (id int PRIMARY KEY, a int, c varchar(10))
q INSERT INTO p VALUES (1, 10, 'x'), (2, 20, 'y')
p s1 SELECT * FROM p WHERE id = ?
p s2 SELECT a FROM p WHERE id = ?
x s1 1
q ALTER TABLE p ADD COLUMN b int DEFAULT 7
x s1 1
q ALTER TABLE p MODIFY a bigint
q UPDATE p SET a = 6000000000 WHERE id = 2
x s2 2
q ALTER TABLE p DROP COLUMN c
x s1 2
q ALTER TABLE p RENAME COLUMN a TO aa
x s2 1
x s1 1
SCRIPT
)
    ok "$got" "s1 id:long a:long c:varstring (1, 10, x);s1 id:long a:long c:varstring b:long (1, 10, x, 7);s2 a:longlong (6000000000);s1 id:long a:longlong b:long (2, 6000000000, 7);s2 ERROR 1054;s1 id:long aa:longlong b:long (1, 10, 7);" \
       "MySQL: each execution describes the columns of the table as it is then, and its values in those types"
else
    echo "  SKIP: the mysql client primes the sign-in for the binary protocol"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
