#!/bin/bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# Logical replication and the change feed across DDL: transactions that write rows, change the table (ADD, DROP and
# RENAME COLUMN, ALTER COLUMN TYPE, RENAME TABLE, REPLICA IDENTITY) and write again, read by a pgoutput slot that
# follows them live and by one that reads them after, compared message for message with Postgres 19's own slots.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a row written before an ALTER COLUMN TYPE in the same transaction lost from the slot (its tree the rewrite
#     replaced is not in the commit's catalog), on the live and on the later reader
#   * a row written before an ADD or DROP COLUMN of its transaction sent in the shape the commit left: a column it
#     never had, a dropped column's value missing, no Relation message between the two shapes
#   * a Relation message with the old type after a type change, the old name after a rename
#   * the same across a transaction larger than the changes kept in memory, whose rows go to a file first
#   * the change feed (/_changes) leaving out a row written before a rewrite of its table in the same transaction
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL="$(psql_bin)"
[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
RECV="$(pg_bin)/pg_recvlogical"
[ -x "$RECV" ] || { echo "  SKIP: pg_recvlogical is required"; exit 0; }

daemon_isolate sqldb_ddl_streams
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 2091))
P4=$((SL_PORT_BASE + 2092))
PGP=$((SL_PORT_BASE + 2093))
W1=$((SL_PORT_BASE + 2094))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: pgoutput slots and the change feed across DDL ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
printf 'host replication all 127.0.0.1/32 scram-sha-256\n' >> "$SOCKETLEY_TMPD/pg/pg_hba.conf"
pg_sql "SELECT pg_reload_conf()" >/dev/null
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
KEY=ddlStreamsKey0123456789abc
printf 'reader %s\n' "$KEY" > "$T/keys"; chmod 600 "$T/keys"
daemon_start "$BIN"
"$BIN" create sql db1 -p "$P1" --web "$W1" --keys "$T/keys" --users "$T/users" --dir "$T/db1" --fsync never -s \
    >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql db4 -p "$P4" --users "$T/users" --dir "$T/db4" --fsync never --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime with 4 shards did not start"; exit 1; }
sql_ready "$P1" && sql_ready "$P4" || { echo "  FAIL: the runtime does not answer"; exit 1; }
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
dsn() { echo "host=127.0.0.1 port=$1 user=postgres dbname=postgres"; }

# pg_recvlogical's file of pgoutput v1 messages, each followed by a newline, as text; a Relation message the same as
# the one last sent for its table is left out (Postgres sends it again after any invalidation, the runtime does not).
cat > "$T/dec.py" <<'PY'
import struct, sys
b = open(sys.argv[1], 'rb').read(); i = 0; rel = {}; told = {}
def u(f, n):
    global i
    v = struct.unpack_from(f, b, i)[0]; i += n; return v
def s():
    global i
    j = b.index(b'\0', i); v = b[i:j].decode(); i = j + 1; return v
def tup():
    global i
    n = u('>h', 2); out = []
    for _ in range(n):
        k = chr(b[i]); i += 1
        if k == 'n': out.append('NULL')
        elif k == 'u': out.append('TOAST')
        else:
            l = u('>i', 4); out.append(b[i:i + l].decode(errors='replace')); i += l
    return '(' + ', '.join(out) + ')'
counts = len(sys.argv) > 2
n_ins = {}
while i < len(b):
    t = chr(b[i]); i += 1
    line = None
    if t == 'B': u('>q', 8); u('>q', 8); u('>i', 4); line = 'BEGIN'
    elif t == 'C': u('>b', 1); u('>q', 8); u('>q', 8); u('>q', 8); line = 'COMMIT'
    elif t == 'O': u('>q', 8); s()
    elif t == 'Y': u('>i', 4); ns = s(); line = 'TYPE ' + ns + ' ' + s()
    elif t == 'R':
        rid = u('>i', 4); ns = s(); nm = s(); ri = chr(b[i]); i += 1; n = u('>h', 2); cols = []
        for _ in range(n):
            fl = u('>b', 1); cn = s(); ty = u('>i', 4); tm = u('>i', 4)
            cols.append('%s:%d/%d%s' % (cn, ty, tm, '*' if fl else ''))
        rel[rid] = nm
        line = 'RELATION %s.%s %s %s' % (ns, nm, ri, ' '.join(cols))
        if told.get(rid) == line: line = None
        else: told[rid] = line
    elif t == 'I':
        r = u('>i', 4); i += 1; line = 'INSERT %s %s' % (rel.get(r, r), tup())
    elif t == 'U':
        r = u('>i', 4); k = chr(b[i]); i += 1; old = ''
        if k in 'KO': old = k + tup(); i += 1
        line = 'UPDATE %s %s %s' % (rel.get(r, r), old, tup())
    elif t == 'D': r = u('>i', 4); k = chr(b[i]); i += 1; line = 'DELETE %s %s%s' % (rel.get(r, r), k, tup())
    elif t == 'T':
        n = u('>i', 4); o = u('>b', 1); line = 'TRUNCATE %d %s' % (o, ' '.join(str(rel.get(u('>i', 4), '?')) for _ in range(n)))
    elif t == 'M': u('>b', 1); u('>q', 8); p = s(); l = u('>i', 4); i += l; line = 'MESSAGE ' + p
    else: print('? %s at %d' % (t, i)); break
    if i < len(b) and b[i] == 10: i += 1
    if line is None: continue
    if counts:
        # A transaction too large to print: its Relation messages, then how many inserts followed each.
        if line.startswith('INSERT '):
            n_ins[line.split()[1]] = n_ins.get(line.split()[1], 0) + 1
            continue
        for k, v in n_ins.items(): print('INSERT %s x%d' % (k, v))
        n_ins = {}
    print(line)
for k, v in n_ins.items(): print('INSERT %s x%d' % (k, v))
PY

SETUP="CREATE TABLE t (id int PRIMARY KEY, a int, c text);
CREATE TABLE u (id int PRIMARY KEY, v int);
CREATE PUBLICATION p FOR TABLE t, u;"
cat > "$T/work.sql" <<'SQL'
INSERT INTO t VALUES (1, 10, 'c1');
ALTER TABLE t ADD COLUMN b int DEFAULT 7;
INSERT INTO t VALUES (2, 20, 'c2', 8);
BEGIN;
INSERT INTO t VALUES (3, 30, 'c3', 9);
ALTER TABLE t ADD COLUMN d text;
INSERT INTO t VALUES (4, 40, 'c4', 10, 'd4');
UPDATE t SET d = 'd1' WHERE id = 1;
COMMIT;
BEGIN;
INSERT INTO t VALUES (5, 50, 'c5', 11, 'd5');
ALTER TABLE t ALTER COLUMN a TYPE bigint;
INSERT INTO t VALUES (6, 6000000000, 'c6', 12, 'd6');
UPDATE t SET a = a + 1 WHERE id = 2;
COMMIT;
ALTER TABLE t ALTER COLUMN a TYPE text;
INSERT INTO t VALUES (7, 'seven', 'c7', 13, 'd7');
UPDATE t SET a = a || '!' WHERE id = 1;
BEGIN;
INSERT INTO t VALUES (8, 'eight', 'c8', 14, 'd8');
ALTER TABLE t DROP COLUMN c;
INSERT INTO t VALUES (9, 'nine', 15, 'd9');
UPDATE t SET b = 99 WHERE id = 8;
COMMIT;
BEGIN;
INSERT INTO u VALUES (1, 1);
ALTER TABLE t RENAME COLUMN b TO bb;
INSERT INTO t VALUES (10, 'ten', 16, 'd10');
ALTER TABLE u ADD COLUMN w int DEFAULT 3;
INSERT INTO u VALUES (2, 2, 4);
COMMIT;
ALTER TABLE t RENAME TO t2;
INSERT INTO t2 VALUES (11, 'eleven', 17, 'd11');
ALTER TABLE t2 REPLICA IDENTITY FULL;
UPDATE t2 SET d = 'x' WHERE id = 3;
DELETE FROM t2 WHERE id = 4;
BEGIN;
ALTER TABLE u ALTER COLUMN v TYPE numeric(10,2);
INSERT INTO u VALUES (3, 3.5, 5);
ALTER TABLE u DROP COLUMN w;
INSERT INTO u VALUES (4, 4.25);
COMMIT;
BEGIN;
UPDATE u SET v = v * 2;
ALTER TABLE u ADD COLUMN z int;
DELETE FROM u WHERE id = 1;
ROLLBACK;
TRUNCATE u;
INSERT INTO t2 VALUES (12, 'twelve', 18, 'd12');
SQL

# One side: the tables, two slots, a reader on the first while work.sql runs, the second read after it to its end.
side() {  # <port> <tag> <late: 1 reads the second slot>
    local C R lp end s
    C="$(dsn "$1")"; R="$C replication=database"
    "$PSQL" -XAtq "$C" -c "$SETUP" >/dev/null 2>&1
    for s in live late; do "$RECV" -d "$R" --slot $s --create-slot -P pgoutput >/dev/null 2>&1; done
    "$RECV" -d "$R" --slot live --start -o proto_version=1 -o publication_names=p -f "$T/$2-live.bin" -F 0 -s 1 \
        2>"$T/$2-live.err" &
    lp=$!
    for _ in $(seq 1 50); do [ "$("$PSQL" -XAtq "$C" -c "SELECT active FROM pg_replication_slots WHERE slot_name = 'live'" 2>/dev/null)" = t ] && break; sleep 0.1; done
    "$PSQL" -X "$C" -f "$T/work.sql" > "$T/$2-work.out" 2>&1
    upto "$T/$2-live.bin" "$lp"
    if [ "$3" = 1 ]; then
        "$RECV" -d "$R" --slot late --start -o proto_version=1 -o publication_names=p -f "$T/$2-late.bin" -F 0 -s 1 \
            2>"$T/$2-late.err" &
        upto "$T/$2-late.bin" $!
    fi
}
# A reader stopped once its file holds the last transaction's row (or after ten seconds), its file then as text.
upto() {  # <file> <pid>
    for _ in $(seq 1 40); do
        [ "$(grep -c 'INSERT t2 (12,' <(python3 -I "$T/dec.py" "$1" 2>/dev/null))" = 1 ] && break; sleep 0.25
    done
    kill "$2" 2>/dev/null; wait "$2" 2>/dev/null
    python3 -I "$T/dec.py" "$1" > "${1%.bin}.txt" 2>&1
}
side "$PGP" pg 1
side "$P1" one 1
side "$P4" four 0
ok "$(diff "$T/pg-work.out" "$T/one-work.out" | head -5)" "" "the statements answer as Postgres' do"
ok "$(diff "$T/pg-live.txt" "$T/one-live.txt" | head -8 | tr '\n' ' ')" "" \
   "a slot read live: each row in its own shape, a Relation message where it changes, as Postgres sends them"
ok "$(grep -c '^INSERT t (5, 50, c5, 11, d5)$' "$T/one-live.txt")" 1 "the row written before ALTER COLUMN TYPE in its transaction is sent"
ok "$(diff "$T/pg-late.txt" "$T/one-late.txt" | head -8 | tr '\n' ' ')" "" "a slot read after the transactions sends the same"
ok "$(diff "$T/pg-live.txt" "$T/four-live.txt" | head -8 | tr '\n' ' ')" "" "the same on four shards"

# A transaction past the changes kept in memory: its rows go to a file, and the rewrite replaced their tree.
"$PSQL" -XAtq "$(dsn "$P1")" -c "CREATE TABLE big (id int PRIMARY KEY, a int, pad text); ALTER PUBLICATION p ADD TABLE big" >/dev/null 2>&1
"$RECV" -d "$(dsn "$P1") replication=database" --slot spill --create-slot -P pgoutput >/dev/null 2>&1
"$PSQL" -XAtq "$(dsn "$P1")" >/dev/null 2>"$T/spill.err" <<'SQL'
BEGIN;
INSERT INTO big SELECT g, g, repeat('p', 200) FROM generate_series(1, 200000) g;
ALTER TABLE big ALTER COLUMN a TYPE bigint;
INSERT INTO big VALUES (200001, 6000000000, 'last');
COMMIT;
SQL
end=$("$PSQL" -XAtq "$(dsn "$P1")" -c "SELECT pg_current_wal_lsn()")
timeout 60 "$RECV" -d "$(dsn "$P1") replication=database" --slot spill --start -o proto_version=1 -o publication_names=p \
    -f "$T/spill.bin" -F 0 -s 1 --endpos "$end" 2>>"$T/spill.err"
ok "$(python3 -I "$T/dec.py" "$T/spill.bin" counts | grep -E 'big' | tr '\n' ' ')" \
   "RELATION public.big d id:23/-1* a:23/-1 pad:25/-1 INSERT big x200000 RELATION public.big d id:23/-1* a:20/-1 pad:25/-1 INSERT big x1 " \
   "a transaction whose rows went to a file sends them all, in the shape before the type change and after it"

# The change feed: a row written before a rewrite of its table in the same transaction.
"$PSQL" -XAtq "$(dsn "$P1")" -c "CREATE TABLE f (id int PRIMARY KEY, a int)" >/dev/null 2>&1
got=$(python3 -I - "$W1" "$KEY" "$PSQL" "$(dsn "$P1")" <<'PY'
import json, socket, subprocess, sys, time
web, key, psql, dsn = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
s = socket.create_connection(('127.0.0.1', web)); s.settimeout(0.2)
s.sendall(('GET /_changes?db=postgres HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n' % key).encode())
buf = b''
def pump(secs, want):
    global buf
    end = time.time() + secs
    while time.time() < end and buf.count(b'\nevent: ') + buf.startswith(b'event: ') < want:
        try:
            d = s.recv(65536)
            if not d: break
            buf += d
        except socket.timeout:
            pass
pump(0.5, 0)
subprocess.run([psql, '-XAtq', dsn, '-c',
                'BEGIN; INSERT INTO f VALUES (1, 10); ALTER TABLE f ALTER COLUMN a TYPE bigint; '
                'INSERT INTO f VALUES (2, 6000000000); COMMIT'], capture_output=True)
pump(5, 2)
out = []
for block in buf.split(b'\r\n\r\n', 1)[-1].split(b'\n\n'):
    ev = dict(l.partition(': ')[::2] for l in block.decode(errors='replace').split('\n') if l and not l.startswith(':'))
    if 'event' in ev and ev.get('data'):
        d = json.loads(ev['data']); out.append('%s %s %s' % (ev['event'], d.get('table'), json.dumps(d.get('after'), sort_keys=True)))
print(' | '.join(out))
PY
)
ok "$got" 'c f {"a": 10, "id": 1} | c f {"a": 6000000000, "id": 2}' \
   "the change feed sends the row written before the table's rewrite in its transaction"

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
