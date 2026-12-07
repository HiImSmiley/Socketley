#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# PREPARE TRANSACTION, COMMIT PREPARED and ROLLBACK PREPARED (plan sqldb_P61 P3) as Postgres 19 answers them: one
# session's statements and their answers, word for word what Postgres 19.0 gave to the same script; then the locks a
# prepared transaction holds against other sessions, its owner, and a restart of the runtime between PREPARE and
# COMMIT PREPARED.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * PREPARE refused, or committing at once, or leaving the session inside its block
#   * the refusals and their order: no block, an aborted one, a gid in use, too long, no slot left, temporary
#     objects, LISTEN, a cursor WITH HOLD, a deferred constraint failing at PREPARE; COMMIT PREPARED in a block
#   * SET LOCAL kept past PREPARE, a savepoint's undone rows coming back, DDL seen before COMMIT PREPARED, a
#     dropped table gone after ROLLBACK PREPARED, the rows of a table loaded whole (a load's pages) lost
#   * the locks given up at PREPARE: another session's UPDATE, FOR SHARE or INSERT of the same key not waiting
#   * COMMIT PREPARED by a role that did not prepare it
#   * a restart losing the prepared transaction, its locks or its changes, or applying them without COMMIT PREPARED
#   * --max-prepared-transactions not reaching max_prepared_transactions, or PREPARE allowed without it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_twophase
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2393))
P0=$((SL_PORT_BASE + 2394))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: PREPARE TRANSACTION ==="
sql_users "$T/users" postgres postgres --admin && sql_users "$T/users" bob bob-pw && sql_users "$T/users" amy amy-pw ||
    { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --max-prepared-transactions 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql off -p "$P0" --users "$T/users" --dir "$T/off" -s >/dev/null 2>&1 ||
    { echo "  FAIL: the second runtime did not start"; exit 1; }
sql_ready "$P" && sql_ready "$P0" || { echo "  FAIL: the runtimes do not answer"; exit 1; }

export PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# as <user> <database> <sql...>: each statement in one session, the answers and the first line of each error.
as() { local u=$1 d=$2 pw; shift 2
       case $u in postgres) pw=postgres;; bob) pw=bob-pw;; amy) pw=amy-pw;; esac
       local a=(); for s in "$@"; do a+=(-c "$s"); done
       PGPASSWORD=$pw timeout 30 "$PSQL" -XAt "host=127.0.0.1 port=${PORT:-$P} user=$u dbname=$d" "${a[@]}" 2>&1 |
           grep -v '^\(HINT\|CONTEXT\|DETAIL\|LINE\|while\| *\^\)' | sed 's/^psql:[^:]*:[0-9]*: //' | tr '\n' ' ' | sed 's/ *$//'; }

as postgres postgres "CREATE DATABASE o3" "CREATE DATABASE o1" "CREATE DATABASE o2" >/dev/null

# ── one session, the transcript against Postgres 19.0's ──────────────────────
cat > "$T/a.sql" <<'SQL'
CREATE TABLE t (id int PRIMARY KEY, v text);
INSERT INTO t VALUES (1,'a'),(2,'b');
PREPARE TRANSACTION 'x0';
BEGIN;
UPDATE t SET v='c' WHERE id=1;
PREPARE TRANSACTION 'g1';
SELECT * FROM t ORDER BY id;
SELECT gid, owner, database, prepared IS NOT NULL AS p FROM pg_prepared_xacts;
BEGIN;
INSERT INTO t VALUES (3,'d');
PREPARE TRANSACTION 'g1';
SELECT * FROM t ORDER BY id;
BEGIN;
COMMIT PREPARED 'g1';
ROLLBACK;
COMMIT PREPARED 'nope';
ROLLBACK PREPARED 'nope';
COMMIT PREPARED 'g1';
SELECT * FROM t ORDER BY id;
COMMIT PREPARED 'g1';
BEGIN;
SELECT 1/0;
PREPARE TRANSACTION 'g2';
SELECT count(*) FROM pg_prepared_xacts;
BEGIN;
CREATE TEMP TABLE tt (a int);
PREPARE TRANSACTION 'g3';
BEGIN;
INSERT INTO t VALUES (4,'e');
PREPARE TRANSACTION 'g4';
ROLLBACK PREPARED 'g4';
SELECT * FROM t ORDER BY id;
BEGIN;
INSERT INTO t VALUES (5,'x');
PREPARE TRANSACTION 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
SELECT count(*) FROM pg_prepared_xacts;
BEGIN;
PREPARE TRANSACTION 'empty';
SELECT gid FROM pg_prepared_xacts;
COMMIT PREPARED 'empty';
BEGIN;
INSERT INTO t VALUES (6,'y');
PREPARE TRANSACTION 'p1';
BEGIN;
INSERT INTO t VALUES (7,'y');
PREPARE TRANSACTION 'p2';
BEGIN;
INSERT INTO t VALUES (8,'y');
PREPARE TRANSACTION 'p3';
BEGIN;
INSERT INTO t VALUES (9,'y');
PREPARE TRANSACTION 'p4';
BEGIN;
INSERT INTO t VALUES (10,'y');
PREPARE TRANSACTION 'p5';
SELECT gid FROM pg_prepared_xacts ORDER BY gid;
ROLLBACK PREPARED 'p1';
ROLLBACK PREPARED 'p2';
ROLLBACK PREPARED 'p3';
ROLLBACK PREPARED 'p4';
BEGIN ISOLATION LEVEL SERIALIZABLE;
SELECT count(*) FROM t;
INSERT INTO t VALUES (11,'s');
PREPARE TRANSACTION 's1';
COMMIT PREPARED 's1';
BEGIN;
SELECT pg_advisory_lock(1);
PREPARE TRANSACTION 'adv';
SELECT pg_advisory_unlock_all();
ROLLBACK PREPARED 'adv';
BEGIN;
SELECT pg_advisory_xact_lock(2);
INSERT INTO t VALUES (12,'z');
PREPARE TRANSACTION 'advx';
COMMIT PREPARED 'advx';
SET max_prepared_transactions = 3;
SHOW max_prepared_transactions;
BEGIN;
LISTEN foo;
PREPARE TRANSACTION 'l';
BEGIN;
DECLARE c CURSOR WITH HOLD FOR SELECT 1;
PREPARE TRANSACTION 'c';
CLOSE c;
BEGIN;
SET LOCAL work_mem='5MB';
SET statement_timeout='7s';
INSERT INTO t VALUES (13,'q');
PREPARE TRANSACTION 'set';
SHOW work_mem;
SHOW statement_timeout;
RESET statement_timeout;
COMMIT PREPARED 'set';
BEGIN;
SAVEPOINT a;
INSERT INTO t VALUES (14,'q');
RELEASE a;
SAVEPOINT b;
INSERT INTO t VALUES (15,'q');
ROLLBACK TO b;
PREPARE TRANSACTION 'sp';
COMMIT PREPARED 'sp';
SELECT * FROM t ORDER BY id;
BEGIN;
CREATE TABLE n (a int);
INSERT INTO n VALUES (1);
PREPARE TRANSACTION 'ddl';
SELECT count(*) FROM pg_class WHERE relname = 'n';
COMMIT PREPARED 'ddl';
SELECT * FROM n;
BEGIN;
DROP TABLE n;
PREPARE TRANSACTION 'ddl2';
ROLLBACK PREPARED 'ddl2';
SELECT * FROM n;
INSERT INTO n VALUES (2);
SELECT * FROM n ORDER BY a;
BEGIN;
INSERT INTO n SELECT g FROM generate_series(100, 5099) g;
PREPARE TRANSACTION 'big';
SELECT count(*) FROM n;
COMMIT PREPARED 'big';
SELECT count(*), sum(a) FROM n;
BEGIN;
CREATE TABLE b2 (a int PRIMARY KEY, b text);
INSERT INTO b2 SELECT g, 'r' || g FROM generate_series(1, 6000) g;
CREATE INDEX ON b2 (b);
PREPARE TRANSACTION 'load';
SELECT count(*) FROM pg_class WHERE relname = 'b2';
COMMIT PREPARED 'load';
SELECT count(*), sum(a), max(b) FROM b2;
SELECT a FROM b2 WHERE b = 'r4242';
BEGIN;
SET CONSTRAINTS ALL DEFERRED;
CREATE TABLE d (id int PRIMARY KEY, p int REFERENCES d(id) DEFERRABLE INITIALLY DEFERRED);
INSERT INTO d VALUES (1, 2);
PREPARE TRANSACTION 'def';
SELECT count(*) FROM pg_prepared_xacts;
SQL
cat > "$T/a.want" <<'WANT_A'
CREATE TABLE t (id int PRIMARY KEY, v text);
CREATE TABLE
INSERT INTO t VALUES (1,'a'),(2,'b');
INSERT 0 2
PREPARE TRANSACTION 'x0';
WARNING:  there is no transaction in progress
ROLLBACK
BEGIN;
BEGIN
UPDATE t SET v='c' WHERE id=1;
UPDATE 1
PREPARE TRANSACTION 'g1';
PREPARE TRANSACTION
SELECT * FROM t ORDER BY id;
 id | v 
----+---
  1 | a
  2 | b
(2 rows)

SELECT gid, owner, database, prepared IS NOT NULL AS p FROM pg_prepared_xacts;
 gid |  owner   | database | p 
-----+----------+----------+---
 g1  | postgres | o3       | t
(1 row)

BEGIN;
BEGIN
INSERT INTO t VALUES (3,'d');
INSERT 0 1
PREPARE TRANSACTION 'g1';
ERROR:  transaction identifier "g1" is already in use
SELECT * FROM t ORDER BY id;
 id | v 
----+---
  1 | a
  2 | b
(2 rows)

BEGIN;
BEGIN
COMMIT PREPARED 'g1';
ERROR:  COMMIT PREPARED cannot run inside a transaction block
ROLLBACK;
ROLLBACK
COMMIT PREPARED 'nope';
ERROR:  prepared transaction with identifier "nope" does not exist
ROLLBACK PREPARED 'nope';
ERROR:  prepared transaction with identifier "nope" does not exist
COMMIT PREPARED 'g1';
COMMIT PREPARED
SELECT * FROM t ORDER BY id;
 id | v 
----+---
  1 | c
  2 | b
(2 rows)

COMMIT PREPARED 'g1';
ERROR:  prepared transaction with identifier "g1" does not exist
BEGIN;
BEGIN
SELECT 1/0;
ERROR:  division by zero
PREPARE TRANSACTION 'g2';
ROLLBACK
SELECT count(*) FROM pg_prepared_xacts;
 count 
-------
     0
(1 row)

BEGIN;
BEGIN
CREATE TEMP TABLE tt (a int);
CREATE TABLE
PREPARE TRANSACTION 'g3';
ERROR:  cannot PREPARE a transaction that has operated on temporary objects
BEGIN;
BEGIN
INSERT INTO t VALUES (4,'e');
INSERT 0 1
PREPARE TRANSACTION 'g4';
PREPARE TRANSACTION
ROLLBACK PREPARED 'g4';
ROLLBACK PREPARED
SELECT * FROM t ORDER BY id;
 id | v 
----+---
  1 | c
  2 | b
(2 rows)

BEGIN;
BEGIN
INSERT INTO t VALUES (5,'x');
INSERT 0 1
PREPARE TRANSACTION 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
ERROR:  transaction identifier "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" is too long
SELECT count(*) FROM pg_prepared_xacts;
 count 
-------
     0
(1 row)

BEGIN;
BEGIN
PREPARE TRANSACTION 'empty';
PREPARE TRANSACTION
SELECT gid FROM pg_prepared_xacts;
  gid  
-------
 empty
(1 row)

COMMIT PREPARED 'empty';
COMMIT PREPARED
BEGIN;
BEGIN
INSERT INTO t VALUES (6,'y');
INSERT 0 1
PREPARE TRANSACTION 'p1';
PREPARE TRANSACTION
BEGIN;
BEGIN
INSERT INTO t VALUES (7,'y');
INSERT 0 1
PREPARE TRANSACTION 'p2';
PREPARE TRANSACTION
BEGIN;
BEGIN
INSERT INTO t VALUES (8,'y');
INSERT 0 1
PREPARE TRANSACTION 'p3';
PREPARE TRANSACTION
BEGIN;
BEGIN
INSERT INTO t VALUES (9,'y');
INSERT 0 1
PREPARE TRANSACTION 'p4';
PREPARE TRANSACTION
BEGIN;
BEGIN
INSERT INTO t VALUES (10,'y');
INSERT 0 1
PREPARE TRANSACTION 'p5';
ERROR:  maximum number of prepared transactions reached
HINT:  Increase "max_prepared_transactions" (currently 4).
SELECT gid FROM pg_prepared_xacts ORDER BY gid;
 gid 
-----
 p1
 p2
 p3
 p4
(4 rows)

ROLLBACK PREPARED 'p1';
ROLLBACK PREPARED
ROLLBACK PREPARED 'p2';
ROLLBACK PREPARED
ROLLBACK PREPARED 'p3';
ROLLBACK PREPARED
ROLLBACK PREPARED 'p4';
ROLLBACK PREPARED
BEGIN ISOLATION LEVEL SERIALIZABLE;
BEGIN
SELECT count(*) FROM t;
 count 
-------
     2
(1 row)

INSERT INTO t VALUES (11,'s');
INSERT 0 1
PREPARE TRANSACTION 's1';
PREPARE TRANSACTION
COMMIT PREPARED 's1';
COMMIT PREPARED
BEGIN;
BEGIN
SELECT pg_advisory_lock(1);
 pg_advisory_lock 
------------------
 
(1 row)

PREPARE TRANSACTION 'adv';
PREPARE TRANSACTION
SELECT pg_advisory_unlock_all();
 pg_advisory_unlock_all 
------------------------
 
(1 row)

ROLLBACK PREPARED 'adv';
ROLLBACK PREPARED
BEGIN;
BEGIN
SELECT pg_advisory_xact_lock(2);
 pg_advisory_xact_lock 
-----------------------
 
(1 row)

INSERT INTO t VALUES (12,'z');
INSERT 0 1
PREPARE TRANSACTION 'advx';
PREPARE TRANSACTION
COMMIT PREPARED 'advx';
COMMIT PREPARED
SET max_prepared_transactions = 3;
ERROR:  parameter "max_prepared_transactions" cannot be changed without restarting the server
SHOW max_prepared_transactions;
 max_prepared_transactions 
---------------------------
 4
(1 row)

BEGIN;
BEGIN
LISTEN foo;
LISTEN
PREPARE TRANSACTION 'l';
ERROR:  cannot PREPARE a transaction that has executed LISTEN, UNLISTEN, or NOTIFY
BEGIN;
BEGIN
DECLARE c CURSOR WITH HOLD FOR SELECT 1;
DECLARE CURSOR
PREPARE TRANSACTION 'c';
ERROR:  cannot PREPARE a transaction that has created a cursor WITH HOLD
CLOSE c;
ERROR:  cursor "c" does not exist
BEGIN;
BEGIN
SET LOCAL work_mem='5MB';
SET
SET statement_timeout='7s';
SET
INSERT INTO t VALUES (13,'q');
INSERT 0 1
PREPARE TRANSACTION 'set';
PREPARE TRANSACTION
SHOW work_mem;
 work_mem 
----------
 4MB
(1 row)

SHOW statement_timeout;
 statement_timeout 
-------------------
 7s
(1 row)

RESET statement_timeout;
RESET
COMMIT PREPARED 'set';
COMMIT PREPARED
BEGIN;
BEGIN
SAVEPOINT a;
SAVEPOINT
INSERT INTO t VALUES (14,'q');
INSERT 0 1
RELEASE a;
RELEASE
SAVEPOINT b;
SAVEPOINT
INSERT INTO t VALUES (15,'q');
INSERT 0 1
ROLLBACK TO b;
ROLLBACK
PREPARE TRANSACTION 'sp';
PREPARE TRANSACTION
COMMIT PREPARED 'sp';
COMMIT PREPARED
SELECT * FROM t ORDER BY id;
 id | v 
----+---
  1 | c
  2 | b
 11 | s
 12 | z
 13 | q
 14 | q
(6 rows)

BEGIN;
BEGIN
CREATE TABLE n (a int);
CREATE TABLE
INSERT INTO n VALUES (1);
INSERT 0 1
PREPARE TRANSACTION 'ddl';
PREPARE TRANSACTION
SELECT count(*) FROM pg_class WHERE relname = 'n';
 count 
-------
     0
(1 row)

COMMIT PREPARED 'ddl';
COMMIT PREPARED
SELECT * FROM n;
 a 
---
 1
(1 row)

BEGIN;
BEGIN
DROP TABLE n;
DROP TABLE
PREPARE TRANSACTION 'ddl2';
PREPARE TRANSACTION
ROLLBACK PREPARED 'ddl2';
ROLLBACK PREPARED
SELECT * FROM n;
 a 
---
 1
(1 row)

INSERT INTO n VALUES (2);
INSERT 0 1
SELECT * FROM n ORDER BY a;
 a 
---
 1
 2
(2 rows)

BEGIN;
BEGIN
INSERT INTO n SELECT g FROM generate_series(100, 5099) g;
INSERT 0 5000
PREPARE TRANSACTION 'big';
PREPARE TRANSACTION
SELECT count(*) FROM n;
 count 
-------
     2
(1 row)

COMMIT PREPARED 'big';
COMMIT PREPARED
SELECT count(*), sum(a) FROM n;
 count |   sum    
-------+----------
  5002 | 12997503
(1 row)

BEGIN;
BEGIN
CREATE TABLE b2 (a int PRIMARY KEY, b text);
CREATE TABLE
INSERT INTO b2 SELECT g, 'r' || g FROM generate_series(1, 6000) g;
INSERT 0 6000
CREATE INDEX ON b2 (b);
CREATE INDEX
PREPARE TRANSACTION 'load';
PREPARE TRANSACTION
SELECT count(*) FROM pg_class WHERE relname = 'b2';
 count 
-------
     0
(1 row)

COMMIT PREPARED 'load';
COMMIT PREPARED
SELECT count(*), sum(a), max(b) FROM b2;
 count |   sum    | max  
-------+----------+------
  6000 | 18003000 | r999
(1 row)

SELECT a FROM b2 WHERE b = 'r4242';
  a   
------
 4242
(1 row)

BEGIN;
BEGIN
SET CONSTRAINTS ALL DEFERRED;
SET CONSTRAINTS
CREATE TABLE d (id int PRIMARY KEY, p int REFERENCES d(id) DEFERRABLE INITIALLY DEFERRED);
CREATE TABLE
INSERT INTO d VALUES (1, 2);
INSERT 0 1
PREPARE TRANSACTION 'def';
ERROR:  insert or update on table "d" violates foreign key constraint "d_p_fkey"
DETAIL:  Key (p)=(2) is not present in table "d".
SELECT count(*) FROM pg_prepared_xacts;
 count 
-------
     0
(1 row)

WANT_A
PGPASSWORD=postgres timeout 120 "$PSQL" -X -e "host=127.0.0.1 port=$P user=postgres dbname=o3" -f "$T/a.sql" 2>&1 |
    sed 's/^psql:[^:]*:[0-9]*: //' > "$T/a.got"
if diff "$T/a.want" "$T/a.got" > "$T/a.diff"; then ok same same "one session's PREPARE, COMMIT and ROLLBACK PREPARED, answered as Postgres 19"
else ok "$(head -c 1500 "$T/a.diff")" "" "one session's PREPARE, COMMIT and ROLLBACK PREPARED, answered as Postgres 19"; fi

# ── other sessions against a prepared transaction ────────────────────────────
as postgres o1 "CREATE TABLE t (id int PRIMARY KEY, v text)" "INSERT INTO t VALUES (1,'a'),(2,'b')" \
    "GRANT ALL ON t TO bob, amy" >/dev/null
ok "$(as bob o1 "BEGIN" "UPDATE t SET v='bob' WHERE id=2" "PREPARE TRANSACTION 'b1'")" "BEGIN UPDATE 1 PREPARE TRANSACTION" \
    "bob prepares an UPDATE"
ok "$(as amy o1 "COMMIT PREPARED 'b1'")" "ERROR:  permission denied to finish prepared transaction" \
    "another role may not finish it"
ok "$(as amy o1 "SET lock_timeout='200ms'" "UPDATE t SET v='amy' WHERE id=2")" \
    "SET ERROR:  canceling statement due to lock timeout" "its row stays locked against an UPDATE"
ok "$(as amy o1 "SET lock_timeout='200ms'" "SELECT v FROM t WHERE id=2 FOR SHARE")" \
    "SET ERROR:  canceling statement due to lock timeout" "and against FOR SHARE"
ok "$(as amy o1 "SELECT v FROM t WHERE id=2" "SELECT gid, owner, database FROM pg_prepared_xacts")" "b b1|bob|o1" \
    "a reader sees the row as it was, and pg_prepared_xacts names the gid, its role and database"
ok "$(as bob o1 "COMMIT PREPARED 'b1'" "SELECT v FROM t WHERE id=2")" "COMMIT PREPARED bob" "bob commits it"
ok "$(as postgres o1 "BEGIN" "INSERT INTO t VALUES (3,'p')" "PREPARE TRANSACTION 'k1'")" \
    "BEGIN INSERT 0 1 PREPARE TRANSACTION" "a prepared INSERT"
ok "$(as amy o1 "SET lock_timeout='200ms'" "INSERT INTO t VALUES (3,'dup')")" \
    "SET ERROR:  canceling statement due to lock timeout" "holds its key against another INSERT of it"
ok "$(as postgres o1 "ROLLBACK PREPARED 'k1'")" "ROLLBACK PREPARED" "the superuser rolls back what it prepared"
ok "$(as amy o1 "INSERT INTO t VALUES (3,'amy')" "SELECT v FROM t WHERE id=3")" "INSERT 0 1 amy" "and the key is free again"

# ── a restart between PREPARE and COMMIT PREPARED ────────────────────────────
ok "$(as postgres o2 "CREATE TABLE r (id int PRIMARY KEY, v int)" "INSERT INTO r SELECT g, g FROM generate_series(1, 100) g" \
    "GRANT ALL ON r TO amy" "BEGIN" "UPDATE r SET v = v + 1000 WHERE id <= 10" "PREPARE TRANSACTION 'r1'" \
    "BEGIN" "CREATE TABLE r2 (a int)" "INSERT INTO r2 VALUES (7)" "DELETE FROM r WHERE id = 50" "PREPARE TRANSACTION 'r2'" \
    "BEGIN" "INSERT INTO r VALUES (200, 200)" "PREPARE TRANSACTION 'r3'")" \
    "CREATE TABLE INSERT 0 100 GRANT BEGIN UPDATE 10 PREPARE TRANSACTION BEGIN CREATE TABLE INSERT 0 1 DELETE 1 PREPARE TRANSACTION BEGIN INSERT 0 1 PREPARE TRANSACTION" \
    "three transactions prepared before the restart"
WPID=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
ok "$([ -n "$WPID" ] && kill -9 "$WPID" && echo killed)" killed "the runtime's worker killed with its transactions prepared"
"$BIN" stop db >/dev/null 2>&1
"$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  (the runtime does not answer after the restart)"
for _ in $(seq 1 50); do as postgres o2 "SELECT 1" | grep -qx 1 && break; sleep 0.2; done
ok "$(as postgres o2 "SELECT gid, owner FROM pg_prepared_xacts ORDER BY gid")" "r1|postgres r2|postgres r3|postgres" \
    "kill -9: the prepared transactions are there after the restart"
ok "$(as postgres o2 "SELECT sum(v), count(*) FROM r" "SELECT count(*) FROM pg_class WHERE relname = 'r2'")" "5050|100 0" \
    "none of their changes is applied"
ok "$(as amy o2 "SET lock_timeout='200ms'" "UPDATE r SET v = 0 WHERE id = 5")" \
    "SET ERROR:  canceling statement due to lock timeout" "their row locks are held again"
ok "$(as amy o2 "SET lock_timeout='200ms'" "INSERT INTO r VALUES (200, 1)")" \
    "SET ERROR:  canceling statement due to lock timeout" "and the key of a prepared INSERT"
ok "$(as postgres o2 "COMMIT PREPARED 'r1'" "COMMIT PREPARED 'r2'" "ROLLBACK PREPARED 'r3'" "SELECT sum(v), count(*) FROM r" \
    "SELECT * FROM r2" "SELECT count(*) FROM pg_prepared_xacts")" \
    "COMMIT PREPARED COMMIT PREPARED ROLLBACK PREPARED 15000|99 7 0" "COMMIT and ROLLBACK PREPARED after the restart"
ok "$(as amy o2 "UPDATE r SET v = 0 WHERE id = 5" "INSERT INTO r VALUES (200, 1)")" "UPDATE 1 INSERT 0 1" \
    "the locks are gone with them"
"$BIN" stop db >/dev/null 2>&1
"$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  (the runtime does not answer after the second restart)"
for _ in $(seq 1 50); do as postgres o2 "SELECT 1" | grep -qx 1 && break; sleep 0.2; done
ok "$(as postgres o2 "SELECT count(*) FROM pg_prepared_xacts" "SELECT sum(v), count(*) FROM r" "SHOW max_prepared_transactions")" \
    "0 13996|100 4" "a finished one stays finished across a restart, and the flag is kept"

# ── without --max-prepared-transactions, as Postgres' default 0 ─────────────
ok "$(PORT=$P0 as postgres postgres "BEGIN" "PREPARE TRANSACTION 'x'" "SHOW max_prepared_transactions")" \
    "BEGIN ERROR:  prepared transactions are disabled 0" "PREPARE TRANSACTION refused while max_prepared_transactions is 0"

echo
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" = 0 ]
