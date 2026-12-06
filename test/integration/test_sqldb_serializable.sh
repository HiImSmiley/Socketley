#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# SERIALIZABLE (plan sqldb_P61 P3) as Postgres runs it, serializable snapshot isolation: two or three sessions
# interleave the classic anomalies and each answer -- which statement fails with 40001, its reason code, what is left
# -- is what Postgres 18.7 gave to the same steps.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * SERIALIZABLE refused, or run as REPEATABLE READ (write skew, phantoms and the read-only anomaly commit)
#   * a conflict missed for a key read and then written, or for a range read and then inserted into
#   * a conflict where none is (inserts outside the ranges read, the writes without the read-only reader)
#   * the cancel falling on another transaction or at another step than Postgres' (write vs commit attempt)
#   * default_transaction_isolation, SET TRANSACTION and READ ONLY not reaching the level
#   * READ ONLY DEFERRABLE not waiting for the writers beside it, reading another snapshot than the one it took, not
#     taking it again when a writer made it unsafe, or a wait a cancel does not end
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_serializable
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2390))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'exec 7>&- 8>&- 9>&- 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: SERIALIZABLE ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
CONN="host=127.0.0.1 port=$P user=postgres dbname=postgres"
# Three sessions held open by pipes; each step waits for its own marker in the session's output.
open_s() { rm -f "$T/$1.in"; mkfifo "$T/$1.in"
           timeout 300 "$PSQL" -XAtq -v VERBOSITY=default "$CONN" < "$T/$1.in" > "$T/$1.out" 2>&1 &
           eval "exec $2> \"$T/$1.in\""; }
# q <session> <sql>: the statement in that session, and what it answered (errors with their detail and hint).
q() { local who=$1 fd; shift
      case $who in a) fd=7;; b) fd=8;; c) fd=9;; esac
      local n; n=$(( $(grep -c '^@@' "$T/$who.out") + 1 )); local off; off=$(stat -c %s "$T/$who.out")
      printf '%s\n\\echo @@%s\n' "$*" "$n" >&"$fd"
      for _ in $(seq 1 200); do grep -q "^@@$n\$" "$T/$who.out" && break; sleep 0.05; done
      tail -c +$((off+1)) "$T/$who.out" | grep -v '^@@' | sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ *$//'; }
# qs <session> <sql>: sends it without waiting; qw <session>: waits for what the last qs answered.
qs() { local who=$1 fd; shift
       case $who in a) fd=7;; b) fd=8;; c) fd=9;; esac
       eval "OFF_$who=\$(stat -c %s \"\$T/\$who.out\")"
       printf '%s\n\\echo @@%s\n' "$*" "$(( $(grep -c '^@@' "$T/$who.out") + 1 ))" >&"$fd"; }
qw() { local who=$1 off; eval "off=\$OFF_$who"; local n; n=$(grep -c '^@@' "$T/$who.out")
       for _ in $(seq 1 200); do [ "$(tail -c +$((off+1)) "$T/$who.out" | grep -c '^@@')" -ge 1 ] && break; sleep 0.05; done
       tail -c +$((off+1)) "$T/$who.out" | grep -v '^@@' | sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ *$//'; }
# Whether the last qs of a session is still unanswered after half a second.
waits() { sleep 0.5; local off; eval "off=\$OFF_$1"; [ "$(tail -c +$((off+1)) "$T/$1.out" | grep -c '^@@')" = 0 ] && echo waits || echo answered; }
open_s a 7; open_s b 8; open_s c 9
s() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=terse "$CONN" 2>&1 | sed 's/^psql:<stdin>:[0-9]*: //' | tr '\n' ' ' | sed 's/ $//'; }
F='ERROR:  could not serialize access due to read/write dependencies among transactions'
H='HINT:  The transaction might succeed if retried.'

s <<'SQL' >/dev/null
CREATE TABLE doctors (name text PRIMARY KEY, on_call bool);
INSERT INTO doctors VALUES ('alice', true), ('bob', true);
SQL

# 1 write skew: two doctors each see two on call and each goes off call.
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q a 'SHOW transaction_isolation;')"
r="$r / $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r / $(q a 'SELECT count(*) FROM doctors WHERE on_call;') / $(q b 'SELECT count(*) FROM doctors WHERE on_call;')"
r="$r / $(q a "UPDATE doctors SET on_call = false WHERE name = 'alice';")"
r="$r / $(q b "UPDATE doctors SET on_call = false WHERE name = 'bob';")"
r="$r / $(q a 'COMMIT;') / $(q b 'COMMIT;')"
ok "$r" " serializable /  / 2 / 2 /  /  /  / $F DETAIL:  Reason code: Canceled on identification as a pivot, during commit attempt. $H" "write skew: the second to commit fails with 40001"
ok "$(s <<<'SELECT string_agg(name || on_call, $$,$$ ORDER BY name) FROM doctors')" "alicefalse,bobtrue" "write skew: one doctor stays on call"

# 2 the same under REPEATABLE READ commits both: the anomaly SERIALIZABLE prevents.
s <<<"UPDATE doctors SET on_call = true" >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL REPEATABLE READ;') $(q b 'BEGIN ISOLATION LEVEL REPEATABLE READ;')"
r="$r / $(q a 'SELECT count(*) FROM doctors WHERE on_call;') / $(q b 'SELECT count(*) FROM doctors WHERE on_call;')"
r="$r / $(q a "UPDATE doctors SET on_call = false WHERE name = 'alice';") / $(q b "UPDATE doctors SET on_call = false WHERE name = 'bob';")"
r="$r / $(q a 'COMMIT;') / $(q b 'COMMIT;')"
ok "$r / $(s <<<'SELECT count(*) FROM doctors WHERE on_call')" "  / 2 / 2 /  /  /  /  / 0" "write skew under REPEATABLE READ: both commit, none on call"

# 3 the conflict found at a write: the reader of what is written has committed a write the writer read.
s <<'SQL' >/dev/null
UPDATE doctors SET on_call = true;
CREATE TABLE t1 (k int PRIMARY KEY, v int); CREATE TABLE t2 (k int PRIMARY KEY, v int);
INSERT INTO t1 VALUES (1, 0); INSERT INTO t2 VALUES (1, 0);
SQL
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r / $(q a 'SELECT v FROM t1 WHERE k = 1;') / $(q b 'SELECT v FROM t2 WHERE k = 1;')"
r="$r / $(q b 'UPDATE t1 SET v = 1 WHERE k = 1;') / $(q b 'COMMIT;')"
r="$r / $(q a 'UPDATE t2 SET v = 2 WHERE k = 1;') / $(q a 'COMMIT;')"
ok "$r" "  / 0 / 0 /  /  / $F DETAIL:  Reason code: Canceled on identification as a pivot, during write. $H / " "a write after the other committed: 40001 at the write"

# 4 a phantom: each reads a range the other inserts into.
s <<<'DELETE FROM t1; DELETE FROM t2' >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r / $(q a 'SELECT count(*) FROM t1 WHERE k BETWEEN 1 AND 10;') / $(q b 'SELECT count(*) FROM t2 WHERE k BETWEEN 1 AND 10;')"
r="$r / $(q a 'INSERT INTO t2 VALUES (5, 5);') / $(q b 'INSERT INTO t1 VALUES (5, 5);')"
r="$r / $(q a 'COMMIT;') / $(q b 'COMMIT;')"
ok "$r" "  / 0 / 0 /  /  /  / $F DETAIL:  Reason code: Canceled on identification as a pivot, during commit attempt. $H" "phantoms: an insert into a range the other read"
ok "$(s <<<'SELECT (SELECT count(*) FROM t1), (SELECT count(*) FROM t2)')" "0|1" "phantoms: only the first insert is there"

# 5 inserts far outside the ranges read (on another index page for Postgres): no conflict, both commit.
s <<<'DELETE FROM t1; DELETE FROM t2; INSERT INTO t1 SELECT g, 0 FROM generate_series(20, 4000) g;
INSERT INTO t2 SELECT g, 0 FROM generate_series(20, 4000) g; ANALYZE t1; ANALYZE t2' >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r / $(q a 'SELECT count(*) FROM t1 WHERE k BETWEEN 1 AND 10;') / $(q b 'SELECT count(*) FROM t2 WHERE k BETWEEN 1 AND 10;')"
r="$r / $(q a 'INSERT INTO t2 VALUES (5000, 5);') / $(q b 'INSERT INTO t1 VALUES (5000, 5);')"
r="$r / $(q a 'COMMIT;') / $(q b 'COMMIT;')"
ok "$r" "  / 0 / 0 /  /  /  / " "inserts outside the ranges read commit"

# 6 the read-only anomaly (Fekete et al.): a reader sees a state no serial order gives.
s <<'SQL' >/dev/null
CREATE TABLE acct (id text PRIMARY KEY, balance int);
INSERT INTO acct VALUES ('X', 0), ('Y', 0);
SQL
r="$(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b "SELECT balance FROM acct WHERE id = 'X';") $(q b "SELECT balance FROM acct WHERE id = 'Y';")"
r="$r / $(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q a "SELECT balance FROM acct WHERE id = 'Y';")"
r="$r $(q a "UPDATE acct SET balance = 20 WHERE id = 'Y';") $(q a 'COMMIT;')"
r="$r / $(q c 'BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY;') $(q c "SELECT string_agg(id || balance, ',' ORDER BY id) FROM acct;")"
r="$r / $(q b "UPDATE acct SET balance = -11 WHERE id = 'X';") / $(q b 'COMMIT;') / $(q c 'COMMIT;')"
ok "$r" " 0 0 /  0   /  X0,Y20 / $F DETAIL:  Reason code: Canceled on identification as a pivot, during write. $H /  / " "the read-only anomaly: the writer that makes it fails"

# 7 the same without the reader: the writer commits.
s <<<"UPDATE acct SET balance = 0" >/dev/null
r="$(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b "SELECT balance FROM acct WHERE id = 'X';") $(q b "SELECT balance FROM acct WHERE id = 'Y';")"
r="$r / $(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q a "SELECT balance FROM acct WHERE id = 'Y';")"
r="$r $(q a "UPDATE acct SET balance = 20 WHERE id = 'Y';") $(q a 'COMMIT;')"
r="$r / $(q b "UPDATE acct SET balance = -11 WHERE id = 'X';") / $(q b 'COMMIT;')"
ok "$r" " 0 0 /  0   /  / " "without the read-only reader the same writes commit"

# 8 a pivot found at commit: T1 reads what T2 writes, T2 reads what T3 writes; T3 commits first, then T2's commit fails.
s <<<"DELETE FROM t1; DELETE FROM t2; INSERT INTO t1 VALUES (1, 0); INSERT INTO t2 VALUES (1, 0)" >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q c 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r / $(q a 'SELECT v FROM t1 WHERE k = 1;') / $(q b 'UPDATE t1 SET v = 1 WHERE k = 1;')"
r="$r / $(q b 'SELECT v FROM t2 WHERE k = 1;') / $(q c 'UPDATE t2 SET v = 1 WHERE k = 1;')"
r="$r / $(q c 'COMMIT;') / $(q b 'COMMIT;') / $(q a 'COMMIT;')"
ok "$r" "   / 0 /  / 0 /  /  / $F DETAIL:  Reason code: Canceled on identification as a pivot, during commit attempt. $H / " "a pivot whose out-conflict committed first fails at its commit"

# 9 default_transaction_isolation, SET TRANSACTION, and a retry after 40001 succeeds.
r="$(q a "SET default_transaction_isolation = 'serializable';") $(q a 'BEGIN;') $(q a 'SHOW transaction_isolation;') $(q a 'COMMIT;')"
r="$r / $(q a 'BEGIN;') $(q a 'SET TRANSACTION ISOLATION LEVEL READ COMMITTED;') $(q a 'SHOW transaction_isolation;') $(q a 'COMMIT;')"
r="$r / $(q a 'START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY;') $(q a 'SHOW transaction_read_only;') $(q a 'COMMIT;')"
r="$r / $(q a "RESET default_transaction_isolation;") $(q a 'SHOW default_transaction_isolation;')"
ok "$r" "  serializable  /   read committed  /  on  /  read committed" "SERIALIZABLE by default, by SET TRANSACTION and with READ ONLY"

# 10 a failed transaction refuses further statements until it ends, and the retry goes through.
s <<<"UPDATE doctors SET on_call = true" >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;')"
r="$r $(q a 'SELECT count(*) FROM doctors WHERE on_call;') $(q b 'SELECT count(*) FROM doctors WHERE on_call;')"
r="$r $(q a "UPDATE doctors SET on_call = false WHERE name = 'alice';") $(q b "UPDATE doctors SET on_call = false WHERE name = 'bob';")"
r="$r $(q a 'COMMIT;') / $(q b 'COMMIT;')"
r="$r / $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'SELECT count(*) FROM doctors WHERE on_call;') $(q b 'COMMIT;')"
ok "$r" "  2 2    / $F DETAIL:  Reason code: Canceled on identification as a pivot, during commit attempt. $H /  1 " "after 40001 the retry sees the committed state"

# 11 READ ONLY DEFERRABLE waits for the writer beside it, then reads the snapshot it took before the wait.
s <<<"DELETE FROM t1; DELETE FROM t2; INSERT INTO t1 VALUES (1, 0); INSERT INTO t2 VALUES (1, 0)" >/dev/null
r="$(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'UPDATE t1 SET v = 1 WHERE k = 1;')"
r="$r / $(q c 'BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE;') $(q c 'SHOW transaction_deferrable;')"
qs c 'SELECT v FROM t1 WHERE k = 1;'
r="$r / $(waits c) / $(q b 'COMMIT;') / $(qw c) $(q c 'COMMIT;')"
ok "$r" "  /  on / waits /  / 0 " "READ ONLY DEFERRABLE waits for the writer, then reads its snapshot of before"

# 12 a writer that commits with a conflict out to one committed before the snapshot makes it unsafe: taken again.
s <<<"UPDATE t1 SET v = 0; UPDATE t2 SET v = 0" >/dev/null
r="$(q a 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q a 'SELECT v FROM t1 WHERE k = 1;')"
r="$r / $(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'UPDATE t1 SET v = 1 WHERE k = 1;') $(q b 'COMMIT;')"
r="$r / $(q a 'UPDATE t2 SET v = 2 WHERE k = 1;')"
r="$r / $(q c 'BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE;')"
qs c 'SELECT (SELECT v FROM t1 WHERE k = 1), (SELECT v FROM t2 WHERE k = 1);'
r="$r / $(waits c) / $(q a 'COMMIT;') / $(qw c) $(q c 'COMMIT;')"
ok "$r" " 0 /    /  /  / waits /  / 1|2 " "an unsafe snapshot is taken again after the writer's commit"

# 13 a wait for a safe snapshot is cancelled as a statement is.
r="$(q b 'BEGIN ISOLATION LEVEL SERIALIZABLE;') $(q b 'UPDATE t1 SET v = 5 WHERE k = 1;')"
pid=$(q c 'SELECT pg_backend_pid();')
r="$r / $(q c "SET default_transaction_isolation = 'serializable';") $(q c 'SET default_transaction_read_only = on;') $(q c 'SET default_transaction_deferrable = on;')"
qs c 'SELECT v FROM t1 WHERE k = 1;'
r="$r / $(waits c) / $(s <<<"SELECT pg_cancel_backend($pid)") / $(qw c) / $(q b 'ROLLBACK;')"
ok "$r" "  /    / waits / t / ERROR:  canceling statement due to user request / " "a wait for a safe snapshot ends with 57014 on a cancel"

exec 7>&- 8>&- 9>&-

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
