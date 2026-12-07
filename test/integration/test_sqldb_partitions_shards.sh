#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# Partitioned tables whose leaves lie on other shards (--shards, plan sqldb_P61 P3) against Postgres as the oracle: one
# script through psql to Postgres and to runtimes of 1, 4 and 8 shards, its echoed statements and answers compared line
# by line; then the money moved between accounts on different shards while readers sum it, and three nodes.
#
# What it catches:
#   * a leaf that stays on the database's shard, or two leaves of 8 that share one of 8 shards
#   * a row written to another shard than its leaf's, or read twice or not at all by a scan over several shards
#   * a filter, an aggregate, a join or an ORDER BY over leaves of other shards that answers other than Postgres
#   * a value that does not come back as written through a shard (NULL, a tab, a newline, a backslash, numeric, a date)
#   * an UPDATE of the key that leaves a row in its old leaf, on its old shard, or in both
#   * an ON CONFLICT on a leaf of another shard that misses the row in the way, updates it other than Postgres, or
#     keeps its change after ROLLBACK
#   * a unique violation in a leaf on another shard reported with another constraint, or not at all
#   * a transaction's rows on other shards kept after ROLLBACK, or after ROLLBACK TO a savepoint before them
#   * ALTER TABLE (ADD COLUMN with a default or generated, RENAME, DROP COLUMN), TRUNCATE and DROP that do not reach the leaves there
#   * a client cut off inside a transaction over several shards whose holds outlive it, so later commits wait and fail
#   * a sum read while transfers commit over several shards that sees one side of a transfer and not the other,
#     in READ COMMITTED and in REPEATABLE READ (each statement, each transaction, reads every shard at one point)
#   * a client's PREPARE TRANSACTION taken over partitions written on other shards
#   * a participant left prepared by a kill -9 that is never settled, settled against the decision, or keeps its locks
#   * a decision kept for ever once all its participants have settled
#   * on three nodes: a partitioned table whose leaves on other shards do not replicate, or are lost with the leader

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_partitions_shards
T="$SOCKETLEY_TMPD"
PB=$((SL_PORT_BASE + 1400))
PG_PID=""
trap 'pg_stop; daemon_stop' EXIT
red=0
ok() { echo "  PASS: $1"; }
bad() { echo "  FAIL: $1${2:+: $2}"; red=1; }

echo "=== Integration: partitioned tables over shards against Postgres ==="
pg_start $((SL_PORT_BASE + 1399)) || { echo "  SKIP: no Postgres to run as the oracle"; exit 0; }
pg_sql "ALTER SYSTEM SET timezone = 'UTC'" >/dev/null && pg_sql "SELECT pg_reload_conf()" >/dev/null
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
for n in 1 4 8; do
    "$BIN" create sql s$n -p $((PB + n)) --shards $n --bind 127.0.0.1 --users "$T/users" --dir "$T/s$n" \
        --fsync never -s >/dev/null 2>&1 || { echo "  FAIL: the runtime of $n shards did not start"; exit 1; }
done
for n in 1 4 8; do sql_ready $((PB + n)) || { echo "  FAIL: the runtime of $n shards does not answer"; exit 1; }; done

cat > "$T/script.sql" <<'SQL'
-- hash over 8 leaves, a key
CREATE TABLE h (id int PRIMARY KEY, g int NOT NULL, v text) PARTITION BY HASH (id);
CREATE TABLE h0 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 0);
CREATE TABLE h1 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 1);
CREATE TABLE h2 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 2);
CREATE TABLE h3 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 3);
CREATE TABLE h4 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 4);
CREATE TABLE h5 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 5);
CREATE TABLE h6 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 6);
CREATE TABLE h7 PARTITION OF h FOR VALUES WITH (MODULUS 8, REMAINDER 7);
INSERT INTO h SELECT g, g % 7, 'v' || g FROM generate_series(1, 3000) g;
SELECT count(*), sum(id), sum(g), min(v), max(v) FROM h;
SELECT tableoid::regclass, count(*), min(id), max(id) FROM h GROUP BY 1 ORDER BY 1;
SELECT g, count(*), sum(id) FROM h GROUP BY g ORDER BY g;
SELECT * FROM h WHERE id IN (1, 77, 2999) ORDER BY id;
SELECT * FROM h WHERE id BETWEEN 100 AND 110 ORDER BY id DESC;
SELECT id, v FROM h WHERE v LIKE 'v29%' ORDER BY id LIMIT 5;
SELECT count(*) FROM h WHERE g = 3 AND id > 1500;
-- range with a default, a composite key and numeric
CREATE TABLE r (id int, at date NOT NULL, amt numeric(10,2), note text, PRIMARY KEY (id, at)) PARTITION BY RANGE (at);
CREATE TABLE r1 PARTITION OF r FOR VALUES FROM ('2024-01-01') TO ('2024-02-01');
CREATE TABLE r2 PARTITION OF r FOR VALUES FROM ('2024-02-01') TO ('2024-03-01');
CREATE TABLE r3 PARTITION OF r FOR VALUES FROM ('2024-03-01') TO ('2024-04-01');
CREATE TABLE rd PARTITION OF r DEFAULT;
INSERT INTO r SELECT g, date '2024-01-01' + (g % 120), (g * 1.25)::numeric(10,2), CASE WHEN g % 9 = 0 THEN NULL ELSE 'n' || g END
  FROM generate_series(1, 1200) g;
COPY r FROM stdin;
5001	2024-01-15	1.50	tab	here
5002	2024-02-15	\N	new\nline
5003	2024-03-15	3.75	back\\slash
5004	2025-01-01	-4.00	späť
\.
INSERT INTO r VALUES (6001, '2024-02-29', 9.99, 'leap') RETURNING tableoid::regclass, *;
SELECT tableoid::regclass, count(*), sum(amt), count(note) FROM r GROUP BY 1 ORDER BY 1;
SELECT * FROM r WHERE id > 5000 ORDER BY id;
SELECT date_trunc('month', at)::date AS m, count(*), sum(amt), avg(amt)::numeric(10,4) FROM r GROUP BY 1 ORDER BY 1;
SELECT id, at, amt, rank() OVER (PARTITION BY date_trunc('month', at) ORDER BY amt DESC, id) FROM r WHERE id % 97 = 0 ORDER BY at, id;
-- list without a key: rows found by their ctid there
CREATE TABLE l (k text, n int, s text) PARTITION BY LIST (k);
CREATE TABLE la PARTITION OF l FOR VALUES IN ('a');
CREATE TABLE lb PARTITION OF l FOR VALUES IN ('b', 'bb');
CREATE TABLE lc PARTITION OF l FOR VALUES IN ('c', NULL);
INSERT INTO l SELECT (ARRAY['a', 'b', 'bb', 'c', NULL])[1 + g % 5], g, 's' || g FROM generate_series(1, 500) g;
SELECT tableoid::regclass, count(*), sum(n) FROM l GROUP BY 1 ORDER BY 1;
-- a join over leaves of several shards
SELECT h.g, count(*), sum(l.n) FROM h JOIN l ON l.n = h.id WHERE l.k IS NOT NULL GROUP BY h.g ORDER BY h.g;
SELECT count(*) FROM h WHERE id IN (SELECT n FROM l WHERE k = 'bb');
-- changes in place, by key and by ctid
UPDATE h SET v = v || '!' WHERE g = 3;
SELECT count(*) FROM h WHERE v LIKE '%!';
UPDATE l SET s = upper(s) WHERE n % 50 = 0;
SELECT k, n, s FROM l WHERE n % 50 = 0 ORDER BY n;
WITH d AS (DELETE FROM h WHERE id % 13 = 0 RETURNING id) SELECT count(*), sum(id) FROM d;
DELETE FROM l WHERE k = 'a' AND n > 400;
SELECT count(*), sum(n) FROM l;
-- a row moved by a change of its key: to another leaf, on another shard
UPDATE r SET at = at + 31 WHERE id % 50 = 0;
SELECT tableoid::regclass, count(*), sum(amt) FROM r GROUP BY 1 ORDER BY 1;
UPDATE l SET k = 'c' WHERE k = 'a' AND n < 100;
SELECT tableoid::regclass, count(*), sum(n) FROM l GROUP BY 1 ORDER BY 1;
WITH u AS (UPDATE h SET id = id + 10000 WHERE id BETWEEN 1 AND 20 RETURNING tableoid::regclass AS t, id, g)
  SELECT * FROM u ORDER BY id;
SELECT count(*), sum(id) FROM h;
-- a unique key held in each leaf
INSERT INTO h VALUES (5, 1, 'dup');
INSERT INTO h VALUES (2000, 1, 'dup');
INSERT INTO r VALUES (5001, '2024-01-15', 1, 'dup');
-- transactions over several shards
BEGIN;
INSERT INTO h SELECT g, 1, 'tx' FROM generate_series(20001, 20040) g;
UPDATE h SET g = 99 WHERE id BETWEEN 30 AND 60;
SELECT count(*), sum(g) FROM h;
ROLLBACK;
SELECT count(*), sum(g), count(*) FILTER (WHERE v = 'tx') FROM h;
BEGIN;
INSERT INTO h SELECT g, 2, 'kept' FROM generate_series(21001, 21016) g;
SAVEPOINT s1;
INSERT INTO h SELECT g, 2, 'gone' FROM generate_series(22001, 22016) g;
UPDATE h SET v = 'gone too' WHERE id BETWEEN 100 AND 140;
ROLLBACK TO SAVEPOINT s1;
INSERT INTO h VALUES (23001, 2, 'after');
COMMIT;
SELECT v, count(*) FROM h WHERE v IN ('kept', 'gone', 'gone too', 'after') GROUP BY v ORDER BY v;
BEGIN;
INSERT INTO h VALUES (24001, 1, 'a'), (24002, 1, 'b');
INSERT INTO h VALUES (2001, 1, 'dup');
COMMIT;
SELECT count(*) FROM h WHERE id IN (24001, 24002);
-- ON CONFLICT on leaves of other shards
CREATE TABLE up (k int PRIMARY KEY, u int, v text, n int NOT NULL DEFAULT 0) PARTITION BY HASH (k);
CREATE TABLE up0 PARTITION OF up FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE up1 PARTITION OF up FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE up2 PARTITION OF up FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE up3 PARTITION OF up FOR VALUES WITH (MODULUS 4, REMAINDER 3);
CREATE UNIQUE INDEX up_ku ON up (k, u);
INSERT INTO up SELECT g, g * 10, 'a' || g FROM generate_series(1, 40) g;
INSERT INTO up VALUES (5, 0, 'dup'), (41, 410, 'new'), (42, 420, 'new2') ON CONFLICT DO NOTHING;
INSERT INTO up VALUES (6, 0, 'x') ON CONFLICT (k) DO UPDATE SET v = up.v || '+' || excluded.v, n = up.n + 1 RETURNING *;
INSERT INTO up SELECT g, g * 10, 'b' FROM generate_series(30, 50) g
  ON CONFLICT (k) DO UPDATE SET n = up.n + 10 WHERE up.k % 2 = 0 RETURNING k, n, tableoid::regclass;
INSERT INTO up VALUES (7, 70, 'z') ON CONFLICT (k, u) DO UPDATE SET v = 'via ku' RETURNING k, v;
INSERT INTO up VALUES (8, 81, 'z') ON CONFLICT (k, u) DO NOTHING;
INSERT INTO up VALUES (9, 0, 'a'), (9, 1, 'b') ON CONFLICT (k) DO UPDATE SET n = 99;
INSERT INTO up VALUES (60, 600, 'c'), (60, 601, 'd'), (61, NULL, 'e') ON CONFLICT (k) DO NOTHING;
INSERT INTO up VALUES (61, NULL, 'f') ON CONFLICT (k, u) DO NOTHING;
INSERT INTO up VALUES (10, 1, 'q'), (11, 2, 'r') ON CONFLICT (k) DO SELECT FOR UPDATE RETURNING k, v;
BEGIN;
INSERT INTO up VALUES (1, 10, 'r') ON CONFLICT (k) DO UPDATE SET n = 500;
INSERT INTO up VALUES (70, 700, 'gone') ON CONFLICT DO NOTHING;
ROLLBACK;
SELECT k, u, v, n, tableoid::regclass FROM up ORDER BY k;
-- DDL that reaches the leaves
ALTER TABLE h ADD COLUMN w int DEFAULT 7;
INSERT INTO h VALUES (25001, 4, 'w', 8);
SELECT sum(w), count(w) FROM h;
ALTER TABLE h ADD COLUMN gx int GENERATED ALWAYS AS (g * 2 + id % 3) STORED;
INSERT INTO h (id, g, v) VALUES (25002, 5, 'gx');
UPDATE h SET g = g + 1 WHERE id % 97 = 0;
SELECT sum(gx), count(gx), sum(g * 2 + id % 3) FROM h;
ALTER TABLE h RENAME COLUMN v TO vv;
SELECT id, vv, w FROM h WHERE id IN (2, 25001) ORDER BY id;
ALTER TABLE h DROP COLUMN w;
SELECT * FROM h WHERE id < 30 ORDER BY id;
CREATE INDEX h_g ON h (g);
SELECT count(*) FROM h WHERE g = 4;
TRUNCATE l;
SELECT count(*) FROM l;
INSERT INTO l VALUES ('a', 1, 'again'), ('c', 2, NULL);
SELECT * FROM l ORDER BY n;
DROP TABLE r;
SELECT count(*) FROM pg_class WHERE relname LIKE 'r_';
SELECT count(*), sum(id), sum(g) FROM h;
SQL

run() { PGPASSWORD=postgres timeout 300 "$(psql_bin)" -X -e -v ON_ERROR_STOP=0 -v VERBOSITY=default \
            "host=127.0.0.1 port=$1 user=postgres dbname=$2 sslmode=disable" -f "$T/script.sql" 2>&1 |
            grep -vE '^LINE [0-9]+:|^ +\^$' | sed -E 's/^psql:[^:]+:[0-9]+: //'; }
run "$PG_PORT" postgres > "$T/pg.out"
n=$(grep -cE '^(CREATE|INSERT|SELECT|UPDATE|DELETE|COPY|ALTER|TRUNCATE|DROP|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|WITH)' "$T/script.sql")
for k in 1 4 8; do
    run $((PB + k)) postgres > "$T/s$k.out"
    if diff -u "$T/pg.out" "$T/s$k.out" > "$T/s$k.diff"; then
        ok "$k shards: $n statements answered as Postgres answers them"
    else
        sed 's/^/  /' "$T/s$k.diff" | head -120
        bad "$k shards: the answers differ from Postgres' ($(grep -c '^@@' "$T/s$k.diff") places)"
    fi
done

# The leaves lie on the shards their remainders name: 8 leaves of h on 8 shards, each shard's own database holding them.
q() { sql_psql "$1" postgres postgres "${3:-postgres}" "$2"; }
qf() { PGPASSWORD=postgres "$(psql_bin)" -X -At "host=127.0.0.1 port=$1 user=postgres dbname=postgres sslmode=disable" \
    -f - 2>&1 | sed 's/^psql:[^:]*:[0-9]*: //' | tr '\n' ' '; }
dbs() { ls "$T/s$1/db" 2>/dev/null | grep -c '^[0-9]*$'; }
for k in 4 8; do
    q $((PB + k)) "CREATE DATABASE place" >/dev/null
    before=$(dbs $k)
    q $((PB + k)) "CREATE TABLE p (id int PRIMARY KEY) PARTITION BY HASH (id)" place >/dev/null
    for i in 0 1 2 3 4 5 6 7; do
        q $((PB + k)) "CREATE TABLE p$i PARTITION OF p FOR VALUES WITH (MODULUS 8, REMAINDER $i)" place >/dev/null
    done
    q $((PB + k)) "INSERT INTO p SELECT generate_series(1, 800)" place >/dev/null
    got=$(( $(dbs $k) - before ))
    [ "$got" = $((k - 1)) ] && ok "$k shards: the leaves of p lie on all $k shards ($got participants)" ||
        bad "$k shards: the leaves of p lie on all $k shards" "$got participants, want $((k - 1))"
    got=$(q $((PB + k)) "SELECT count(*), sum(id) FROM p" place)
    [ "$got" = "800|320400" ] && ok "$k shards: p reads its 800 rows back" || bad "$k shards: p reads its 800 rows back" "$got"
    got=$(q $((PB + k)) "SELECT count(*) FROM pg_database WHERE datname LIKE '%place%'")
    [ "$got" = 1 ] && ok "$k shards: the participants are not listed in pg_database" ||
        bad "$k shards: the participants are not listed in pg_database" "$got"
    q $((PB + k)) "DROP DATABASE place" >/dev/null
    got=""
    for _ in $(seq 1 50); do got=$(dbs $k); [ "$got" = $((before - 1)) ] && break; sleep 0.1; done
    [ "$got" = $((before - 1)) ] && ok "$k shards: DROP DATABASE takes its participants along" ||
        bad "$k shards: DROP DATABASE takes its participants along" "$got databases left, want $((before - 1))"
done

# Money moved between accounts on different shards while readers sum it: every sum, in READ COMMITTED and in each
# statement of a REPEATABLE READ transaction, is the total.
transfers() {   # <port> <seconds>
    local p=$1 secs=$2 w r pids=""
    q $p "DROP TABLE IF EXISTS acct" >/dev/null
    q $p "CREATE TABLE acct (id int PRIMARY KEY, bal int NOT NULL) PARTITION BY HASH (id)" >/dev/null
    for i in 0 1 2 3 4 5 6 7; do
        q $p "CREATE TABLE acct$i PARTITION OF acct FOR VALUES WITH (MODULUS 8, REMAINDER $i)" >/dev/null
    done
    q $p "INSERT INTO acct SELECT g, 1000 FROM generate_series(1, 64) g" >/dev/null
    for w in 1 2 3 4; do
        awk -v seed=$w 'BEGIN { srand(seed); for (i = 0; i < 4000; i++) { a = 1 + int(rand() * 64); b = 1 + int(rand() * 64);
            if (a == b) continue; x = 1 + int(rand() * 50);
            printf "BEGIN; UPDATE acct SET bal = bal - %d WHERE id = %d; UPDATE acct SET bal = bal + %d WHERE id = %d; COMMIT;\n", x, a, x, b } }' \
            > "$T/w$w.sql"
        ( PGPASSWORD=postgres timeout "$secs" "$(psql_bin)" -X -q -v ON_ERROR_STOP=0 \
              "host=127.0.0.1 port=$p user=postgres dbname=postgres sslmode=disable" -f "$T/w$w.sql" > "$T/w$w.out" 2>&1 ) &
        pids="$pids $!"
    done
    for r in 1 2; do
        yes 'SELECT sum(bal) FROM acct;' | head -3000 > "$T/rc$r.sql"
        yes 'BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT sum(bal) FROM acct; SELECT sum(bal) FROM acct WHERE id > 0; COMMIT;' |
            head -1500 > "$T/rr$r.sql"
        ( PGPASSWORD=postgres timeout "$secs" "$(psql_bin)" -X -At -v ON_ERROR_STOP=0 \
              "host=127.0.0.1 port=$p user=postgres dbname=postgres sslmode=disable" -f "$T/rc$r.sql" > "$T/rc$r.out" 2>&1 ) &
        pids="$pids $!"
        ( PGPASSWORD=postgres timeout "$secs" "$(psql_bin)" -X -At -v ON_ERROR_STOP=0 \
              "host=127.0.0.1 port=$p user=postgres dbname=postgres sslmode=disable" -f "$T/rr$r.sql" > "$T/rr$r.out" 2>&1 ) &
        pids="$pids $!"
    done
    # The runtime's and Postgres' processes are children of this shell too: only the clients are waited for.
    wait $pids
}
for k in 4 8; do
    transfers $((PB + k)) 20
    total=$(q $((PB + k)) "SELECT sum(bal) FROM acct")
    moved=$(q $((PB + k)) "SELECT count(*) FROM acct WHERE bal <> 1000")
    sums=$(cat "$T"/rc*.out | grep -cE '^[0-9]+$'); off=$(cat "$T"/rc*.out | grep -E '^[0-9]+$' | grep -vc '^64000$')
    rsums=$(cat "$T"/rr*.out | grep -cE '^[0-9]+$'); roff=$(cat "$T"/rr*.out | grep -E '^[0-9]+$' | grep -vc '^64000$')
    errs=$(cat "$T"/rc*.out "$T"/rr*.out | grep -E 'ERROR' | sort | uniq -c | head -3)
    werr=$(cat "$T"/w*.out | grep -E 'ERROR' | grep -v 'could not serialize\|deadlock' | sort | uniq -c | head -3)
    [ "$total" = 64000 ] && [ "$moved" -gt 20 ] && ok "$k shards: the transfers keep the total ($moved accounts moved)" ||
        bad "$k shards: the transfers keep the total" "total $total, $moved accounts moved; $werr"
    [ "$sums" -gt 100 ] && [ "$off" = 0 ] && [ -z "$errs" ] &&
        ok "$k shards: $sums sums in READ COMMITTED beside the transfers, each the total" ||
        bad "$k shards: every sum in READ COMMITTED is the total" "$off of $sums differ; $errs"
    [ "$rsums" -gt 100 ] && [ "$roff" = 0 ] &&
        ok "$k shards: $rsums sums in REPEATABLE READ transactions beside the transfers, each the total" ||
        bad "$k shards: every sum in REPEATABLE READ is the total" "$roff of $rsums differ"
    # The writers were cut off inside their transactions: what their statements held over the shards ended with them.
    a=$(q $((PB + k)) "SELECT min(id) FROM acct1"); b=$(q $((PB + k)) "SELECT min(id) FROM acct2")
    t0=$(date +%s%N)
    got=$(printf '%s\n' "BEGIN;" "UPDATE acct SET bal = bal - 1 WHERE id = $a;" "UPDATE acct SET bal = bal + 1 WHERE id = $b;" \
        "COMMIT;" | qf $((PB + k)))
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$got" = "BEGIN UPDATE 1 UPDATE 1 COMMIT " ] && [ "$ms" -lt 3000 ] &&
        ok "$k shards: a transfer over two shards commits at once after the writers were cut off (${ms} ms)" ||
        bad "$k shards: a transfer over two shards commits at once after the writers were cut off" "${ms} ms: $got"
done

# A client's PREPARE TRANSACTION over partitions it wrote on other shards is refused: their parts are prepared under
# the runtime's own gids, which the client could not finish.
P8=$((PB + 8))
got=$(printf '%s\n' "BEGIN;" "UPDATE acct SET bal = bal WHERE id <= 16;" "PREPARE TRANSACTION 'mine';" "SELECT sum(bal) FROM acct;" | qf $P8)
[ "$got" = "BEGIN UPDATE 16 ERROR:  cannot PREPARE a transaction that has written partitions on other shards 64000 " ] &&
    ok "8 shards: a client's PREPARE TRANSACTION over partitions on other shards is refused" ||
    bad "8 shards: a client's PREPARE TRANSACTION over partitions on other shards is refused" "$got"

# The runtime killed while transfers commit over its shards: a participant left prepared in doubt learns the outcome
# from the database's decision once the runtime is back, so no transfer is kept on one side only and no lock stays.
# One transfer over two shards is held after its decision is written (socketley.debug_part_commit), so the kill finds
# its participants prepared and its transaction committed; the other clients' transfers run beside it.
for w in 5 6 7 8; do
    awk -v seed=$w 'BEGIN { srand(seed); for (i = 0; i < 4000; i++) { a = 1 + int(rand() * 64); b = 1 + int(rand() * 64);
        if (a == b) continue; x = 1 + int(rand() * 50);
        printf "BEGIN; UPDATE acct SET bal = bal - %d WHERE id = %d; UPDATE acct SET bal = bal + %d WHERE id = %d; COMMIT;\n", x, a, x, b } }' \
        > "$T/w$w.sql"
done
seen0=$(grep -c 'sql: participant .* after a restart' "$SOCKETLEY_DLOG")
held0=$(grep -c 'socketley.debug_part_commit holds' "$SOCKETLEY_DLOG")
a=$(q $P8 "SELECT min(id) FROM acct1"); b=$(q $P8 "SELECT min(id) FROM acct2")
pids=""
for w in 1 2 3 4 5 6 7 8; do
    ( PGPASSWORD=postgres timeout 30 "$(psql_bin)" -X -q -v ON_ERROR_STOP=0 \
          "host=127.0.0.1 port=$P8 user=postgres dbname=postgres sslmode=disable" -f "$T/w$w.sql" > /dev/null 2>&1 ) &
    pids="$pids $!"
done
sleep 1
( printf '%s\n' "SET socketley.debug_part_commit = hold;" "BEGIN;" "UPDATE acct SET bal = bal - 7 WHERE id = $a;" \
      "UPDATE acct SET bal = bal + 7 WHERE id = $b;" "COMMIT;" | PGPASSWORD=postgres timeout 30 "$(psql_bin)" -X -q \
      "host=127.0.0.1 port=$P8 user=postgres dbname=postgres sslmode=disable" -f - > /dev/null 2>&1 ) &
pids="$pids $!"
hgid=""
for _ in $(seq 1 100); do
    [ "$(grep -c 'socketley.debug_part_commit holds' "$SOCKETLEY_DLOG")" -gt "$held0" ] &&
        hgid=$(grep -o 'socketley.debug_part_commit holds [a-z0-9_]*' "$SOCKETLEY_DLOG" | tail -1 | awk '{ print $3 }') && break
    sleep 0.1
done
[ -n "$hgid" ] && ok "8 shards: a transfer over two shards is held after its decision" ||
    bad "8 shards: a transfer over two shards is held after its decision" "no hold in the log"
wp=$("$BIN" stats s8 2>/dev/null | sed -n 's/^shard_pids://p' | tr ',' ' ')
[ -n "$wp" ] && kill -9 $wp
wait $pids
"$BIN" stop s8 >/dev/null 2>&1
"$BIN" start s8 >/dev/null 2>&1
sql_ready $P8 || bad "8 shards: the runtime answers after kill -9" "no answer"
# The participants wait 30 s for their coordinator before they ask; every row is free once all have settled.
free=""
for _ in $(seq 1 120); do
    free=$(printf '%s\n' "SET lock_timeout = '300ms';" "UPDATE acct SET bal = bal;" | qf $P8)
    [ "$free" = "SET UPDATE 64 " ] && [ -z "$hgid" ] && break
    [ "$free" = "SET UPDATE 64 " ] && grep -q "sql: participant ${hgid}_[0-9]* .* after a restart" "$SOCKETLEY_DLOG" && break
    sleep 1
done
settled=$(( $(grep -c 'sql: participant .* after a restart' "$SOCKETLEY_DLOG") - seen0 ))
total=$(q $P8 "SELECT sum(bal) FROM acct")
how=$(grep -o 'sql: participant .* after a restart' "$SOCKETLEY_DLOG" | grep -o 'committed\|rolled back' | sort | uniq -c |
    tr -s ' \n' ' ')
hc=$(grep -c "sql: participant ${hgid:-none}_[0-9]* committed after a restart" "$SOCKETLEY_DLOG")
hr=$(grep -c "sql: participant ${hgid:-none}_[0-9]* rolled back after a restart" "$SOCKETLEY_DLOG")
[ -n "$hgid" ] && [ "$hc" -gt 0 ] && [ "$hr" = 0 ] &&
    ok "8 shards: the held transfer's participants in doubt committed from its decision ($settled settled: $how)" ||
    bad "8 shards: the held transfer's participants in doubt committed from its decision" \
        "$hgid: $hc committed, $hr rolled back; $settled settled ($how); rows: $free"
[ "$free" = "SET UPDATE 64 " ] && ok "8 shards: no row stays locked by a participant after the restart" ||
    bad "8 shards: no row stays locked by a participant after the restart" "$free"
[ "$total" = 64000 ] && ok "8 shards: no transfer is kept on one shard and lost on another across kill -9" ||
    bad "8 shards: no transfer is kept on one shard and lost on another across kill -9" "total $total"
# The decisions the kills left behind go once every participant of each has settled, at the next sweep a minute on.
got=0
for _ in $(seq 1 90); do
    got=$(grep -c 'decisions of settled commits over shards erased' "$SOCKETLEY_DLOG"); [ "$got" -gt 0 ] && break; sleep 1
done
[ "$got" -gt 0 ] && ok "8 shards: the decisions of commits whose participants all settled are erased" ||
    bad "8 shards: the decisions of commits whose participants all settled are erased" "no sweep erased any"

for n in 1 4 8; do "$BIN" stop s$n >/dev/null 2>&1; done
# Three nodes of two shards each: the leaves on the other shard replicate with the database, and a new leader has them.
PA=$((PB + 20)); PBN=$((PB + 40)); PC=$((PB + 60))
nodes() {
    cat <<EOF
self $1
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PBN 127.0.0.1:$((PBN + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster the-cluster-secret-0123456789
EOF
}
port_of() { case $1 in a) echo $PA;; b) echo $PBN;; c) echo $PC;; esac; }
for n in a b c; do
    nodes $n > "$T/$n.nodes"
    "$BIN" create sql $n -p "$(port_of $n)" --shards 2 --bind 127.0.0.1 --users "$T/users" --dir "$T/$n" \
        --nodes "$T/$n.nodes" -s >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
UP="a b c"
w() {   # <statement> -> the answer at whichever node leads
    local n out i
    for i in $(seq 1 80); do
        for n in $UP; do
            out=$(q "$(port_of $n)" "$1")
            case "$out" in *"does not lead"*|*"read-only transaction"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"timeout expired"*|*"does not exist"*|*"leadership is moving"*|*"could not learn"*|*"no node leads"*|*"did not answer"*) continue;; esac
            echo "$out"; return 0
        done
        sleep 0.25
    done
    echo "$out"; return 1
}
for n in a b c; do sql_ready "$(port_of $n)" || bad "node $n answers" "no answer"; done
out=$(w "CREATE TABLE np (id int PRIMARY KEY, v int) PARTITION BY HASH (id)")
[ -z "$out" ] && ok "nodes: a partitioned table made at the leader" || bad "nodes: a partitioned table made at the leader" "$out"
for i in 0 1 2 3; do w "CREATE TABLE np$i PARTITION OF np FOR VALUES WITH (MODULUS 4, REMAINDER $i)" >/dev/null; done
out=$(w "INSERT INTO np SELECT g, g FROM generate_series(1, 400) g")
out=$(w "SELECT count(*), sum(v) FROM np")
[ "$out" = "400|80200" ] && ok "nodes: the leader reads the rows of every leaf" || bad "nodes: the leader reads the rows of every leaf" "$out"
lead=""
for n in a b c; do case "$(q "$(port_of $n)" "INSERT INTO np VALUES (0, 0)")" in "") lead=$n; break;; esac; done
for n in a b c; do
    [ "$n" = "$lead" ] && continue
    got=""; for _ in $(seq 1 100); do got=$(q "$(port_of $n)" "SELECT count(*), sum(v) FROM np"); [ "$got" = "401|80200" ] && break; sleep 0.1; done
    [ "$got" = "401|80200" ] && ok "nodes: follower $n reads every leaf's rows" || bad "nodes: follower $n reads every leaf's rows" "$got"
done
if [ -n "$lead" ]; then
    "$BIN" stop "$lead" >/dev/null 2>&1
    UP=$(echo "a b c" | tr ' ' '\n' | grep -v "^$lead$" | tr '\n' ' ')
    out=$(w "INSERT INTO np SELECT g, 1 FROM generate_series(1001, 1040) g")
    out=$(w "SELECT count(*), sum(v) FROM np")
    [ "$out" = "441|80240" ] && ok "nodes: the new leader has every leaf and takes writes into them" ||
        bad "nodes: the new leader has every leaf and takes writes into them" "$out"
else
    bad "nodes: one node leads np" "none took a write"
fi
exit $red
