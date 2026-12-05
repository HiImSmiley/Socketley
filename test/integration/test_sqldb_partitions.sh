#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# Partitioned tables against Postgres as the oracle: one script through psql to both, its echoed statements and
# answers compared line by line (an error's LINE and caret aside, which a statement's position shapes).
#
# What it catches:
#   * a row in another partition than Postgres puts it in (range, list with NULL, hash by Postgres' own hash, two levels)
#   * an UPDATE of the key that leaves the row where it was instead of moving it
#   * COPY, RETURNING and the default partition taking what the others do not
#   * a partition that overlaps, a row no partition takes, a default partition holding rows a new partition takes,
#     an ATTACH of a table with rows outside its bound: each refused with Postgres' error and DETAIL
#   * ALTER TABLE that does not reach the partitions, or reaches a partition directly where Postgres refuses
#   * pg_partition_tree, pg_partition_ancestors, pg_partition_root, satisfies_hash_partition, relpartbound's text
#   * psql's \d+ of them, a pg_dump that differs from Postgres' or does not restore with the rows where they were

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_partitions
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2380))
PG_PID=""
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: partitioned tables against Postgres ==="
pg_start $((SL_PORT_BASE + 2381)) || { echo "  SKIP: no Postgres to run as the oracle"; exit 0; }
pg_sql "ALTER SYSTEM SET timezone = 'UTC'" >/dev/null && pg_sql "SELECT pg_reload_conf()" >/dev/null
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

cat > "$T/script.sql" <<'SQL'
-- range, with a default partition
CREATE TABLE m (id int, at date NOT NULL, v text) PARTITION BY RANGE (at);
CREATE TABLE m_jan PARTITION OF m FOR VALUES FROM ('2024-01-01') TO ('2024-02-01');
CREATE TABLE m_feb PARTITION OF m FOR VALUES FROM ('2024-02-01') TO ('2024-03-01');
CREATE TABLE m_old PARTITION OF m FOR VALUES FROM (MINVALUE) TO ('2024-01-01');
CREATE TABLE m_x PARTITION OF m FOR VALUES FROM ('2024-01-15') TO ('2024-02-15');
CREATE TABLE m_def PARTITION OF m DEFAULT;
INSERT INTO m VALUES (1, '2024-01-05', 'a'), (2, '2024-02-10', 'b'), (3, '2023-12-31', 'c'), (4, '2024-03-02', 'd');
INSERT INTO m (at, id) VALUES ('2024-01-31', 5) RETURNING id, at, v;
SELECT * FROM m ORDER BY id;
SELECT * FROM m_jan ORDER BY id;
SELECT * FROM m_def ORDER BY id;
SELECT count(*) FROM m WHERE at >= '2024-02-01';
SELECT * FROM m WHERE at = '2024-01-05';
-- the default partition holds a row the new one takes
CREATE TABLE m_mar PARTITION OF m FOR VALUES FROM ('2024-03-01') TO ('2024-04-01');
DELETE FROM m_def;
CREATE TABLE m_mar PARTITION OF m FOR VALUES FROM ('2024-03-01') TO ('2024-04-01');
-- an UPDATE of the key moves the row
UPDATE m SET at = '2024-02-20' WHERE id = 1;
SELECT * FROM m_jan ORDER BY id;
SELECT * FROM m_feb ORDER BY id;
UPDATE m SET at = at + 31 WHERE id IN (2, 5) RETURNING id, at;
SELECT * FROM m ORDER BY id;
UPDATE m SET v = 'z' WHERE at < '2024-01-01';
DELETE FROM m WHERE at >= '2024-03-01' RETURNING id;
SELECT * FROM m ORDER BY id;
COPY m (id, at, v) FROM STDIN;
10	2024-01-10	copy-a
11	2024-02-11	copy-b
12	2025-06-01	copy-c
\.
SELECT * FROM m ORDER BY id;
SELECT * FROM m_def ORDER BY id;
-- list, NULL in one partition, no default
CREATE TABLE l (k text, n int) PARTITION BY LIST (k);
CREATE TABLE l_ab PARTITION OF l FOR VALUES IN ('a', 'b');
CREATE TABLE l_cn PARTITION OF l FOR VALUES IN ('c', NULL);
CREATE TABLE l_b PARTITION OF l FOR VALUES IN ('b');
INSERT INTO l VALUES ('a', 1), ('b', 2), ('c', 3), (NULL, 4);
INSERT INTO l VALUES ('q', 5);
SELECT * FROM l_cn ORDER BY n;
SELECT * FROM l WHERE k IS NULL;
-- hash: the rows land where Postgres' hash puts them
CREATE TABLE h (id int, s text) PARTITION BY HASH (id, s);
CREATE TABLE h0 PARTITION OF h FOR VALUES WITH (modulus 4, remainder 0);
CREATE TABLE h1 PARTITION OF h FOR VALUES WITH (modulus 4, remainder 1);
CREATE TABLE h2 PARTITION OF h FOR VALUES WITH (modulus 2, remainder 0);
CREATE TABLE h3 PARTITION OF h FOR VALUES WITH (modulus 4, remainder 3);
CREATE TABLE h2b PARTITION OF h FOR VALUES WITH (modulus 4, remainder 2);
INSERT INTO h SELECT g, 'r' || g FROM generate_series(1, 200) g;
INSERT INTO h VALUES (NULL, NULL), (7, NULL);
SELECT (SELECT count(*) FROM h0), (SELECT count(*) FROM h1), (SELECT count(*) FROM h2b), (SELECT count(*) FROM h3);
SELECT array_agg(id ORDER BY id) FROM h1 WHERE id < 40;
SELECT satisfies_hash_partition('h'::regclass, 4, 1, 5, 'r5'::text), satisfies_hash_partition('h'::regclass, 4, 0, 5, 'r5'::text);
-- two levels
CREATE TABLE t2 (region text, at date, amount int) PARTITION BY LIST (region);
CREATE TABLE t2_eu PARTITION OF t2 FOR VALUES IN ('eu') PARTITION BY RANGE (at);
CREATE TABLE t2_eu_24 PARTITION OF t2_eu FOR VALUES FROM ('2024-01-01') TO ('2025-01-01');
CREATE TABLE t2_eu_25 PARTITION OF t2_eu FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
CREATE TABLE t2_us PARTITION OF t2 FOR VALUES IN ('us');
INSERT INTO t2 VALUES ('eu', '2024-05-01', 1), ('eu', '2025-05-01', 2), ('us', '2024-05-01', 3);
INSERT INTO t2 VALUES ('eu', '2027-01-01', 9);
UPDATE t2 SET at = '2025-07-01' WHERE amount = 1;
SELECT * FROM t2_eu_25 ORDER BY amount;
SELECT region, sum(amount) FROM t2 GROUP BY region ORDER BY region;
-- tableoid is each row's leaf, in the output, a condition, a group and a join
SELECT tableoid::regclass, * FROM t2 ORDER BY amount;
SELECT tableoid::regclass AS part, count(*) FROM h GROUP BY tableoid ORDER BY tableoid::regclass::text;
SELECT id FROM m WHERE tableoid = 'm_feb'::regclass ORDER BY id;
SELECT p.tableoid::regclass, q.tableoid::regclass, p.n FROM l p JOIN l q ON p.n = q.n WHERE p.n IN (1, 3) ORDER BY p.n;
SELECT t2::text, tableoid::regclass FROM t2 WHERE amount = 3;
SELECT tableoid::regclass, count(*) FROM ONLY t2 GROUP BY 1;
INSERT INTO t2 VALUES ('us', '2024-06-01', 4) RETURNING tableoid::regclass, amount;
UPDATE t2 SET amount = amount + 10 WHERE amount IN (2, 4) RETURNING tableoid::regclass, amount;
DELETE FROM t2 WHERE amount = 14 RETURNING tableoid::regclass;
SELECT relid::regclass, parentrelid::regclass, isleaf, level FROM pg_partition_tree('t2') ORDER BY level, relid::regclass::text;
SELECT array_agg(a::regclass::text) FROM pg_partition_ancestors('t2_eu_24') a;
SELECT pg_partition_root('t2_eu_25')::text, pg_partition_root('m')::text;
SELECT relname, pg_get_expr(relpartbound, oid) FROM pg_class WHERE relname IN ('m_jan', 'm_old', 'm_def', 'l_cn', 'h3', 't2_eu') ORDER BY relname;
SELECT pg_get_partkeydef('h'::regclass), pg_get_partkeydef('t2_eu'::regclass), pg_get_partkeydef('m_jan'::regclass);
SELECT c.relname, pg_get_partition_constraintdef(c.oid) FROM pg_class c
 WHERE c.relispartition AND c.relname NOT LIKE 'h%' ORDER BY 1;
SELECT pg_get_partition_constraintdef('h3'::regclass) = format('satisfies_hash_partition(%L::oid, 4, 3, id, s)', 'h'::regclass::oid),
       pg_get_partition_constraintdef('m'::regclass) IS NULL;
SELECT relname, relkind, relispartition FROM pg_class WHERE relname IN ('t2', 't2_eu', 't2_us') ORDER BY relname;
-- ATTACH and DETACH
CREATE TABLE m_apr (id int, at date NOT NULL, v text);
INSERT INTO m_apr VALUES (20, '2024-04-03', 'apr'), (21, '2024-05-03', 'may');
ALTER TABLE m ATTACH PARTITION m_apr FOR VALUES FROM ('2024-04-01') TO ('2024-05-01');
DELETE FROM m_apr WHERE id = 21;
ALTER TABLE m ATTACH PARTITION m_apr FOR VALUES FROM ('2024-04-01') TO ('2024-05-01');
SELECT * FROM m WHERE at >= '2024-04-01' AND at < '2024-05-01';
CREATE TABLE m_bad (id int, at date, v text);
ALTER TABLE m ATTACH PARTITION m_bad FOR VALUES FROM ('2024-06-01') TO ('2024-07-01');
CREATE TABLE m_more (id int, at date NOT NULL, v text, w int);
ALTER TABLE m ATTACH PARTITION m_more FOR VALUES FROM ('2024-06-01') TO ('2024-07-01');
ALTER TABLE m DETACH PARTITION m_jan;
SELECT * FROM m ORDER BY id;
SELECT * FROM m_jan ORDER BY id;
INSERT INTO m_jan VALUES (30, '2030-01-01', 'free');
ALTER TABLE m DETACH PARTITION l_ab;
-- ALTER reaches the partitions
ALTER TABLE m ADD COLUMN w int DEFAULT 7;
SELECT * FROM m_feb ORDER BY id;
ALTER TABLE m_feb ADD COLUMN y int;
ALTER TABLE m_feb DROP COLUMN v;
ALTER TABLE m RENAME COLUMN v TO note;
SELECT id, note, w FROM m_apr;
ALTER TABLE m ALTER COLUMN w SET NOT NULL;
ALTER TABLE m_feb ALTER COLUMN w DROP NOT NULL;
INSERT INTO m (id, at, w) VALUES (40, '2024-02-02', NULL);
ALTER TABLE m DROP COLUMN w;
SELECT * FROM m_feb ORDER BY id;
-- refusals of the key and the bounds
CREATE TABLE bad (a int) PARTITION BY RANGE (a, a);
CREATE TABLE bad2 (a int) PARTITION BY LIST (a, a);
CREATE TABLE m_empty PARTITION OF m FOR VALUES FROM ('2024-02-01') TO ('2024-01-01');
CREATE TABLE h_def PARTITION OF h DEFAULT;
CREATE TABLE h5 PARTITION OF h FOR VALUES WITH (modulus 3, remainder 0);
CREATE TABLE u (a int, b int, PRIMARY KEY (a)) PARTITION BY RANGE (b);
CREATE TABLE u (a int, b int, PRIMARY KEY (a, b)) PARTITION BY RANGE (b);
CREATE TABLE u1 PARTITION OF u FOR VALUES FROM (0) TO (10);
INSERT INTO u VALUES (1, 1), (1, 1);
INSERT INTO u VALUES (1, 2);
SELECT * FROM u ORDER BY b;
-- ON CONFLICT through the partition's index; DO UPDATE may not move the row
INSERT INTO u VALUES (1, 2) ON CONFLICT DO NOTHING;
INSERT INTO u VALUES (1, 2) ON CONFLICT (a, b) DO UPDATE SET a = excluded.a + 10 RETURNING *;
INSERT INTO u VALUES (11, 2) ON CONFLICT (a, b) DO UPDATE SET b = 5 RETURNING *;
INSERT INTO u VALUES (11, 5) ON CONFLICT (a, b) DO UPDATE SET b = 20;
SELECT * FROM u ORDER BY b, a;
-- a key added with ONLY, each partition's index attached to it after, as pg_dump writes them
CREATE TABLE k (a int NOT NULL, b int NOT NULL) PARTITION BY LIST (b);
CREATE TABLE k1 PARTITION OF k FOR VALUES IN (1);
CREATE TABLE k2 PARTITION OF k FOR VALUES IN (2);
ALTER TABLE ONLY k ADD PRIMARY KEY (a, b);
SELECT indisvalid FROM pg_index WHERE indexrelid = 'k_pkey'::regclass;
ALTER TABLE ONLY k1 ADD PRIMARY KEY (a, b);
ALTER INDEX k_pkey ATTACH PARTITION k1_pkey;
SELECT indisvalid FROM pg_index WHERE indexrelid = 'k_pkey'::regclass;
CREATE INDEX k2_a ON k2 (a);
ALTER INDEX k_pkey ATTACH PARTITION k2_a;
ALTER INDEX k_pkey ATTACH PARTITION u1_pkey;
ALTER TABLE ONLY k2 ADD PRIMARY KEY (a, b);
ALTER INDEX k_pkey ATTACH PARTITION k2_pkey;
ALTER INDEX k_pkey ATTACH PARTITION k2_pkey;
SELECT indisvalid FROM pg_index WHERE indexrelid = 'k_pkey'::regclass;
SELECT inhrelid::regclass, inhparent::regclass FROM pg_inherits WHERE inhparent = 'k_pkey'::regclass ORDER BY 1::text;
SELECT conname, conparentid <> 0 AS has_parent, conislocal, coninhcount FROM pg_constraint
 WHERE conrelid IN ('k'::regclass, 'k1'::regclass, 'k2'::regclass) AND contype = 'p' ORDER BY 1;
CREATE INDEX ON ONLY k (a);
SELECT indisvalid FROM pg_index WHERE indexrelid = 'k_a_idx'::regclass;
INSERT INTO k VALUES (1, 1), (2, 2) ON CONFLICT (a, b) DO NOTHING;
INSERT INTO k VALUES (1, 1), (3, 2) ON CONFLICT (a, b) DO UPDATE SET a = k.a + 100 RETURNING *;
BEGIN;
LOCK TABLE k IN SHARE MODE;
SELECT count(*) FROM k;
COMMIT;
SELECT * FROM pg_partition_ancestors('k1');
TRUNCATE m;
SELECT count(*) FROM m;
DROP TABLE t2;
SELECT count(*) FROM pg_class WHERE relname LIKE 't2%';
-- psql's description of a partitioned table, a partition and a hash partition
\d+ m
\d+ m_feb
\d h3
SQL

run() { PGPASSWORD=postgres timeout 120 "$(psql_bin)" -X -e -v ON_ERROR_STOP=0 -v VERBOSITY=default \
            "host=127.0.0.1 port=$1 user=postgres dbname=postgres sslmode=disable" -f "$T/script.sql" 2>&1 |
            grep -vE '^LINE [0-9]+:|^ +\^$' | sed -E 's/^psql:[^:]+:[0-9]+: //'; }
# Postgres 15 took CREATE on public from PUBLIC; socketley keeps the older grant, so both start alike (pg_dump writes it).
PGPASSWORD=postgres "$(psql_bin)" -X -q "host=127.0.0.1 port=$PG_PORT user=postgres dbname=postgres sslmode=disable" \
    -c "GRANT CREATE ON SCHEMA public TO PUBLIC" >/dev/null 2>&1 || { echo "  FAIL: Postgres setup"; exit 1; }
run "$PG_PORT" > "$T/pg.out"
run "$P" > "$T/skl.out"
n=$(grep -cE '^(CREATE|INSERT|SELECT|UPDATE|DELETE|COPY|ALTER|TRUNCATE|DROP|\\d)' "$T/script.sql")
red=0
if diff -u "$T/pg.out" "$T/skl.out" > "$T/diff.txt"; then
    echo "  PASS: $n statements answered as Postgres answers them"
else
    sed 's/^/  /' "$T/diff.txt" | head -150
    echo "  FAIL: the answers differ from Postgres' ($(grep -c '^@@' "$T/diff.txt") places)"; red=1
fi

# pg_dump writes what Postgres' pg_dump writes of the same tables (its version lines and \restrict key aside), and
# what it writes restores into a new database with every row in the partition Postgres has it in.
dump() { PGPASSWORD=postgres timeout 60 "$(pg_tool pg_dump)" --no-owner "host=127.0.0.1 port=$1 user=postgres dbname=$2" 2>&1 |
             grep -vE '^-- Dumped (from|by) |^\\(un)?restrict '; }
dump "$PG_PORT" postgres > "$T/pg.dump"
dump "$P" postgres > "$T/skl.dump"
if diff -u "$T/pg.dump" "$T/skl.dump" > "$T/dump.diff"; then
    echo "  PASS: pg_dump writes the partitioned tables as it writes Postgres'"
else
    sed 's/^/  /' "$T/dump.diff" | head -80
    echo "  FAIL: pg_dump's output differs from Postgres' ($(grep -c '^@@' "$T/dump.diff") places)"; red=1
fi
rows() { PGPASSWORD=postgres timeout 60 "$(psql_bin)" -X -At "host=127.0.0.1 port=$1 user=postgres dbname=$2" -c \
             "SELECT tableoid::regclass::text, id, s FROM h UNION ALL SELECT tableoid::regclass::text, n, k FROM l
              UNION ALL SELECT tableoid::regclass::text, a, b::text FROM u ORDER BY 1, 2, 3" 2>&1; }
PGPASSWORD=postgres "$(psql_bin)" -X -q "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "CREATE DATABASE restored" >/dev/null 2>&1
PGPASSWORD=postgres timeout 60 "$(psql_bin)" -X -q -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$P user=postgres dbname=restored" \
    -f "$T/skl.dump" > "$T/restore.out" 2>&1
rc=$?
rows "$PG_PORT" postgres > "$T/pg.rows"
rows "$P" restored > "$T/restored.rows"
if [ $rc = 0 ] && diff -u "$T/pg.rows" "$T/restored.rows" > "$T/rows.diff"; then
    echo "  PASS: the dump restores with each row in its partition"
else
    grep -m5 -B2 ERROR "$T/restore.out" | sed 's/^/    restore: /'; { grep '^-' "$T/rows.diff" | head -8; grep '^+' "$T/rows.diff" | head -8; } 2>/dev/null | sed 's/^/  /'
    echo "  FAIL: the dump does not restore as Postgres has it (psql rc=$rc)"; red=1
fi
exit $red
