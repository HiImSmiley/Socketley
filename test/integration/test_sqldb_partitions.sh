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
#   * a foreign key to or from a partitioned table: its clones (names, conparentid), a key looked up in the wrong leaf, a
#     row moved to another partition taken as a delete instead of an update of its key, a partition detached or dropped
#     while rows reference it, a partition's rows not checked when it is attached
#   * a key added to a partitioned table that does not reach its partitions, or makes a second where one is attached
#   * a key over expressions: a row routed or moved by its columns instead of the expression's value, an expression
#     Postgres refuses (constant, volatile, system column, aggregate, subquery, generated column), a unique key, a key
#     column dropped or retyped, a renamed column left in the key's text
#   * a key in a collation: rows routed, bounds overlapping and hashed by the bytes instead of the collation (ICU, and
#     a nondeterministic one whose equal strings must land together), pruning by a condition in another collation, a
#     unique key or an attached table in another one, a key's collation dropped under it
#   * a row written into a partition by name (INSERT, UPDATE, COPY), moved inside a partitioned partition or changed
#     by a BEFORE trigger after routing that leaves the partition's bound or one above it, taken instead of refused
#   * a row COPY refuses on its way into a table (CHECK, NOT NULL, unique, a partition's bound or none to route to,
#     a routed one in its leaf) without the CONTEXT line naming its line and text, or naming another row's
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
-- foreign keys referencing a partitioned table: a key's clone per partition, the lookup in the leaf, a move as an update
CREATE TABLE pk (a int PRIMARY KEY, b text) PARTITION BY RANGE (a);
CREATE TABLE pk1 PARTITION OF pk FOR VALUES FROM (0) TO (10);
CREATE TABLE pk2 PARTITION OF pk FOR VALUES FROM (10) TO (20) PARTITION BY RANGE (a);
CREATE TABLE pk21 PARTITION OF pk2 FOR VALUES FROM (10) TO (15);
CREATE TABLE pk22 PARTITION OF pk2 FOR VALUES FROM (15) TO (20);
CREATE TABLE rf (x int REFERENCES pk ON UPDATE CASCADE, y int);
CREATE TABLE rn (x int REFERENCES pk);
INSERT INTO pk VALUES (1, 'one'), (11, 'eleven'), (16, 'sixteen'), (3, 'three');
INSERT INTO rf VALUES (1, 1), (11, 2), (NULL, 4), (16, 3);
INSERT INTO rf VALUES (25, 5);
INSERT INTO rf VALUES (5, 5);
INSERT INTO rn VALUES (3);
DELETE FROM pk WHERE a = 1;
UPDATE pk SET a = 12 WHERE a = 1;
UPDATE pk SET a = 2 WHERE a = 16;
UPDATE pk SET a = 13 WHERE a = 3;
UPDATE pk SET b = 'three!' WHERE a = 3;
DELETE FROM pk WHERE a = 3;
SELECT * FROM rf ORDER BY y;
SELECT tableoid::regclass, * FROM pk ORDER BY a;
SELECT conname, conrelid::regclass, confrelid::regclass, conparentid <> 0 AS clone, conislocal, coninhcount
  FROM pg_constraint WHERE contype = 'f' AND conrelid IN ('rf'::regclass, 'rn'::regclass) ORDER BY 1;
TRUNCATE pk1;
DROP TABLE pk1;
DELETE FROM rf WHERE x = 11;
ALTER TABLE pk DETACH PARTITION pk2;
ALTER TABLE rf DROP CONSTRAINT rf_x_fkey_1;
CREATE TABLE pk3 PARTITION OF pk FOR VALUES FROM (20) TO (30);
SELECT conname, confrelid::regclass FROM pg_constraint WHERE contype = 'f' AND conrelid = 'rf'::regclass ORDER BY 1;
-- a partitioned table's keys: a clone in each partition, an attached table's own key taken for one
CREATE TABLE fp (x int, y int, CONSTRAINT fp_x FOREIGN KEY (x) REFERENCES pk ON DELETE CASCADE) PARTITION BY LIST (y);
CREATE TABLE fp1 PARTITION OF fp FOR VALUES IN (1);
CREATE TABLE fp2 (x int REFERENCES pk ON DELETE CASCADE, y int);
INSERT INTO fp2 VALUES (2, 2);
ALTER TABLE fp ATTACH PARTITION fp2 FOR VALUES IN (2);
CREATE TABLE fp3 (x int, y int, CONSTRAINT fp_x CHECK (x > 0));
INSERT INTO fp3 VALUES (99, 3);
ALTER TABLE fp ATTACH PARTITION fp3 FOR VALUES IN (3);
DELETE FROM fp3;
ALTER TABLE fp ATTACH PARTITION fp3 FOR VALUES IN (3);
INSERT INTO fp VALUES (2, 1), (12, 1), (12, 3);
INSERT INTO fp VALUES (7, 1);
DELETE FROM pk WHERE a = 12;
DELETE FROM rf WHERE x = 12;
DELETE FROM pk WHERE a = 12;
SELECT * FROM fp ORDER BY y, x;
SELECT conname, conrelid::regclass, confrelid::regclass, (SELECT p.conname FROM pg_constraint p WHERE p.oid = c.conparentid) AS parent,
       conislocal, coninhcount, conkey, confkey
  FROM pg_constraint c WHERE contype = 'f' AND conrelid::regclass::text LIKE 'fp%' ORDER BY conrelid::regclass::text, conname;
ALTER TABLE fp1 DROP CONSTRAINT fp_x;
ALTER TABLE fp DROP CONSTRAINT fp_x_1;
ALTER TABLE ONLY fp ADD FOREIGN KEY (y) REFERENCES pk;
INSERT INTO fp VALUES (2, 1);
ALTER TABLE fp ADD FOREIGN KEY (y) REFERENCES pk;
ALTER TABLE fp ADD CONSTRAINT fp_y FOREIGN KEY (y) REFERENCES pk NOT VALID;
ALTER TABLE fp VALIDATE CONSTRAINT fp_y;
ALTER TABLE fp DETACH PARTITION fp2;
SELECT conname, confrelid::regclass, conparentid <> 0 AS clone, conislocal FROM pg_constraint
  WHERE contype = 'f' AND conrelid = 'fp2'::regclass ORDER BY 1;
ALTER TABLE fp DROP CONSTRAINT fp_x;
SELECT conname, conrelid::regclass FROM pg_constraint WHERE contype = 'f' AND conname LIKE 'fp_%' ORDER BY conrelid::regclass::text, conname;
-- a key added to a table with partitions reaches each: a key of its own like it attached, else one made
CREATE TABLE kk (a int NOT NULL, b int NOT NULL) PARTITION BY LIST (b);
CREATE TABLE kk1 PARTITION OF kk FOR VALUES IN (1);
CREATE TABLE kk2 (a int NOT NULL, b int NOT NULL, CONSTRAINT kk2_own PRIMARY KEY (a, b));
ALTER TABLE kk ATTACH PARTITION kk2 FOR VALUES IN (2);
CREATE TABLE kk3 PARTITION OF kk FOR VALUES IN (3) PARTITION BY RANGE (a);
CREATE TABLE kk31 PARTITION OF kk3 FOR VALUES FROM (0) TO (10);
INSERT INTO kk VALUES (1, 1), (1, 2), (1, 3), (1, 1);
ALTER TABLE kk ADD PRIMARY KEY (a, b);
DELETE FROM kk1;
INSERT INTO kk VALUES (1, 1);
ALTER TABLE kk ADD CONSTRAINT kk_pk PRIMARY KEY (a, b);
INSERT INTO kk VALUES (1, 1);
ALTER TABLE kk ADD CONSTRAINT kk_u UNIQUE (b);
ALTER TABLE kk ADD UNIQUE (a, b);
ALTER TABLE kk DROP CONSTRAINT kk_a_b_key;
SELECT c.relname, i.indisvalid, i.indisprimary, (SELECT p.relname FROM pg_inherits h JOIN pg_class p ON p.oid = h.inhparent
         WHERE h.inhrelid = i.indexrelid) AS parent
  FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname LIKE 'kk%' ORDER BY 1;
SELECT conname, conrelid::regclass, conparentid <> 0 AS has_parent, conislocal, coninhcount FROM pg_constraint
 WHERE conrelid::regclass::text LIKE 'kk%' AND contype IN ('p', 'u') ORDER BY conrelid::regclass::text, conname;
-- a key over expressions: rows routed and moved by the expression's value, its refusals, its texts
CREATE TABLE ex1 (a int, b text) PARTITION BY RANGE ((a + 1), lower(b));
CREATE TABLE ex1_1 PARTITION OF ex1 FOR VALUES FROM (0, 'a') TO (10, 'm');
CREATE TABLE ex1_2 PARTITION OF ex1 FOR VALUES FROM (10, 'm') TO (40, 'z');
CREATE TABLE ex1_x PARTITION OF ex1 FOR VALUES FROM (10, 'a') TO (10, 'q');
INSERT INTO ex1 VALUES (3, 'B'), (9, 'Zed'), (20, 'q');
INSERT INTO ex1 VALUES (30, 'B');
INSERT INTO ex1 VALUES (50, 'B');
COPY ex1 FROM stdin;
4	C
12	x
\.
UPDATE ex1 SET a = a + 10 WHERE a = 3;
UPDATE ex1 SET b = 'Abc' WHERE a = 9;
UPDATE ex1 SET a = 60 WHERE a = 20;
SELECT tableoid::regclass, a, b FROM ex1 ORDER BY a;
SELECT pg_get_partkeydef('ex1'::regclass), pg_get_partition_constraintdef('ex1_1'::regclass);
SELECT partattrs, partnatts FROM pg_partitioned_table WHERE partrelid = 'ex1'::regclass;
CREATE TABLE ex2 (a int, b text) PARTITION BY LIST ((a));
SELECT pg_get_partkeydef('ex2'::regclass), (SELECT partattrs FROM pg_partitioned_table WHERE partrelid = 'ex2'::regclass);
ALTER TABLE ex2 DROP COLUMN a;
ALTER TABLE ex2 ALTER COLUMN a TYPE bigint;
CREATE TABLE ex3 (a int) PARTITION BY RANGE ((1));
CREATE TABLE ex3 (a int) PARTITION BY RANGE ((random()));
CREATE TABLE ex3 (a int) PARTITION BY RANGE ((ctid));
CREATE TABLE ex3 (a int) PARTITION BY RANGE ((sum(a)));
CREATE TABLE ex3 (a int) PARTITION BY RANGE (((SELECT 1)));
CREATE TABLE ex3 (a int, g int GENERATED ALWAYS AS (a * 2) STORED) PARTITION BY RANGE ((g + 1));
CREATE TABLE ex3 (a int) PARTITION BY HASH ((a * 2));
CREATE TABLE ex3_0 PARTITION OF ex3 FOR VALUES WITH (modulus 2, remainder 0);
CREATE TABLE ex3_1 PARTITION OF ex3 FOR VALUES WITH (modulus 2, remainder 1);
INSERT INTO ex3 SELECT g FROM generate_series(1, 6) g;
SELECT tableoid::regclass, a FROM ex3 ORDER BY a;
SELECT regexp_replace(pg_get_partition_constraintdef('ex3_0'::regclass), '''[0-9]+''', 'oid'),
       satisfies_hash_partition('ex3'::regclass, 2, 0, 2);
ALTER TABLE ex3 ADD PRIMARY KEY (a);
CREATE UNIQUE INDEX ON ex3 (a);
ALTER TABLE ex1 DROP COLUMN b;
ALTER TABLE ex1 ALTER COLUMN b TYPE varchar;
ALTER TABLE ex1 RENAME COLUMN b TO bb;
SELECT pg_get_partkeydef('ex1'::regclass);
INSERT INTO ex1 VALUES (5, 'K');
CREATE TABLE ex1_3 (a int, bb text);
INSERT INTO ex1_3 VALUES (49, 'zz');
ALTER TABLE ex1 ATTACH PARTITION ex1_3 FOR VALUES FROM (40, 'z') TO (50, 'z');
DELETE FROM ex1_3;
INSERT INTO ex1_3 VALUES (40, 'b');
ALTER TABLE ex1 ATTACH PARTITION ex1_3 FOR VALUES FROM (40, 'z') TO (50, 'z');
INSERT INTO ex1 VALUES (45, 'q');
SELECT tableoid::regclass, a, bb FROM ex1 ORDER BY a;
-- psql's description of a partitioned table, a partition and a hash partition
\d+ m
\d+ m_feb
\d h3
\d fp1
\d pk3
\d+ ex1
\d+ ex1_1
-- a row written into a partition by name, or changed there after routing, stays inside its bound and those above it
CREATE TABLE pt (a int, b text) PARTITION BY RANGE (a);
CREATE TABLE pt1 PARTITION OF pt FOR VALUES FROM (0) TO (10) PARTITION BY LIST (b);
CREATE TABLE pt1x PARTITION OF pt1 FOR VALUES IN ('x');
CREATE TABLE pt1y PARTITION OF pt1 FOR VALUES IN ('y');
INSERT INTO pt1 VALUES (50, 'x');
INSERT INTO pt1x VALUES (5, 'y');
INSERT INTO pt1x VALUES (50, 'x');
INSERT INTO pt1x VALUES (NULL, 'x');
INSERT INTO pt1x VALUES (5, 'x');
UPDATE pt1x SET b = 'y';
UPDATE pt1 SET a = 50;
UPDATE pt1 SET b = 'y';
SELECT tableoid::regclass, * FROM pt;
INSERT INTO pt1y VALUES (6, 'y') ON CONFLICT DO NOTHING;
CREATE FUNCTION ptb() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.b := 'x'; RETURN NEW; END $$;
CREATE TRIGGER ptb BEFORE INSERT ON pt1y FOR EACH ROW EXECUTE FUNCTION ptb();
INSERT INTO pt VALUES (3, 'y');
SELECT tableoid::regclass, * FROM pt ORDER BY a;
COPY pt1x FROM STDIN;
7	z
\.
COPY pt FROM STDIN;
3	x
70	x
\.
COPY pt FROM STDIN;
3	x
4	y
\.
CREATE TABLE cc (a int CHECK (a > 0), b text NOT NULL, c int UNIQUE);
COPY cc FROM STDIN;
1	x	1
2	y	2
-3	z	3
\.
COPY cc FROM STDIN;
1	x	1
2	\N	2
\.
COPY cc FROM STDIN;
1	x	1
2	y	1
\.
-- keys in a collation: the column's, one of the key's own, a nondeterministic one for list and hash
CREATE TABLE cr (a text COLLATE "en-x-icu", b int) PARTITION BY RANGE (a);
CREATE TABLE cr1 PARTITION OF cr FOR VALUES FROM ('a') TO ('m');
CREATE TABLE cr2 PARTITION OF cr FOR VALUES FROM ('m') TO ('zzz');
INSERT INTO cr VALUES ('B', 1), ('b', 2), ('N', 3), ('n', 4), ('ä', 5), ('Z', 6);
INSERT INTO cr VALUES ('ZZZZ', 7);
INSERT INTO cr1 VALUES ('Z', 8);
SELECT tableoid::regclass, a, b FROM cr ORDER BY b;
UPDATE cr SET a = 'M' WHERE b = 1;
SELECT tableoid::regclass, a, b FROM cr WHERE b = 1;
CREATE TABLE cr3 (a text COLLATE "C", b int);
ALTER TABLE cr ATTACH PARTITION cr3 FOR VALUES FROM ('zzz') TO ('zzzz');
EXPLAIN (COSTS OFF) SELECT * FROM cr WHERE a = 'n';
EXPLAIN (COSTS OFF) SELECT * FROM cr WHERE a = 'n' COLLATE "C";
EXPLAIN (COSTS OFF) SELECT * FROM cr WHERE a < 'c';
CREATE TABLE ck (a text, b int) PARTITION BY RANGE (a COLLATE "en-x-icu");
CREATE TABLE ck1 PARTITION OF ck FOR VALUES FROM ('a') TO ('m');
CREATE TABLE ck2 PARTITION OF ck FOR VALUES FROM ('m') TO ('zzz');
INSERT INTO ck VALUES ('B', 1), ('N', 2);
SELECT tableoid::regclass, a FROM ck ORDER BY b;
EXPLAIN (COSTS OFF) SELECT * FROM ck WHERE a = 'N';
EXPLAIN (COSTS OFF) SELECT * FROM ck WHERE a = 'N' COLLATE "en-x-icu";
ALTER TABLE ck ADD PRIMARY KEY (a);
CREATE TABLE cm (a text COLLATE "en-x-icu", b text) PARTITION BY RANGE (a, b COLLATE "C");
CREATE TABLE cm1 PARTITION OF cm FOR VALUES FROM ('a', 'a') TO ('m', 'm');
SELECT pg_get_partkeydef('ck'::regclass), pg_get_partkeydef('cr'::regclass), pg_get_partkeydef('cm'::regclass);
SELECT c.relname, k0.collname, k1.collname FROM pg_partitioned_table p JOIN pg_class c ON c.oid = p.partrelid LEFT JOIN pg_collation k0 ON k0.oid = p.partcollation[0] LEFT JOIN pg_collation k1 ON k1.oid = p.partcollation[1] WHERE c.relname IN ('cr', 'cm') ORDER BY 1;
CREATE TABLE cv (a varchar(10)) PARTITION BY LIST (a COLLATE "en-x-icu");
CREATE TABLE cv1 PARTITION OF cv FOR VALUES IN ('a', 'b');
CREATE TABLE ce (a text, b int) PARTITION BY RANGE (lower(a) COLLATE "en-x-icu");
CREATE TABLE ce1 PARTITION OF ce FOR VALUES FROM ('a') TO ('m');
INSERT INTO ce VALUES ('Bee', 1);
CREATE TABLE cn (a int) PARTITION BY RANGE (a COLLATE "C");
CREATE COLLATION ci (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
CREATE TABLE cl (a text COLLATE ci) PARTITION BY LIST (a);
CREATE TABLE cl1 PARTITION OF cl FOR VALUES IN ('abc');
CREATE TABLE cl2 PARTITION OF cl FOR VALUES IN ('ABC');
CREATE TABLE cl2 PARTITION OF cl FOR VALUES IN ('xyz', 'XYZ');
CREATE TABLE cld PARTITION OF cl DEFAULT;
INSERT INTO cl VALUES ('ABC'), ('aBc'), ('xyz'), ('q');
SELECT tableoid::regclass, a FROM cl ORDER BY a COLLATE "C";
EXPLAIN (COSTS OFF) SELECT * FROM cl WHERE a = 'Abc';
-- @icu-sortkey-begin
CREATE TABLE ch (a text COLLATE ci) PARTITION BY HASH (a);
CREATE TABLE ch0 PARTITION OF ch FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE ch1 PARTITION OF ch FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE ch2 PARTITION OF ch FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE ch3 PARTITION OF ch FOR VALUES WITH (MODULUS 4, REMAINDER 3);
INSERT INTO ch VALUES ('abc'), ('ABC'), ('hello'), ('HELLO'), ('Straße'), ('STRASSE'), ('x'), ('y'), ('z'), ('Q');
SELECT tableoid::regclass, a FROM ch ORDER BY a COLLATE "C";
SELECT count(*) FROM ch WHERE a = 'straSSe';
-- @icu-sortkey-end
CREATE TABLE cd (a text COLLATE "de-x-icu") PARTITION BY HASH (a);
CREATE TABLE cd0 PARTITION OF cd FOR VALUES WITH (MODULUS 3, REMAINDER 0);
CREATE TABLE cd1 PARTITION OF cd FOR VALUES WITH (MODULUS 3, REMAINDER 1);
CREATE TABLE cd2 PARTITION OF cd FOR VALUES WITH (MODULUS 3, REMAINDER 2);
INSERT INTO cd VALUES ('abc'), ('ABC'), ('hello'), ('x');
SELECT tableoid::regclass, a FROM cd ORDER BY a COLLATE "C";
DROP COLLATION ci;
CREATE COLLATION sv (provider = icu, locale = 'sv');
CREATE TABLE cz (a text) PARTITION BY RANGE (a COLLATE sv);
CREATE TABLE cz1 PARTITION OF cz FOR VALUES FROM ('a') TO ('z');
INSERT INTO cz VALUES ('ö');
DROP COLLATION sv;
DROP COLLATION sv CASCADE;
\d+ cr
\d+ cr1
\d+ ck
\d+ ck1
\d+ cm1
\d+ cv1
\d+ ce1
\d+ cl2
\d+ cld
-- an Append lists the leaves as Postgres' PartitionDesc orders them: by bound, list by least value, NULL alone and
-- the default after, hash by modulus and remainder, depth first
CREATE TABLE ao_l (a int, b text) PARTITION BY LIST (a);
CREATE TABLE ao_l_def PARTITION OF ao_l DEFAULT;
CREATE TABLE ao_l_9 PARTITION OF ao_l FOR VALUES IN (9, 2);
CREATE TABLE ao_l_null PARTITION OF ao_l FOR VALUES IN (NULL);
CREATE TABLE ao_l_5 PARTITION OF ao_l FOR VALUES IN (5);
INSERT INTO ao_l VALUES (5, 'five'), (NULL, 'null'), (9, 'nine'), (2, 'two'), (7, 'def');
SELECT * FROM ao_l;
EXPLAIN (COSTS OFF) SELECT * FROM ao_l;
CREATE TABLE ao_h (a int) PARTITION BY HASH (a);
CREATE TABLE ao_h_3 PARTITION OF ao_h FOR VALUES WITH (MODULUS 4, REMAINDER 3);
CREATE TABLE ao_h_0 PARTITION OF ao_h FOR VALUES WITH (MODULUS 2, REMAINDER 0);
CREATE TABLE ao_h_1 PARTITION OF ao_h FOR VALUES WITH (MODULUS 4, REMAINDER 1);
EXPLAIN (COSTS OFF) SELECT * FROM ao_h;
CREATE TABLE ao_r (a int) PARTITION BY RANGE (a);
CREATE TABLE ao_r_hi PARTITION OF ao_r FOR VALUES FROM (10) TO (20) PARTITION BY LIST (a);
CREATE TABLE ao_r_hi_b PARTITION OF ao_r_hi FOR VALUES IN (15);
CREATE TABLE ao_r_hi_a PARTITION OF ao_r_hi FOR VALUES IN (11);
CREATE TABLE ao_r_lo PARTITION OF ao_r FOR VALUES FROM (0) TO (10);
INSERT INTO ao_r VALUES (15), (3), (11);
SELECT * FROM ao_r;
EXPLAIN (COSTS OFF) SELECT * FROM ao_r;
DROP TABLE ao_l, ao_h, ao_r;
-- row security on a partitioned table: its policies filter and check what goes through it, a leaf read by name not
CREATE TABLE rp (k int, v text) PARTITION BY RANGE (k);
CREATE TABLE rp1 PARTITION OF rp FOR VALUES FROM (0) TO (100);
CREATE TABLE rp2 PARTITION OF rp FOR VALUES FROM (100) TO (200);
INSERT INTO rp VALUES (1, 'a'), (150, 'b'), (50, 'c');
CREATE ROLE rp_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON rp TO rp_role;
GRANT SELECT ON rp1 TO rp_role;
ALTER TABLE rp ENABLE ROW LEVEL SECURITY;
CREATE POLICY lo ON rp USING (k < 100) WITH CHECK (k < 100);
SELECT polname, polrelid::regclass FROM pg_policy WHERE polrelid = 'rp'::regclass;
SELECT relname, relrowsecurity FROM pg_class WHERE relname IN ('rp', 'rp1') ORDER BY 1;
SET ROLE rp_role;
SELECT * FROM rp ORDER BY k;
SELECT * FROM rp1 ORDER BY k;
INSERT INTO rp VALUES (120, 'x');
INSERT INTO rp VALUES (20, 'y');
UPDATE rp SET v = 'z' WHERE true;
DELETE FROM rp WHERE v = 'c';
RESET ROLE;
SELECT * FROM rp ORDER BY k;
DROP POLICY lo ON rp;
SET ROLE rp_role;
SELECT count(*) FROM rp;
RESET ROLE;
DROP TABLE rp;
DROP ROLE rp_role;
SQL
# A hash over a nondeterministic collation hashes ICU's sort key, whose bytes change with ICU's version: compared only
# with an oracle on the ICU this one has (PostgreSQL's images link ICU 78).
icu_pg=$(pg_sql "SELECT collversion FROM pg_collation WHERE collname = 'und-x-icu'")
icu_us=$(sql_psql "$P" postgres postgres postgres "SELECT collversion FROM pg_collation WHERE collname = 'und-x-icu'")
if [ "$icu_pg" != "$icu_us" ]; then
    sed -i '/^-- @icu-sortkey-begin/,/^-- @icu-sortkey-end/d' "$T/script.sql"
    echo "  NOTE: the oracle's ICU collations are version $icu_pg, ours $icu_us: the hash over a sort key is not compared"
fi

run() { PGPASSWORD=postgres timeout 120 "$(psql_bin)" -X -e -v ON_ERROR_STOP=0 -v VERBOSITY=default \
            "host=127.0.0.1 port=$1 user=postgres dbname=postgres sslmode=disable" -f "$T/script.sql" 2>&1 |
            grep -vE '^LINE [0-9]+:|^ +\^$' | sed -E 's/^psql:[^:]+:[0-9]+: //'; }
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

# A key compared with a parameter prunes when the statement runs (Postgres' run-time pruning): a prepared plan reads
# only the leaves its value can be in, the others never run. Postgres plans these with the value known, so this is
# socketley's own EXPLAIN, not compared.
pruned() { printf '%s\n' "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) $1 \\bind $2 \\g" |
               PGPASSWORD=postgres timeout 30 "$(psql_bin)" -X -At "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1; }
for q in "SELECT * FROM pk WHERE a = \$1|11|3" "SELECT * FROM pk WHERE a < \$1|5|3" "SELECT * FROM pk WHERE \$1 <= a|21|3"; do
    IFS='|' read -r sql arg want <<<"$q"
    out=$(pruned "$sql" "$arg")
    got=$(grep -c 'never executed' <<<"$out")
    if [ "$got" = "$want" ]; then echo "  PASS: $sql with $arg reads only its leaves ($got of 4 never run)"
    else echo "$out" | sed 's/^/    /'; echo "  FAIL: $sql with $arg: $got leaves never run, want $want"; red=1; fi
done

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
              UNION ALL SELECT tableoid::regclass::text, a, b::text FROM u UNION ALL SELECT tableoid::regclass::text, a, bb FROM ex1
              UNION ALL SELECT tableoid::regclass::text, a, NULL FROM ex3 UNION ALL SELECT tableoid::regclass::text, b, a COLLATE \"C\" FROM cr
              UNION ALL SELECT tableoid::regclass::text, NULL, a COLLATE \"C\" FROM ch
              UNION ALL SELECT tableoid::regclass::text, NULL, a COLLATE \"C\" FROM cl
              ORDER BY 1, 2, 3" 2>&1; }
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
