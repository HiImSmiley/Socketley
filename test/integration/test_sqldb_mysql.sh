#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A sql runtime on MySQL's protocol (--protocol mysql, plan sqldb_P61 P2) driven by the mysql client: sign-in by
# caching_sha2_password (its full path over the RSA key, then its cache), databases as schemas, MySQL's CREATE TABLE
# with AUTO_INCREMENT and its keys, DESCRIBE, SHOW, LAST_INSERT_ID, ON DUPLICATE KEY UPDATE, REPLACE, UPDATE and
# DELETE with ORDER BY and LIMIT, SQL_CALC_FOUND_ROWS, autocommit, a failed statement rolled back alone inside a
# transaction, user and system variables, the zero date, and several statements in one packet. Every expected answer
# is what MySQL 8.4.7 (8.4.13 for the later cases) gave to the same client.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a sign-in that skips the secure-connection rule of the full path, a wrong password let in, a cache never used
#   * a MySQL name or function translated to another meaning, an error number or text other than MySQL's
#   * a key, a default or a type in DESCRIBE/SHOW INDEX unlike MySQL's (WordPress' dbDelta compares them)
#   * LAST_INSERT_ID or ROW_COUNT read before the statement before it ran, a FOUND_ROWS with the LIMIT
#   * autocommit=0 committing, a duplicate in a transaction rolling back the rows before it
#   * a packet's later statements run after an error, or its results out of order
#   * ON UPDATE CURRENT_TIMESTAMP set by an UPDATE that changed nothing, a row number other than the failing row's
#   * AUTO_INCREMENT behind an explicit value, REPLACE or ODKU counting other than MySQL, a number read as no truth
#   * foreign_key_checks=0 checking anyway, a dump's foreign key to a later table lost, an index InnoDB adds missing
#   * 'a' = 'A' compared by bytes under a _ci connection, a _bin column or COLLATE x_bin losing to a literal
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

MYSQL=$(command -v mysql)
[ -n "$MYSQL" ] || { echo "  SKIP: the mysql client is required"; exit 0; }

daemon_isolate sqldb_mysql
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2340))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the MySQL protocol with the mysql client ==="
sql_users "$T/users" u1 pw1 --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --protocol mysql --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }

# One session per call, its statements one per line as the client sends them; rows on one line, columns by |.
my() { timeout 30 "$MYSQL" --force -h127.0.0.1 -P"$P" -uu1 -ppw1 "$@" -N -B 2>&1 | grep -v 'Using a password' |
       sed 's/\t/|/g; s/ at line [0-9]*:/:/' | tr '\n' ' ' | sed 's/ $//'; }
q() { my --ssl-mode=DISABLED --get-server-public-key <<< "$(sed 's/; /;\n/g' <<< "$1;")"; }
# The text as one packet of several statements.
qm() { my --ssl-mode=DISABLED --get-server-public-key <<< "DELIMITER //
$1//"; }

up=""
for i in $(seq 1 100); do
    up=$(my --ssl-mode=DISABLED --get-server-public-key -e "SELECT 1")
    [ "$up" = 1 ] && break
    sleep 0.1
done

# ── sign-in ──────────────────────────────────────────────────────────────────
ok "$up" "1" "a full sign-in over the server's RSA key"
ok "$(my --ssl-mode=DISABLED -e 'SELECT CURRENT_USER()')" "u1@%" "the next one from the cache, without TLS or the key"
ok "$(timeout 30 "$MYSQL" -h127.0.0.1 -P"$P" -uu1 -pbad --ssl-mode=DISABLED --get-server-public-key -N -B -e 'SELECT 1' 2>&1 |
      grep -v 'Using a password' | sed "s/'u1'@'[^']*'/'u1'@HOST/")" \
   "ERROR 1045 (28000): Access denied for user 'u1'@HOST (using password: YES)" "a wrong password refused as MySQL refuses it"
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
for i in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$P") 2>/dev/null && break; sleep 0.1; done
ok "$(my --ssl-mode=DISABLED -e 'SELECT 1')" \
   "ERROR 2061 (HY000): Authentication plugin 'caching_sha2_password' reported error: Authentication requires secure connection." \
   "after a restart the cache is empty, and a full sign-in without TLS or the key is refused"

# ── statements ───────────────────────────────────────────────────────────────
ok "$(q "SELECT 1+1, 'a' 'b', CONCAT('x', 1, NULL) IS NULL, IFNULL(NULL, 'd'), 7 DIV 2, 7 MOD 3, 1 <=> NULL, NULL <=> NULL")" \
   "2|ab|1|d|3|1|0|1" "operators, adjacent strings, CONCAT with NULL, IFNULL, DIV, MOD, <=>"
ok "$(q "CREATE DATABASE shop")" \
   "" "CREATE DATABASE answers OK"
ok "$(q "SHOW DATABASES LIKE 'sho%'")" \
   "shop" "SHOW DATABASES LIKE"
ok "$(q "USE shop; CREATE TABLE items (id bigint unsigned NOT NULL AUTO_INCREMENT, name varchar(64) NOT NULL DEFAULT '', price decimal(10,2) DEFAULT NULL, active tinyint(1) NOT NULL DEFAULT 1, made datetime NOT NULL DEFAULT '2000-01-01 00:00:00', PRIMARY KEY (id), UNIQUE KEY name (name), KEY price (price)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")" \
   "" "CREATE TABLE with AUTO_INCREMENT, PRIMARY, UNIQUE and KEY, ENGINE and CHARSET"
ok "$(q "USE shop; SHOW TABLES")" \
   "items" "SHOW TABLES"
ok "$(q "USE shop; DESCRIBE items")" \
   "id|bigint unsigned|NO|PRI|NULL|auto_increment name|varchar(64)|NO|UNI|| price|decimal(10,2)|YES|MUL|NULL| active|tinyint(1)|NO||1| made|datetime|NO||2000-01-01 00:00:00|" "DESCRIBE: types, NULL, PRI/UNI/MUL, defaults, auto_increment"
ok "$(q "USE shop; SHOW INDEX FROM items")" \
   "items|0|PRIMARY|1|id|A|0|NULL|NULL||BTREE|||YES|NULL items|0|name|1|name|A|0|NULL|NULL||BTREE|||YES|NULL items|1|price|1|price|A|0|NULL|NULL|YES|BTREE|||YES|NULL" "SHOW INDEX names the keys as declared"
ok "$(q "USE shop; INSERT INTO items (name, price) VALUES ('apple', 1.50), ('pear', 2.25); SELECT LAST_INSERT_ID()")" \
   "1" "LAST_INSERT_ID is the first id of the last INSERT"
ok "$(q "USE shop; INSERT INTO items (name, price) VALUES ('apple', 9)")" \
   "ERROR 1062 (23000): Duplicate entry 'apple' for key 'items.name'" "a duplicate is MySQL's 1062 naming the table's key"
ok "$(q "USE shop; INSERT INTO items (name, price) VALUES ('apple', 9) ON DUPLICATE KEY UPDATE price = VALUES(price) + 1; SELECT name, price FROM items ORDER BY id")" \
   "apple|10.00 pear|2.25" "ON DUPLICATE KEY UPDATE with VALUES()"
ok "$(q "USE shop; REPLACE INTO items (id, name, price) VALUES (2, 'plum', 3); SELECT id, name, price, active FROM items ORDER BY id")" \
   "1|apple|10.00|1 2|plum|3.00|1" "REPLACE deletes the row with the same key first"
ok "$(q "USE shop; SELECT * FROM nothere")" \
   "ERROR 1146 (42S02): Table 'shop.nothere' doesn't exist" "an unknown table is 1146 with the database's name"
ok "$(q "USE shop; SELEC 1")" \
   "ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'SELEC 1' at line 1" "a syntax error is 1064 near the text"
ok "$(q "USE shop; INSERT INTO items (name, price) VALUES ('kiwi', 1), ('fig', 5), ('lime', 0.5); SELECT SQL_CALC_FOUND_ROWS name FROM items ORDER BY price LIMIT 1, 2; SELECT FOUND_ROWS()")" \
   "kiwi plum 5" "SQL_CALC_FOUND_ROWS counts the rows without LIMIT a,b"
ok "$(q "USE shop; UPDATE items SET price = price * 2 ORDER BY price DESC LIMIT 2; SELECT name, price FROM items ORDER BY id")" \
   "apple|20.00 plum|3.00 kiwi|1.00 fig|10.00 lime|0.50" "UPDATE with ORDER BY and LIMIT"
ok "$(q "USE shop; DELETE FROM items WHERE price < 2 ORDER BY id LIMIT 1; SELECT GROUP_CONCAT(name ORDER BY name SEPARATOR ',') FROM items")" \
   "apple,fig,lime,plum" "DELETE with ORDER BY and LIMIT, GROUP_CONCAT"
ok "$(q "USE shop; SET autocommit = 0; INSERT INTO items (name) VALUES ('grape'); ROLLBACK; SELECT COUNT(*) FROM items WHERE name = 'grape'")" \
   "0" "autocommit=0 opens a transaction that ROLLBACK undoes"
ok "$(q "USE shop; START TRANSACTION; INSERT INTO items (name) VALUES ('melon'); INSERT INTO items (name) VALUES ('melon'); COMMIT")" \
   "ERROR 1062 (23000): Duplicate entry 'melon' for key 'items.name'" "a duplicate inside a transaction"
ok "$(q "USE shop; SELECT COUNT(*) FROM items WHERE name = 'melon'")" \
   "1" "rolls back that statement alone: COMMIT keeps the row before it"
ok "$(q "SET @a = 5, @b = 'x'; SELECT @a + 1, @b, @nope")" \
   "6|x|NULL" "user variables, an unset one NULL"
ok "$(q "SELECT @@autocommit, @@sql_mode IS NOT NULL")" \
   "1|1" "system variables"
ok "$(q "USE shop; SELECT name, active, made FROM items WHERE name = 'melon'")" \
   "melon|1|2000-01-01 00:00:00" "tinyint(1) reads 1, a DEFAULT of a datetime"
ok "$(q "USE shop; SELECT name FROM items WHERE name LIKE 'P%' OR name REGEXP '^m' ORDER BY name")" \
   "melon plum" "LIKE without case, REGEXP"

# _ci and _bin: MySQL's default collation utf8mb4_0900_ai_ci ignores case and accents in =, LIKE, keys and order.
ok "$(q "CREATE DATABASE ci; USE ci; CREATE TABLE p (id int PRIMARY KEY, title varchar(20), body text, code varchar(10) COLLATE utf8mb4_bin, UNIQUE KEY (title)); INSERT INTO p VALUES (1,'Café au lait','Quokkas','AbC'),(2,'résumé','Ärger','abc'),(3,'Straße','x','ABC')")" \
   "" "a table of _ci texts and a _bin one"
ok "$(q "USE ci; SELECT id FROM p WHERE title = 'CAFE AU LAIT'; SELECT id FROM p WHERE title LIKE '%RESUME%'; SELECT id FROM p WHERE body LIKE '%quokka%'; SELECT id FROM p WHERE body = 'arger'; SELECT id FROM p WHERE title = 'strasse'")" \
   "1 2 1 2 3" "a _ci column compares and matches LIKE without case or accents, ß as ss"
ok "$(q "USE ci; SELECT id FROM p WHERE code = 'abc'; SELECT id FROM p WHERE code LIKE 'a%'; SELECT DISTINCT code FROM p ORDER BY code")" \
   "2 2 ABC AbC abc" "a _bin column compares, matches and sorts by its bytes"
ok "$(q "USE ci; INSERT INTO p VALUES (4,'CAFÉ AU LAIT','y','z'); INSERT INTO p VALUES (5,'abcdefghijklmnopqrstuvwxyz','y','z'); SELECT COUNT(*) FROM p")" \
   "ERROR 1062 (23000): Duplicate entry 'CAFÉ AU LAIT' for key 'p.title' ERROR 1406 (22001): Data too long for column 'title' at row 1 3" \
   "a UNIQUE key of a _ci column refuses another case and accent, a VARCHAR(n) its length"
ok "$(q "USE ci; SHOW FULL COLUMNS FROM p" | tr ' ' '\n' | cut -d'|' -f1-3 | tr '\n' ' ' | sed 's/ $//')" \
   "id|int|NULL title|varchar(20)|utf8mb4_0900_ai_ci body|text|utf8mb4_0900_ai_ci code|varchar(10)|utf8mb4_bin" \
   "SHOW FULL COLUMNS names each column's collation"
ok "$(q "USE ci; CREATE TABLE g (w varchar(10)); INSERT INTO g VALUES ('apple'),('APPLE'),('Äpple'),('pear'); SELECT COUNT(*) FROM g GROUP BY w ORDER BY 1; SELECT MAX(w) FROM g; SELECT COUNT(DISTINCT w) FROM g")" \
   "1 3 pear 2" "GROUP BY, MAX and COUNT(DISTINCT) of a _ci column"
ok "$(q "USE ci; ALTER TABLE g MODIFY w varchar(10) COLLATE utf8mb4_bin; SELECT COUNT(DISTINCT w) FROM g; SELECT w FROM g WHERE w = 'APPLE'")" \
   "4 APPLE" "MODIFY to a _bin collation compares by bytes from then on"
ok "$(q "USE ci; SELECT title FROM p ORDER BY title DESC; DROP DATABASE ci")" \
   "Straße résumé Café au lait" "ORDER BY a _ci column, accents ignored"
ok "$(q "SELECT DATE_FORMAT('2024-03-05 14:07:09', '%Y/%m/%d %H:%i:%s %W'), DATE_ADD('2024-01-31', INTERVAL 1 MONTH)")" \
   "2024/03/05 14:07:09 Tuesday|2024-02-29" "DATE_FORMAT, DATE_ADD with INTERVAL"
ok "$(q "USE shop; ALTER TABLE items ADD COLUMN note text; SHOW COLUMNS FROM items LIKE 'note'")" \
   "note|text|YES||NULL|" "ALTER TABLE ADD COLUMN, SHOW COLUMNS LIKE"
ok "$(q "USE shop; DROP TABLE items; SHOW TABLES")" \
   "" "DROP TABLE"
ok "$(q "DROP DATABASE shop")" \
   "" "DROP DATABASE"
ok "$(q "SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION'; CREATE DATABASE z; USE z; CREATE TABLE d (id int PRIMARY KEY, at datetime NOT NULL DEFAULT '0000-00-00 00:00:00'); INSERT INTO d (id) VALUES (1); SELECT id, at FROM d WHERE at = '0000-00-00 00:00:00'; DROP DATABASE z")" \
   "1|0000-00-00 00:00:00" "the zero date stored and found, under a sql_mode that allows it"
ok "$(qm "SELECT 1 AS a; SELECT 'two' AS b; SET @m = 3; SELECT @m")" \
   "1 two 3" "several statements in one packet, each its own result"
ok "$(qm "CREATE DATABASE w; USE w; CREATE TABLE x (id int AUTO_INCREMENT PRIMARY KEY, v int); INSERT INTO x (v) VALUES (10),(20); SELECT LAST_INSERT_ID(), ROW_COUNT(); SELEC 2; SELECT 'not reached'")" \
   "1|2 ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'SELEC 2; SELECT 'not reached'' at line 1" "one packet: LAST_INSERT_ID and ROW_COUNT of the statement before, nothing after an error"
ok "$(q "DROP DATABASE w")" \
   "" "DROP DATABASE of the packet's database"

ok "$(q "CREATE DATABASE dz; USE dz; CREATE TABLE t (id int, name varchar(9), v varchar(20)); INSERT INTO t VALUES (2,'b','10'),(1,'a','9'),(2,'c','x5'),(3,'d','1e2')")" \
   "" "a table of strings that read as numbers"
ok "$(q "USE dz; SET SESSION sql_mode = 'NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'; SELECT DISTINCT id FROM t ORDER BY name; SELECT DISTINCT id FROM t ORDER BY name DESC")" \
   "1 2 3 3 2 1" "without ONLY_FULL_GROUP_BY, DISTINCT sorts by what it does not select, each row by its first"
ok "$(q "USE dz; SELECT DISTINCT id FROM t ORDER BY name" | cut -c1-18)" \
   "ERROR 3065 (HY000)" "with it, that is MySQL's 3065"
ok "$(q "USE dz; SELECT id FROM t WHERE v < 50 ORDER BY id; SELECT v + 1 FROM t ORDER BY id, v; SELECT COUNT(*) FROM t WHERE v = 0")" \
   "1 2 2 10 11 1 101 1" "a string with a number compares and adds as the number it begins with"
ok "$(q "CREATE DATABASE du; USE du; CREATE TABLE n (a tinyint unsigned, b int unsigned, c year, e enum('x','y'), f char(3)); INSERT INTO n VALUES (255, 4294967295, 2024, 'y', 'ab'); SELECT * FROM n; INSERT INTO n (a) VALUES (256); INSERT INTO n (e) VALUES ('z'); DESCRIBE n; DROP DATABASE du")" \
   "255|4294967295|2024|y|ab ERROR 1264 (22003): Out of range value for column 'a' at row 1 ERROR 1265 (01000): Data truncated for column 'e' at row 1 a|tinyint unsigned|YES||NULL| b|int unsigned|YES||NULL| c|year|YES||NULL| e|enum('x','y')|YES||NULL| f|char(3)|YES||NULL|" "UNSIGNED, YEAR, ENUM and CHAR kept and held to their ranges"
ok "$(q "DROP DATABASE dz")" "" "DROP DATABASE dz"

# The rest of MySQL 8.4's behaviour: ON UPDATE, row numbers, AUTO_INCREMENT, truth of numbers, affected rows,
# foreign_key_checks and a dump's order, collations of literals, columns and COLLATE, TIMESTAMPDIFF, DO and INTO.
ok "$(q "CREATE DATABASE h2u; USE h2u; CREATE TABLE t (id int PRIMARY KEY, a int, b varchar(10), ts timestamp DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, d datetime(3) ON UPDATE CURRENT_TIMESTAMP(3), e datetime(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)); INSERT INTO t (id, a, b, ts, d, e) VALUES (1, 1, 'x', '2001-01-01 00:00:00', '2001-01-01 00:00:00.000', '2001-01-01 00:00:00.000000'), (2, 2, 'y', '2001-01-01 00:00:00', NULL, '2001-01-01 00:00:00'); UPDATE t SET a = 1 WHERE id = 1; SELECT ROW_COUNT(); SELECT id, ts, d, e FROM t ORDER BY id; UPDATE t SET b = 'X' WHERE id = 1; SELECT ROW_COUNT(); SELECT id, ts > '2020-01-01', d > '2020-01-01', e > '2020-01-01' FROM t ORDER BY id; UPDATE t SET a = 5, ts = '2002-02-02 00:00:00' WHERE id = 2; SELECT id, ts, d > '2020-01-01' FROM t WHERE id = 2")" \
   "0 1|2001-01-01 00:00:00|2001-01-01 00:00:00.000|2001-01-01 00:00:00.000000 2|2001-01-01 00:00:00|NULL|2001-01-01 00:00:00.000000 1 1|1|1|1 2|0|NULL|0 2|2002-02-02 00:00:00|1" "ON UPDATE CURRENT_TIMESTAMP is set when a row changes, not by an UPDATE that changes nothing or sets the column itself"
ok "$(q "USE h2u; INSERT INTO t (id, a) VALUES (2, 5) ON DUPLICATE KEY UPDATE a = VALUES(a); SELECT ROW_COUNT(), ts FROM t WHERE id = 2; INSERT INTO t (id, a) VALUES (2, 6) ON DUPLICATE KEY UPDATE a = VALUES(a); SELECT ROW_COUNT(), ts > '2020-01-01' FROM t WHERE id = 2")" \
   "0|2002-02-02 00:00:00 2|1" "ON DUPLICATE KEY UPDATE counts 0 for a row it leaves as it was and 2 for one it changes, ON UPDATE with it"
ok "$(q "USE h2u; DESCRIBE t; CREATE TABLE bad (x int ON UPDATE CURRENT_TIMESTAMP); CREATE TABLE bad2 (x datetime(3) ON UPDATE CURRENT_TIMESTAMP); ALTER TABLE t MODIFY d datetime(3); UPDATE t SET a = 9 WHERE id = 1; SELECT d > '2020-01-01' FROM t WHERE id = 1; SHOW CREATE TABLE t; DROP DATABASE h2u")" \
   "id|int|NO|PRI|NULL| a|int|YES||NULL| b|varchar(10)|YES||NULL| ts|timestamp|YES||CURRENT_TIMESTAMP|DEFAULT_GENERATED on update CURRENT_TIMESTAMP d|datetime(3)|YES||NULL|on update CURRENT_TIMESTAMP(3) e|datetime(6)|YES||CURRENT_TIMESTAMP(6)|DEFAULT_GENERATED on update CURRENT_TIMESTAMP(6) ERROR 1294 (HY000): Invalid ON UPDATE clause for 'x' column ERROR 1294 (HY000): Invalid ON UPDATE clause for 'x' column 1 t|CREATE TABLE \`t\` (\\n  \`id\` int NOT NULL,\\n  \`a\` int DEFAULT NULL,\\n  \`b\` varchar(10) DEFAULT NULL,\\n  \`ts\` timestamp NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,\\n  \`d\` datetime(3) DEFAULT NULL,\\n  \`e\` datetime(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),\\n  PRIMARY KEY (\`id\`)\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci" "DESCRIBE and SHOW CREATE TABLE show ON UPDATE, 1294 refuses it on a column it cannot be, MODIFY drops it"
ok "$(q "CREATE DATABASE h2r; USE h2r; CREATE TABLE r (a tinyint, s varchar(3)); INSERT INTO r VALUES (1, 'x'), (2, 'y'), (300, 'z'); INSERT INTO r VALUES (1, 'x'), (2, 'yyyy'); INSERT INTO r (a) VALUES (1), (2), (3), (-200); INSERT INTO r VALUES (1, 'a'), (2, 'b'); UPDATE r SET a = a * 100; UPDATE r SET s = CONCAT(s, REPEAT('z', a + 1)); CREATE TABLE e (x enum('a','b')); INSERT INTO e VALUES ('a'), ('c'); SELECT a, s FROM r ORDER BY a; DROP DATABASE h2r")" \
   "ERROR 1264 (22003): Out of range value for column 'a' at row 3 ERROR 1406 (22001): Data too long for column 's' at row 2 ERROR 1264 (22003): Out of range value for column 'a' at row 4 ERROR 1264 (22003): Out of range value for column 'a' at row 2 ERROR 1406 (22001): Data too long for column 's' at row 2 ERROR 1265 (01000): Data truncated for column 'x' at row 2 1|a 2|b" "1264, 1406 and 1265 name the row of a multi-row INSERT or UPDATE that does not fit"
ok "$(q "CREATE DATABASE h2a; USE h2a; CREATE TABLE a (id int AUTO_INCREMENT PRIMARY KEY, v int); INSERT INTO a (v) VALUES (1); INSERT INTO a (id, v) VALUES (100, 2); INSERT INTO a (v) VALUES (3); SELECT id FROM a ORDER BY id; INSERT INTO a (id, v) VALUES (50, 4); INSERT INTO a (v) VALUES (5); SELECT MAX(id), LAST_INSERT_ID() FROM a; INSERT INTO a VALUES (NULL, 6), (0, 7); SELECT id, v FROM a WHERE v > 5 ORDER BY id; SELECT LAST_INSERT_ID()")" \
   "1 100 101 102|102 103|6 104|7 103" "AUTO_INCREMENT goes on after an explicit greater value, and NULL or 0 take the next"
ok "$(q "USE h2a; SELECT 1 FROM a WHERE 5 LIMIT 1; SELECT IF(2, 'y', 'n'), NOT 5, 2 AND 3, 0 OR 7, 3 XOR 0; SELECT COUNT(*) FROM a WHERE v; SELECT COUNT(*) FROM a WHERE v - 1; SELECT 1 XOR 0, 1 XOR 1, NULL XOR 1, 1 XOR 0 XOR 1, 1 AND 0 XOR 1, (2 > 1) XOR (3 > 1), 1 XOR (0); SELECT COUNT(*) FROM a WHERE id XOR 1")" \
   "1 y|0|1|1|1 7 6 1|0|NULL|0|1|0|1 0" "a number in a boolean context is true when not 0, and XOR binds below AND"
ok "$(q "USE h2a; REPLACE INTO a (id, v) VALUES (1, 10); SELECT ROW_COUNT(); REPLACE INTO a (id, v) VALUES (7, 10); SELECT ROW_COUNT(); UPDATE a SET v = 10 WHERE id IN (1, 7); SELECT ROW_COUNT(); UPDATE a SET v = 11 WHERE id IN (1, 7, 100); SELECT ROW_COUNT(); INSERT INTO a (id, v) VALUES (1, 11) ON DUPLICATE KEY UPDATE v = VALUES(v); SELECT ROW_COUNT(); INSERT INTO a (id, v) VALUES (1, 12) ON DUPLICATE KEY UPDATE v = VALUES(v); SELECT ROW_COUNT(); DROP DATABASE h2a")" \
   "2 1 0 3 0 2" "REPLACE counts 2 for a row it replaces, UPDATE counts the rows it changed, not the ones it matched"
ok "$(q "CREATE DATABASE h2f; USE h2f; CREATE TABLE par (id int PRIMARY KEY); CREATE TABLE ch (id int PRIMARY KEY, p int, FOREIGN KEY (p) REFERENCES par(id)); SET foreign_key_checks = 0; INSERT INTO ch VALUES (1, 99); SET foreign_key_checks = 1; SELECT * FROM ch; INSERT INTO ch VALUES (2, 98); INSERT INTO par VALUES (1); INSERT INTO ch VALUES (3, 1); DELETE FROM par; DELETE FROM ch; DROP TABLE par; SET foreign_key_checks = 0; DROP TABLE par; SET foreign_key_checks = 1; DROP DATABASE h2f")" \
   "1|99 ERROR 1452 (23000): Cannot add or update a child row: a foreign key constraint fails (\`h2f\`.\`ch\`, CONSTRAINT \`ch_ibfk_1\` FOREIGN KEY (\`p\`) REFERENCES \`par\` (\`id\`)) ERROR 1451 (23000): Cannot delete or update a parent row: a foreign key constraint fails (\`h2f\`.\`ch\`, CONSTRAINT \`ch_ibfk_1\` FOREIGN KEY (\`p\`) REFERENCES \`par\` (\`id\`)) ERROR 3730 (HY000): Cannot drop table 'par' referenced by a foreign key constraint 'ch_ibfk_1' on table 'ch'." "foreign_key_checks=0 lets a row and a DROP TABLE past their foreign key, and 1451/1452 read as MySQL's"
ok "$(q "CREATE DATABASE h2d; USE h2d; SET FOREIGN_KEY_CHECKS = 0; CREATE TABLE kid (id int PRIMARY KEY, p int, CONSTRAINT kid_fk FOREIGN KEY (p) REFERENCES mom (id) ON DELETE CASCADE); INSERT INTO kid VALUES (1, 5); CREATE TABLE mom (id int PRIMARY KEY); SET FOREIGN_KEY_CHECKS = 1; INSERT INTO kid VALUES (2, 6); INSERT INTO mom VALUES (6); INSERT INTO kid VALUES (2, 6); DELETE FROM mom WHERE id = 6; SELECT id FROM kid ORDER BY id; SET FOREIGN_KEY_CHECKS = 0; DROP TABLE mom; CREATE TABLE mom (id int PRIMARY KEY); SET FOREIGN_KEY_CHECKS = 1; INSERT INTO kid VALUES (3, 7); SHOW CREATE TABLE kid")" \
   "ERROR 1452 (23000): Cannot add or update a child row: a foreign key constraint fails (\`h2d\`.\`kid\`, CONSTRAINT \`kid_fk\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`) ON DELETE CASCADE) 1 ERROR 1452 (23000): Cannot add or update a child row: a foreign key constraint fails (\`h2d\`.\`kid\`, CONSTRAINT \`kid_fk\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`) ON DELETE CASCADE) kid|CREATE TABLE \`kid\` (\\n  \`id\` int NOT NULL,\\n  \`p\` int DEFAULT NULL,\\n  PRIMARY KEY (\`id\`),\\n  KEY \`kid_fk\` (\`p\`),\\n  CONSTRAINT \`kid_fk\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`) ON DELETE CASCADE\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci" "a dump's order: a foreign key to a table made later holds once it is there, and again after that table is dropped and made anew"
ok "$(q "USE h2d; CREATE TABLE mom2 (a int, b int, PRIMARY KEY (a, b)); CREATE TABLE bad (q int, FOREIGN KEY (q) REFERENCES mom2 (b)); CREATE TABLE k1 (id int PRIMARY KEY, p int, q int, FOREIGN KEY (p) REFERENCES mom (id), FOREIGN KEY (q, p) REFERENCES mom2 (a, b), KEY qq (q, p, id), FOREIGN KEY (id) REFERENCES mom (id), CONSTRAINT nm FOREIGN KEY fkidx (p) REFERENCES mom(id)); SHOW CREATE TABLE k1; CREATE TABLE k2 (id int, p int UNIQUE, FOREIGN KEY (p) REFERENCES mom (id), FOREIGN KEY (id) REFERENCES mom (id) ON DELETE SET NULL ON UPDATE CASCADE); SHOW CREATE TABLE k2; CREATE TABLE c2 (id int PRIMARY KEY, p int REFERENCES mom (id)); INSERT INTO c2 VALUES (1, 99); SELECT COUNT(*) FROM c2; DROP DATABASE h2d")" \
   "ERROR 6125 (HY000): Failed to add the foreign key constraint. Missing unique key for constraint 'bad_ibfk_1' in the referenced table 'mom2' k1|CREATE TABLE \`k1\` (\\n  \`id\` int NOT NULL,\\n  \`p\` int DEFAULT NULL,\\n  \`q\` int DEFAULT NULL,\\n  PRIMARY KEY (\`id\`),\\n  KEY \`qq\` (\`q\`,\`p\`,\`id\`),\\n  KEY \`nm\` (\`p\`),\\n  CONSTRAINT \`k1_ibfk_1\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`),\\n  CONSTRAINT \`k1_ibfk_2\` FOREIGN KEY (\`q\`, \`p\`) REFERENCES \`mom2\` (\`a\`, \`b\`),\\n  CONSTRAINT \`k1_ibfk_3\` FOREIGN KEY (\`id\`) REFERENCES \`mom\` (\`id\`),\\n  CONSTRAINT \`nm\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`)\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci k2|CREATE TABLE \`k2\` (\\n  \`id\` int DEFAULT NULL,\\n  \`p\` int DEFAULT NULL,\\n  UNIQUE KEY \`p\` (\`p\`),\\n  KEY \`id\` (\`id\`),\\n  CONSTRAINT \`k2_ibfk_1\` FOREIGN KEY (\`p\`) REFERENCES \`mom\` (\`id\`),\\n  CONSTRAINT \`k2_ibfk_2\` FOREIGN KEY (\`id\`) REFERENCES \`mom\` (\`id\`) ON DELETE SET NULL ON UPDATE CASCADE\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci 1" "a foreign key gets its index where no key starts with its columns, named as InnoDB names it, and a column's own REFERENCES makes none"
ok "$(q "SELECT 'a' = 'A', 'a' = 'á', 'a' < 'B', 'ß' = 'ss', CONCAT('a','b') = 'AB', 'abc' LIKE 'A%', STRCMP('a', 'A'), STRCMP('a', 'b'), 'a' IN ('A'), 'b' BETWEEN 'A' AND 'C'; SELECT MAX(x) FROM (SELECT 'a' AS x UNION SELECT 'B') q; SELECT x FROM (SELECT 'b' AS x UNION SELECT 'A' UNION SELECT 'c') q ORDER BY x; SELECT COUNT(*) FROM (SELECT 'a' AS x UNION SELECT 'A') q; SET collation_connection = utf8mb4_bin; SELECT 'a' = 'A', @@collation_connection; SET NAMES utf8mb4; SELECT 'a' = 'A', @@collation_connection; SET NAMES utf8mb4 COLLATE utf8mb4_bin; SELECT 'a' = 'A', @@collation_connection")" \
   "1|1|1|1|1|1|0|-1|1|1 B A b c 1 0|utf8mb4_bin 1|utf8mb4_0900_ai_ci 0|utf8mb4_bin" "two literals compare by the connection's collation, utf8mb4_0900_ai_ci unless SET NAMES or collation_connection say otherwise"
ok "$(q "CREATE DATABASE h2c; USE h2c; CREATE TABLE w (id int PRIMARY KEY, name varchar(20), code varchar(10) COLLATE utf8mb4_bin, KEY (name)); INSERT INTO w VALUES (1, 'Alpha', 'Ab'), (2, 'beta', 'ab'), (3, 'ALPINE', 'AB'), (4, 'gamma', 'x'), (5, 'alpha', 'aB'); SELECT id FROM w WHERE CONCAT(name, '') = 'ALPHA' ORDER BY id; SELECT id FROM w WHERE code = 'ab'; SELECT id FROM w WHERE CONCAT(code, '') = 'ab'; SELECT id FROM w WHERE UPPER(code) = 'ab'; SELECT id FROM w WHERE LOWER(code) = 'ab' ORDER BY id; SELECT id FROM w WHERE name COLLATE utf8mb4_bin = 'alpha'; SELECT id FROM w WHERE name = 'ALPHA' COLLATE utf8mb4_bin; SELECT id FROM w WHERE code = CONCAT('a', 'B'); SELECT 'a' COLLATE utf8mb4_bin = 'A', 'a' = 'A' COLLATE utf8mb4_0900_ai_ci, BINARY 'a' = 'A'; SELECT COUNT(DISTINCT name), COUNT(DISTINCT code), COUNT(DISTINCT name COLLATE utf8mb4_bin) FROM w")" \
   "1 5 2 2 1 2 3 5 5 5 0|1|0 4|5|5" "a column's collation wins over a literal's, through the functions over it, and an explicit COLLATE or BINARY over both"
ok "$(q "USE h2c; INSERT INTO w VALUES (11, 'älpler', 'x'), (12, 'alp_x', 'x'), (13, 'alp%y', 'x'); SELECT id FROM w WHERE name LIKE 'alp%' ORDER BY id; SELECT id FROM w WHERE name LIKE 'ALP\\_%' ORDER BY id; SELECT id FROM w WHERE name LIKE 'alp\\%%'; SELECT id FROM w WHERE name NOT LIKE 'a%' ORDER BY id")" \
   "1 3 5 11 12 13 12 13 2 4" "LIKE with a prefix on a _ci column finds what MySQL finds, accents and escapes too"
ok "$(q "USE h2c; CREATE TABLE ai (id int AUTO_INCREMENT PRIMARY KEY); INSERT INTO ai VALUES (NULL), (NULL); TRUNCATE TABLE ai; INSERT INTO ai VALUES (NULL); SELECT id FROM ai; TRUNCATE w; SELECT COUNT(*) FROM w; DROP DATABASE h2c")" \
   "1 0" "TRUNCATE TABLE empties a table and starts its AUTO_INCREMENT again"
ok "$(q "SELECT TIMESTAMPDIFF(MONTH, '2024-01-31', '2024-02-29'), TIMESTAMPDIFF(MONTH, '2024-01-31', '2024-03-31'), TIMESTAMPDIFF(DAY, '2024-03-01 10:00', '2024-02-28 11:00'), TIMESTAMPDIFF(YEAR, '2000-02-29', '2024-02-28'), TIMESTAMPADD(MINUTE, 90, '2024-01-01 00:00:00'), TIMESTAMPADD(SQL_TSI_DAY, 1, '2024-02-28'); SELECT TIMESTAMPDIFF(MICROSECOND, NOW(), NOW(6)) >= 0, TIMESTAMPDIFF(MICROSECOND, CURRENT_TIMESTAMP(2), NOW(6)) >= 0, TIMESTAMPDIFF(MICROSECOND, CURTIME(), CURTIME(6)) >= 0, TIMESTAMPDIFF(MICROSECOND, UTC_TIMESTAMP(), UTC_TIMESTAMP(6)) >= 0; BEGIN; SELECT NOW(6) INTO @n1; DO SLEEP(0.02); SELECT NOW(6) > @n1; COMMIT")" \
   "0|2|-1|23|2024-01-01 01:30:00|2024-02-29 1|1|1|1 1" "TIMESTAMPDIFF and TIMESTAMPADD count whole units as MySQL does, NOW() is the statement's time cut to its digits"
ok "$(q "CREATE DATABASE h2i; USE h2i; CREATE TABLE t (id int); INSERT INTO t VALUES (1), (2); DO 1 + 1; SELECT 3, 'x' INTO @p, @q; SELECT @p, @q; SELECT id INTO @r FROM t ORDER BY id; SELECT @r; SELECT id INTO @r FROM t WHERE id = 99; SELECT @r; SELECT 1, 2 INTO @x; DROP DATABASE h2i")" \
   "3|x ERROR 1172 (42000): Result consisted of more than one row 1 1 ERROR 1222 (21000): The used SELECT statements have a different number of columns" "DO runs and drops its values, SELECT ... INTO sets user variables, 1172 for more than one row after the first is set"
ok "$(q "CREATE DATABASE h2x; USE h2x; CREATE TABLE w (id int PRIMARY KEY, name varchar(20), KEY nk (name)); INSERT INTO w WITH RECURSIVE s (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 200) SELECT n, CONCAT('n', n) FROM s; INSERT INTO w VALUES (201, 'Alpha'), (202, 'alpine'), (203, 'ALPS'); EXPLAIN SELECT id FROM w WHERE name LIKE 'Alp%'; SELECT id FROM w WHERE name LIKE 'Alp%' ORDER BY id; DROP DATABASE h2x" | sed 's/|NULL|[0-9]*|100.00|/|NULL|n|100.00|/')" \
   "1|SIMPLE|w|NULL|range|nk|nk|83|NULL|n|100.00|Using where; Using index 201 202 203" "LIKE with a prefix on a _ci column reads a range of its index (MySQL counts the rows its index holds, we estimate them)"

ok "$(q "CREATE DATABASE h2w; USE h2w; CREATE TABLE r (a tinyint, s varchar(3)); INSERT INTO r VALUES (1, 'a'), (2, 'b'), (3, 'c'); UPDATE r SET s = 'long' WHERE a = 2; UPDATE r SET a = a * 100 WHERE a >= 2; UPDATE r SET s = CONCAT(s, 'xyz') WHERE a = 3; CREATE TABLE k (id int PRIMARY KEY, a tinyint); INSERT INTO k VALUES (1, 1), (5, 2), (9, 3); UPDATE k SET a = 200 WHERE id = 9; UPDATE k SET a = a + 125 WHERE id > 1; UPDATE k SET a = a + 125 WHERE a > 1; SELECT a, s FROM r ORDER BY a; SELECT id, a FROM k ORDER BY id; DROP DATABASE h2w")" \
   "ERROR 1406 (22001): Data too long for column 's' at row 2 ERROR 1264 (22003): Out of range value for column 'a' at row 2 ERROR 1406 (22001): Data too long for column 's' at row 3 ERROR 1264 (22003): Out of range value for column 'a' at row 1 ERROR 1264 (22003): Out of range value for column 'a' at row 2 ERROR 1264 (22003): Out of range value for column 'a' at row 3 1|a 2|b 3|c 1|1 5|2 9|3" "1264 and 1406 in an UPDATE name the row among those it read, the ones WHERE passed over too"
ok "$(q "CREATE DATABASE h2k; USE h2k; CREATE TABLE p (id int PRIMARY KEY, b int, UNIQUE KEY (b)); CREATE TABLE c (id int PRIMARY KEY, p int, q int, r int, s int, KEY kr (r, s), FOREIGN KEY (s) REFERENCES p (id)); ALTER TABLE c ADD FOREIGN KEY (p) REFERENCES p (id); ALTER TABLE c ADD CONSTRAINT FOREIGN KEY (q) REFERENCES p (id) ON DELETE CASCADE; ALTER TABLE c ADD CONSTRAINT nm FOREIGN KEY (q) REFERENCES p (b); ALTER TABLE c ADD FOREIGN KEY fx (s, r) REFERENCES p (id, b); ALTER TABLE c ADD FOREIGN KEY (r) REFERENCES p (id), ADD FOREIGN KEY (id) REFERENCES p (id); SHOW CREATE TABLE c; CREATE TABLE d (id int PRIMARY KEY, x int, y int); ALTER TABLE d ADD CONSTRAINT d_ibfk_9 FOREIGN KEY (x) REFERENCES p (id); ALTER TABLE d ADD FOREIGN KEY fy (y) REFERENCES p (id); SHOW CREATE TABLE d; DROP DATABASE h2k")" \
   "ERROR 6125 (HY000): Failed to add the foreign key constraint. Missing unique key for constraint 'c_ibfk_4' in the referenced table 'p' c|CREATE TABLE \`c\` (\\n  \`id\` int NOT NULL,\\n  \`p\` int DEFAULT NULL,\\n  \`q\` int DEFAULT NULL,\\n  \`r\` int DEFAULT NULL,\\n  \`s\` int DEFAULT NULL,\\n  PRIMARY KEY (\`id\`),\\n  KEY \`kr\` (\`r\`,\`s\`),\\n  KEY \`s\` (\`s\`),\\n  KEY \`p\` (\`p\`),\\n  KEY \`nm\` (\`q\`),\\n  CONSTRAINT \`c_ibfk_1\` FOREIGN KEY (\`s\`) REFERENCES \`p\` (\`id\`),\\n  CONSTRAINT \`c_ibfk_2\` FOREIGN KEY (\`p\`) REFERENCES \`p\` (\`id\`),\\n  CONSTRAINT \`c_ibfk_3\` FOREIGN KEY (\`q\`) REFERENCES \`p\` (\`id\`) ON DELETE CASCADE,\\n  CONSTRAINT \`c_ibfk_4\` FOREIGN KEY (\`r\`) REFERENCES \`p\` (\`id\`),\\n  CONSTRAINT \`c_ibfk_5\` FOREIGN KEY (\`id\`) REFERENCES \`p\` (\`id\`),\\n  CONSTRAINT \`nm\` FOREIGN KEY (\`q\`) REFERENCES \`p\` (\`b\`)\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci d|CREATE TABLE \`d\` (\\n  \`id\` int NOT NULL,\\n  \`x\` int DEFAULT NULL,\\n  \`y\` int DEFAULT NULL,\\n  PRIMARY KEY (\`id\`),\\n  KEY \`d_ibfk_9\` (\`x\`),\\n  KEY \`fy\` (\`y\`),\\n  CONSTRAINT \`d_ibfk_10\` FOREIGN KEY (\`y\`) REFERENCES \`p\` (\`id\`),\\n  CONSTRAINT \`d_ibfk_9\` FOREIGN KEY (\`x\`) REFERENCES \`p\` (\`id\`)\\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci" "ALTER TABLE ADD FOREIGN KEY names an unnamed one <table>_ibfk_<n> past the highest and indexes its columns where no key starts with them"
ok "$(q "CREATE DATABASE h2z; USE h2z; CREATE TABLE a (id int AUTO_INCREMENT PRIMARY KEY, v int); INSERT INTO a (v) VALUES (1), (2); UPDATE a SET id = 10 WHERE id = 2; INSERT INTO a (v) VALUES (3); SELECT id FROM a ORDER BY id; UPDATE a SET id = id + 5 WHERE v = 3; INSERT INTO a (v) VALUES (4); SELECT id, v FROM a ORDER BY id; UPDATE a SET id = 0 WHERE v = 1; SELECT id FROM a ORDER BY id; UPDATE a SET id = 5 WHERE v = 4; INSERT INTO a (v) VALUES (5); SELECT MAX(id), LAST_INSERT_ID() FROM a; DROP DATABASE h2z")" \
   "1 10 11 1|1 10|2 16|3 17|4 0 10 16 17 18|18" "an UPDATE of an AUTO_INCREMENT column to a greater value moves the counter past it, 0 stays 0"
ok "$(q "CREATE DATABASE h2e; USE h2e; CREATE TABLE w (id int PRIMARY KEY, name varchar(20), v int, KEY nk (name)); INSERT INTO w VALUES (1, 'a', 1), (2, 'b', 2), (3, 'c', 3), (4, 'd', 4); ANALYZE TABLE w; EXPLAIN SELECT * FROM w; EXPLAIN SELECT * FROM w WHERE id = 2; EXPLAIN SELECT * FROM w WHERE v = 3; EXPLAIN SELECT 1; EXPLAIN SELECT * FROM w ORDER BY v; EXPLAIN UPDATE w SET v = 1 WHERE id = 1; EXPLAIN FORMAT=TRADITIONAL SELECT * FROM w WHERE id = 3; CREATE TABLE b (id int PRIMARY KEY, name varchar(20), v int NOT NULL, KEY nk (name), KEY vk (v)); INSERT INTO b WITH RECURSIVE s (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM s WHERE n < 200) SELECT n, CONCAT('n', n), n FROM s; ANALYZE TABLE b; EXPLAIN SELECT id FROM b WHERE name = 'n7'; EXPLAIN SELECT * FROM b WHERE name = 'n7'; EXPLAIN SELECT * FROM b WHERE v = 7; EXPLAIN SELECT * FROM b WHERE id BETWEEN 5 AND 9; EXPLAIN SELECT * FROM b WHERE v BETWEEN 5 AND 9; EXPLAIN SELECT * FROM b WHERE id IN (3, 4); EXPLAIN DELETE FROM b WHERE id = 3; DROP DATABASE h2e")" \
   "h2e.w|analyze|status|OK 1|SIMPLE|w|NULL|ALL|NULL|NULL|NULL|NULL|4|100.00|NULL 1|SIMPLE|w|NULL|const|PRIMARY|PRIMARY|4|const|1|100.00|NULL 1|SIMPLE|w|NULL|ALL|NULL|NULL|NULL|NULL|4|25.00|Using where 1|SIMPLE|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|NULL|No tables used 1|SIMPLE|w|NULL|ALL|NULL|NULL|NULL|NULL|4|100.00|Using filesort 1|UPDATE|w|NULL|range|PRIMARY|PRIMARY|4|const|1|100.00|Using where 1|SIMPLE|w|NULL|const|PRIMARY|PRIMARY|4|const|1|100.00|NULL h2e.b|analyze|status|OK 1|SIMPLE|b|NULL|ref|nk|nk|83|const|1|100.00|Using index 1|SIMPLE|b|NULL|ref|nk|nk|83|const|1|100.00|NULL 1|SIMPLE|b|NULL|ref|vk|vk|4|const|1|100.00|NULL 1|SIMPLE|b|NULL|range|PRIMARY|PRIMARY|4|NULL|5|100.00|Using where 1|SIMPLE|b|NULL|range|vk|vk|4|NULL|5|100.00|Using index condition 1|SIMPLE|b|NULL|range|PRIMARY|PRIMARY|4|NULL|2|100.00|Using where 1|DELETE|b|NULL|range|PRIMARY|PRIMARY|4|const|1|100.00|Using where" "EXPLAIN answers with MySQL's table: the access, the key and its length, the rows and what Extra says"
ok "$(q "CREATE DATABASE h2t; USE h2t; CREATE TABLE d (d date, t datetime); INSERT INTO d VALUES ('2024-01-31', '2024-01-31 10:00:00'); SELECT DATE_ADD(d, INTERVAL 1 DAY), DATE_ADD(d, INTERVAL 1 MONTH), DATE_SUB(d, INTERVAL 1 WEEK), DATE_ADD(d, INTERVAL 1 HOUR), ADDDATE(d, 3), SUBDATE(d, 1), TIMESTAMPADD(DAY, 1, d), TIMESTAMPADD(MINUTE, 1, d), DATE_ADD(d, INTERVAL '1-2' YEAR_MONTH), DATE_ADD(t, INTERVAL 1 DAY), DATE_ADD(d, INTERVAL 2 QUARTER) FROM d; SELECT DATE_ADD(d, INTERVAL '1 2' DAY_HOUR), DATE_SUB(t, INTERVAL '1:30' HOUR_MINUTE), DATE_ADD(t, INTERVAL '-1 1:1:1.25' DAY_MICROSECOND), DATE_ADD(t, INTERVAL '1.5' SECOND_MICROSECOND), DATE_ADD('2024-01-01', INTERVAL '1:10' DAY_SECOND), DATE_ADD('2024-01-31', INTERVAL '1-1' YEAR_MONTH) FROM d; SELECT d FROM d WHERE DATE_ADD(d, INTERVAL 1 DAY) = '2024-02-01'; DROP DATABASE h2t")" \
   "2024-02-01|2024-02-29|2024-01-24|2024-01-31 01:00:00|2024-02-03|2024-01-30|2024-02-01|2024-01-31 00:01:00|2025-03-31|2024-02-01 10:00:00|2024-07-31 2024-02-01 02:00:00|2024-01-31 08:30:00|2024-01-30 08:58:58.750000|2024-01-31 10:00:01.500000|2024-01-01 00:01:10|2025-02-28 2024-01-31" "DATE_ADD, DATE_SUB, ADDDATE and TIMESTAMPADD keep a DATE column a DATE by whole days or more, and INTERVAL takes units of several fields"
ok "$(q "CREATE DATABASE h2s; USE h2s; CREATE TABLE w (id int PRIMARY KEY, a varchar(10), b varchar(10) COLLATE utf8mb4_bin); INSERT INTO w VALUES (1, 'Ab', 'Ab'), (2, 'ab', 'ab'), (3, 'B', 'B'); SELECT id FROM w WHERE CAST(b AS CHAR) = 'ab' ORDER BY id; SELECT COUNT(DISTINCT CAST(b AS CHAR)), COUNT(DISTINCT CAST(a AS CHAR)) FROM w; SELECT GROUP_CONCAT(id ORDER BY CAST(b AS CHAR), id) FROM w; SELECT id FROM w WHERE CAST(b AS CHAR) IN ('AB') ORDER BY id; SELECT id FROM w WHERE CAST(b AS CHAR(5)) LIKE 'a%' ORDER BY id; SELECT MAX(CAST(b AS CHAR)), MAX(CONVERT(b, CHAR)) FROM w; SET NAMES utf8mb4 COLLATE utf8mb4_bin; SELECT COUNT(DISTINCT CAST(a AS CHAR)) FROM w; SELECT id FROM w WHERE CAST(a AS CHAR) LIKE 'a%' ORDER BY id; SELECT GROUP_CONCAT(id ORDER BY CAST(a AS CHAR), id) FROM w; SET NAMES utf8mb4; DROP DATABASE h2s")" \
   "1 2 2|2 1,2,3 1 2 1 2 B|B 3 2 1,3,2" "CAST(x AS CHAR) takes the connection's collation, not its column's"
# MySQL 8.4.7 answered each of these (generated with gen.py): case of names, arithmetic, functions, locks.
ok "$(q "CREATE DATABASE h2c; USE h2c; CREATE TABLE T1 (Id int, Name varchar(9), KEY kn (NAME)); INSERT INTO T1 (ID, name) VALUES (1, 'a'), (2, 'b'); SELECT id, NAME, T1.Id FROM T1 ORDER BY ID; UPDATE T1 SET NAME = 'c' WHERE ID = 1; SELECT a.ID, b.nAmE FROM T1 a JOIN T1 b USING (iD) ORDER BY 1; SELECT id AS Q FROM T1 ORDER BY q; SELECT Name, count(*) FROM T1 GROUP BY NAME ORDER BY 1; ALTER TABLE T1 ADD COLUMN id2 int; ALTER TABLE T1 ADD COLUMN ID2 int; ALTER TABLE T1 DROP COLUMN ID2; ALTER TABLE T1 RENAME COLUMN NAME TO nm; SELECT * FROM T1 ORDER BY 1; DROP DATABASE h2c")" \
   "1|a|1 2|b|2 1|c 2|b 1 2 b|1 c|1 ERROR 1060 (42S21): Duplicate column name 'ID2' 1|c 2|b" "column names compare without case in every clause, DDL included, as MySQL's do"
ok "$(q "SELECT 7/2, 1/3, 10/4, 7.5/2, 1.25/3, 1e0/3, 5/0, 5 DIV 0, 5 MOD 0, 7 DIV 2, -7 DIV 2, 7.9 DIV 2, 1/3*3, 2/3, 1/3+1/3, 1/3 = 0.3333, 10/3/3, 7 DIV 2 * 3, 1 + 7 DIV 2, 7.5 MOD 2, -7 MOD 2, 7 % 0, 2.5 DIV 0.5, 9 DIV 2.5, '7'/2, 7 DIV -2, 1.25*1.5, 0.1+0.25")" \
   "3.5000|0.3333|2.5000|3.75000|0.416667|0.3333333333333333|NULL|NULL|NULL|3|-3|3|1.0000|0.6667|0.6667|0|1.11111111|9|4|1.5|-1|NULL|5|3|3.5|-3|1.875|0.35" "/ gives a DECIMAL of the dividend's scale plus four kept in words of nine digits, DIV and MOD truncate, a zero divisor gives NULL"
ok "$(q "CREATE DATABASE h2a; USE h2a; CREATE TABLE a (i int, d decimal(5,2), f double); INSERT INTO a VALUES (1, 1.10, 1), (2, 2.25, 2), (4, 3.5, 3); SELECT AVG(i), AVG(d), AVG(f), SUM(i)/COUNT(*), AVG(i)*2, AVG(d)*3, SUM(d)/3, SUM(d) FROM a; SELECT d/3, d*2, d+1, d*d, i/d FROM a ORDER BY d; UPDATE a SET i = i / 0 WHERE i = 1; INSERT INTO a (i) VALUES (1/0); SELECT count(*), SUM(i) FROM a; DROP DATABASE h2a")" \
   "2.3333|2.283333|2|2.3333|4.6667|6.850000|2.283333|6.85 0.366667|2.20|2.10|1.2100|0.9091 0.750000|4.50|3.25|5.0625|0.8889 1.166667|7.00|4.50|12.2500|1.1429 ERROR 1365 (22012): Division by 0 ERROR 1365 (22012): Division by 0 3|7" "AVG keeps four digits more than its column, sums and products the scale of their parts, and a write dividing by zero is 1365"
ok "$(q "SELECT CAST('12abc' AS SIGNED), CAST(2.5 AS SIGNED), CAST(3.5 AS SIGNED), CAST(-2.5 AS SIGNED), CAST('-3' AS UNSIGNED), CAST(1e30 AS SIGNED), CAST('x' AS SIGNED), CAST(' 7' AS SIGNED), CAST(2.5e0 AS SIGNED), CAST(-2.5 AS UNSIGNED), CAST(-3 AS UNSIGNED), CAST(1e30 AS UNSIGNED), CAST('1e3' AS SIGNED), CAST('99999999999999999999' AS SIGNED), CAST('-99999999999999999999' AS UNSIGNED), CAST('0x1A' AS SIGNED), CAST(DATE '2024-01-02' AS SIGNED), CAST(TIMESTAMP '2024-01-02 03:04:05' AS SIGNED), CAST(12.5 AS SIGNED), CAST(NULL AS SIGNED), CAST('  -12.9x' AS SIGNED), CAST(-0.4 AS UNSIGNED), CAST(1.5e0 AS UNSIGNED), CAST(-1.5e0 AS UNSIGNED)")" \
   "12|3|4|-3|18446744073709551613|9223372036854775807|0|7|2|18446744073709551613|18446744073709551613|9223372036854775807|1|-1|9223372036854775808|0|20240102|20240102030405|13|NULL|-12|0|2|18446744073709551614" "CAST AS SIGNED and UNSIGNED read a text's leading digits, round a number and clamp as MySQL does"
ok "$(q "SELECT ELT(2, 'a', 'b', 'c'), ELT(5, 'a'), FIELD('b', 'a', 'b'), FIELD('z', 'a'), MAKE_SET(5, 'a', 'b', 'c'), MAKE_SET(3, 'a', NULL, 'c'), EXPORT_SET(5, 'Y', 'N', ',', 4), EXPORT_SET(6, '1', '0'), INSERT('Quadratic', 3, 4, 'What'), INSERT('Quadratic', -1, 4, 'What'), INSERT('Quadratic', 3, 100, 'What'), QUOTE('Don''t'), QUOTE(NULL), SOUNDEX('Robert'), SOUNDEX('Tymczak'), SOUNDEX('Ashcraft'), SOUNDEX('Hello world'), ORD('2'), ORD('é'), SUBSTRING('Quadratically', -3, 2), SUBSTRING('Quadratically', 0), MID('Quadratically', 5, 6), SUBSTR('abc', 2), SUBSTRING('Sakila' FROM -4 FOR 2)")" \
   "b|NULL|2|0|a,c|a|Y,N,Y,N|0,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0|QuWhattic|Quadratic|QuWhat|'Don\\\\'t'|NULL|R163|T520|A2613|H4643|50|50089|ll||ratica|bc|ki" "MySQL's string functions: ELT, FIELD, MAKE_SET, EXPORT_SET, INSERT, QUOTE, SOUNDEX, ORD, SUBSTRING from the end"
ok "$(q "SELECT HEX(255), HEX('abc'), HEX(-1), HEX(1.5), UNHEX('616263'), UNHEX('zz'), CONV('a', 16, 2), CONV(-17, 10, -18), CONV('zz', 36, 10), CONV(255, 10, 16), BIN(12), OCT(12), FORMAT(12332.123456, 4), FORMAT(12332.2, 0), FORMAT(-1234567.891, 2), FORMAT(0.5, 0), LOG2(65536), LOG2(0), LN(0), LOG(10, 100), LOG(-1), LOG10(1000), TO_BASE64('abc'), FROM_BASE64('YWJj'), FROM_BASE64('@@'), INET_ATON('10.0.5.9'), INET_ATON('127.1'), INET_ATON('1.2.3.256'), INET_NTOA(167773449), INET_NTOA(-1)")" \
   "FF|616263|FFFFFFFFFFFFFFFF|2|abc|NULL|1010|-H|1295|FF|1100|14|12,332.1235|12,332|-1,234,567.89|1|16|NULL|NULL|2|NULL|3|YWJj|abc|NULL|167773449|2130706433|NULL|10.0.5.9|NULL" "numbers as text: HEX, UNHEX, CONV, BIN, OCT, FORMAT, LOG2 and the logarithms' NULL, base64, INET_ATON and INET_NTOA"
ok "$(q "SELECT CHAR(77, 121, 83, 81, 76), CHAR(65, NULL, 66 USING utf8mb4), LAST_DAY('2024-02-05'), LAST_DAY('2023-12-31 10:00:00'), DAYNAME('2024-02-05'), MONTHNAME('2024-02-05'), WEEK('2024-02-05'), WEEK('2024-02-05', 1), WEEK('2024-01-01', 0), WEEK('2024-01-01', 3), WEEK('2021-01-01', 5), YEARWEEK('2024-02-05'), YEARWEEK('2021-01-01', 3), TO_DAYS('2024-02-05'), FROM_DAYS(739286), MAKEDATE(2024, 60), MAKEDATE(2024, 0), WEEKOFYEAR('2024-02-05'), DAYOFWEEK('2024-02-05'), WEEKDAY('2024-02-05'), DAYOFYEAR('2024-02-05'), LAST_DAY('2024-13-01')")" \
   "MySQL|AB|2024-02-29|2023-12-31|Monday|February|5|6|0|1|0|202405|202053|739286|2024-02-05|2024-02-29|NULL|6|2|0|36|NULL" "dates: CHAR, LAST_DAY, the names, WEEK and its modes, YEARWEEK, TO_DAYS, FROM_DAYS, MAKEDATE, WEEKOFYEAR"
ok "$(q "SELECT STR_TO_DATE('01,5,2013', '%d,%m,%Y'), STR_TO_DATE('10:20:30 PM', '%r'), STR_TO_DATE('2013-05-01 10:20', '%Y-%m-%d %H:%i'), STR_TO_DATE('May 1 2013', '%M %e %Y'), STR_TO_DATE('nope', '%Y'), SEC_TO_TIME(3725), SEC_TO_TIME(90000), TIME_TO_SEC('01:02:05'), TIME_TO_SEC('2024-01-01 01:00:00'), PERIOD_DIFF(202402, 202311), TIME('2024-01-01 10:11:12'), ADDTIME('2024-01-01 23:59:59', '1:1:1'), ADDTIME('10:00:00', '02:30:00'), SUBTIME('2024-01-01 00:00:00', '00:00:01'), TIMEDIFF('2024-01-02 00:00:00', '2024-01-01 22:30:00'), TIMEDIFF('10:00:00', '12:30:00'), CONVERT_TZ('2024-01-01 12:00:00', '+00:00', '+05:30'), CONVERT_TZ('2024-01-01 12:00:00', '+00:00', 'nowhere'), TIME_FORMAT('10:05:03', '%H %i %s %p'), TIME_FORMAT('25:00:00', '%H %h'), GET_FORMAT(DATE, 'ISO'), GET_FORMAT(DATETIME, 'USA'), FROM_UNIXTIME(0, '%Y %D %M')")" \
   "2013-05-01|22:20:30|2013-05-01 10:20:00|2013-05-01|NULL|01:02:05|25:00:00|3725|3600|3|10:11:12|2024-01-02 01:01:00|12:30:00|2023-12-31 23:59:59|01:30:00|-02:30:00|2024-01-01 17:30:00|NULL|10 05 03 AM|25 01|%Y-%m-%d|%Y-%m-%d %H.%i.%s|1970 1st January" "times: STR_TO_DATE by its format, SEC_TO_TIME, TIME_TO_SEC, PERIOD_DIFF, TIME, ADDTIME, TIMEDIFF, CONVERT_TZ, TIME_FORMAT, GET_FORMAT, FROM_UNIXTIME with a format"
ok "$(q "SELECT DATE_FORMAT('2024-02-05 15:04:05', '%a %b %e %p %W %j %y %c %D %l %h %k %U %u %V %v %X %x %M %S %f %T %r %w %%'), DATE_FORMAT('2024-01-01', '%D %D'), DATE_FORMAT('2023-12-31 00:00:00.123456', '%f %H %I %p')")" \
   "Mon Feb 5 PM Monday 036 24 2 5th 3 03 15 05 06 05 06 2024 2024 February 05 000000 15:04:05 03:04:05 PM 1 %|1st 1st|123456 00 12 AM" "DATE_FORMAT takes every specifier of MySQL's"
ok "$(q "SELECT EXTRACT(MICROSECOND FROM '2024-01-01 10:00:00.5'), EXTRACT(QUARTER FROM '2024-05-01'), EXTRACT(YEAR_MONTH FROM '2024-05-01'), EXTRACT(DAY_HOUR FROM '2024-05-03 07:00:00'), EXTRACT(DAY_MINUTE FROM '2024-05-03 07:08:09'), EXTRACT(HOUR_SECOND FROM '2024-05-03 07:08:09'), EXTRACT(SECOND_MICROSECOND FROM '2024-05-03 07:08:09.25'), EXTRACT(WEEK FROM '2024-02-05'), EXTRACT(SECOND FROM '2024-05-03 07:08:09.75'), HOUR('10:05:03'), MINUTE('2024-01-01 10:05:03'), SECOND('10:05:03'), YEAR('2024-02-05'), MONTH('2024-02-05'), QUARTER('2024-08-01'), MICROSECOND('10:00:00.000123')")" \
   "500000|2|202405|307|30708|70809|9250000|5|9|10|5|3|2024|2|3|123" "EXTRACT of one field and of several, MICROSECOND alone, and the functions of one part over a text"
ok "$(q "SELECT 'ABC' REGEXP 'abc', REGEXP_LIKE('ABC', 'abc'), 'a\\nb' REGEXP 'a.b', REGEXP_LIKE('a\\nb', 'a.b'), REGEXP_LIKE('a\\nb', '^b', 'm'), REGEXP_LIKE('ABC', 'abc', 'c'), REGEXP_LIKE('a\\nb', 'a.b', 'n'), 'x\\ny' REGEXP 'x[^a]y', REGEXP_LIKE('ABC', 'abc', 'ci'), REGEXP_LIKE('ABC', 'abc', 'ic'), 'abc' NOT REGEXP 'B', 'a.c' REGEXP 'a[.]c', 'abc' RLIKE '^a.c\$'")" \
   "1|1|0|0|1|0|1|1|1|0|0|1|1" "REGEXP and REGEXP_LIKE take the connection's case and MySQL's newline rules, with match types"
ok "$(q "CREATE DATABASE h2j; USE h2j; CREATE TABLE j (id int, doc json); INSERT INTO j VALUES (1, '{\"a\": 1, \"b\": [1, 2], \"c\": {\"d\": \"x\"}}'); SELECT JSON_CONTAINS('[1,2,3]', '2'), JSON_CONTAINS(doc, '1', '\$.a'), JSON_CONTAINS(doc, '{\"a\": 1}'), JSON_LENGTH(doc), JSON_LENGTH(doc, '\$.b'), JSON_LENGTH('3'), JSON_KEYS(doc), JSON_KEYS(doc, '\$.c'), JSON_KEYS('[1]') FROM j; SELECT JSON_SET(doc, '\$.a', 2, '\$.e', 'new'), JSON_INSERT(doc, '\$.a', 9, '\$.f', 1), JSON_REPLACE(doc, '\$.a', 3, '\$.g', 1), JSON_REMOVE(doc, '\$.b', '\$.c') FROM j; SELECT doc->'\$.c.d', doc->>'\$.c.d', doc->'\$.b[1]', doc->>'\$.a' FROM j; SELECT id FROM j WHERE doc->>'\$.c.d' = 'x'; DROP DATABASE h2j")" \
   "1|1|1|3|2|1|[\"a\", \"b\", \"c\"]|[\"d\"]|NULL {\"a\": 2, \"b\": [1, 2], \"c\": {\"d\": \"x\"}, \"e\": \"new\"}|{\"a\": 1, \"b\": [1, 2], \"c\": {\"d\": \"x\"}, \"f\": 1}|{\"a\": 3, \"b\": [1, 2], \"c\": {\"d\": \"x\"}}|{\"a\": 1} \"x\"|x|2|1 1" "MySQL's JSON: CONTAINS, LENGTH, KEYS, SET, INSERT, REPLACE, REMOVE and -> and ->> on a column"
ok "$(q "SELECT BIT_COUNT(255), BIT_COUNT(-1), BIT_COUNT('7'), CHARSET('a'), CHARSET(1), COLLATION('a'), COLLATION(1), COERCIBILITY('a'), COERCIBILITY(1), COERCIBILITY(NULL), COERCIBILITY(USER()), IS_IPV4('1.2.3.4'), IS_IPV4('1.2.3'), IS_IPV6('::1'), IS_IPV6('1.2.3.4'), HEX(UUID_TO_BIN('6ccd780c-baba-1026-9564-5b8c656024db')), HEX(UUID_TO_BIN('6ccd780c-baba-1026-9564-5b8c656024db', 1)), BIN_TO_UUID(UUID_TO_BIN('6ccd780c-baba-1026-9564-5b8c656024db')), BIN_TO_UUID(UUID_TO_BIN('6ccd780c-baba-1026-9564-5b8c656024db', 1), 1), IS_UUID('6ccd780c-baba-1026-9564-5b8c656024db'), IS_UUID('nope')")" \
   "8|64|3|utf8mb4|binary|utf8mb4_0900_ai_ci|binary|4|5|6|3|1|0|1|0|6CCD780CBABA102695645B8C656024DB|1026BABA6CCD780C95645B8C656024DB|6ccd780c-baba-1026-9564-5b8c656024db|6ccd780c-baba-1026-9564-5b8c656024db|1|0" "BIT_COUNT, CHARSET, COLLATION, COERCIBILITY, IS_IPV4/6, UUID_TO_BIN and back"
ok "$(q "SELECT GET_LOCK('x', 0), IS_FREE_LOCK('x'), GET_LOCK('X', 0), RELEASE_LOCK('x'), IS_FREE_LOCK('x'), RELEASE_LOCK('x'), IS_FREE_LOCK('x'), RELEASE_LOCK('x'), RELEASE_LOCK('y'), GET_LOCK('a', 1), GET_LOCK('b', -1), RELEASE_ALL_LOCKS(), IS_FREE_LOCK('a')")" \
   "1|0|1|1|0|1|1|NULL|NULL|1|1|2|1" "user locks: GET_LOCK, IS_FREE_LOCK, RELEASE_LOCK, RELEASE_ALL_LOCKS"
ok "$(q "CREATE DATABASE h2g; USE h2g; CREATE TABLE g (a int, b int); SET sql_mode = 'ONLY_FULL_GROUP_BY'; SELECT a, b FROM g GROUP BY a; SELECT b+1 FROM g GROUP BY a; SELECT a, count(*), b FROM g; DROP DATABASE h2g")" \
   "ERROR 1055 (42000): Expression #2 of SELECT list is not in GROUP BY clause and contains nonaggregated column 'h2g.g.b' which is not functionally dependent on columns in GROUP BY clause; this is incompatible with sql_mode=only_full_group_by ERROR 1055 (42000): Expression #1 of SELECT list is not in GROUP BY clause and contains nonaggregated column 'h2g.g.b' which is not functionally dependent on columns in GROUP BY clause; this is incompatible with sql_mode=only_full_group_by ERROR 1140 (42000): In aggregated query without GROUP BY, expression #1 of SELECT list contains nonaggregated column 'h2g.g.a'; this is incompatible with sql_mode=only_full_group_by" "only_full_group_by answers MySQL's 1055 and 1140"
ok "$(q "CREATE DATABASE h2b; USE h2b; CREATE TABLE b (x int); INSERT INTO b VALUES (12), (10), (NULL); SELECT ~0, 1 << 63, -1 & 1, 5 | 2, 5 ^ 1, ~5, -1 >> 60, 1 << 64, 2.6 & 3, '3' | 4, 6 & 3 = 2, BIT_AND(1); SELECT BIT_AND(x), BIT_OR(x), BIT_XOR(x) FROM b; SELECT BIT_AND(x), BIT_OR(x), BIT_XOR(x) FROM b WHERE x > 100; DROP DATABASE h2b")" \
   "18446744073709551615|9223372036854775808|1|7|4|18446744073709551610|15|0|3|7|1|1 8|14|6 18446744073709551615|0|0" "the bit operators work on 64 bits and answer a BIGINT UNSIGNED, BIT_AND/OR/XOR all ones or none over no rows"
ok "$(q "CREATE DATABASE h2i; USE h2i; CREATE TABLE t (id int PRIMARY KEY, a int, b varchar(9), KEY ka (a), KEY kab (a, b)); INSERT INTO t VALUES (1, 1, 'x'), (2, 1, 'y'), (3, 2, 'x'); ANALYZE TABLE t; SHOW INDEX FROM t; DROP DATABASE h2i")" \
   "h2i.t|analyze|status|OK t|0|PRIMARY|1|id|A|3|NULL|NULL||BTREE|||YES|NULL t|1|ka|1|a|A|2|NULL|NULL|YES|BTREE|||YES|NULL t|1|kab|1|a|A|2|NULL|NULL|YES|BTREE|||YES|NULL t|1|kab|2|b|A|3|NULL|NULL|YES|BTREE|||YES|NULL" "SHOW INDEX counts each leading part's distinct values once ANALYZE TABLE has run"
ok "$(q "SELECT DATE '2020-01-02' + 0, DATE '2020-01-02' + 1, DATE '2020-01-02' - 1, DATE '2020-01-02' * 2, TIMESTAMP '2020-01-02 03:04:05' + 0, TIMESTAMP '2020-01-02 03:04:05' - 1, TIME '01:02:03' + 0, TIME '01:02:03' * 1.5; SELECT DATE '2020-01-02' = 20200102, DATE '2020-01-02' > 20200101.5, TIMESTAMP '2020-01-02 03:04:05' = 20200102030405, TIME '01:02:03' > 10202, 20200102 = DATE '2020-01-02', DATE '2020-01-02' <> 1; SELECT CAST('2020-01-02 03:04:05.25' AS DATETIME(2)) + 0, CAST('2020-01-02 03:04:05.25' AS DATETIME(6)) + 0, CAST('01:02:03.5' AS TIME(1)) + 0, DATE '2020-01-02' / 2, DATE '2020-01-02' % 7")" \
   "20200102|20200103|20200101|40400204|20200102030405|20200102030404|10203|15304.5 1|1|1|1|1|1 20200102030405.25|20200102030405.250000|10203.5|10100051.0000|6" \
   "a DATE, TIME or DATETIME beside a number is the number its digits spell, its fractional digits shown"
# ── prepared statements: the binary protocol by libmysqlclient, through sysbench ─────────────────────────────────
if command -v sysbench >/dev/null 2>&1; then
    cat > "$T/ps.lua" <<'LUA'
-- Each prepared statement with its integer parameters, executed twice, and the rows the client stored.
local cases = {
  {"SELECT k, c FROM sbtest1 WHERE id = ?", 3},
  {"SELECT k, c FROM sbtest1 WHERE id = ?", 99},
  {"SELECT id, c FROM sbtest1 WHERE id BETWEEN 1 AND ? ORDER BY id", 4},
  {"SELECT SUM(k), COUNT(*), AVG(k) FROM sbtest1 WHERE id <= ?", 4},
  {"SELECT DISTINCT c FROM sbtest1 WHERE id <= ? ORDER BY c", 5},
  {"SELECT NOW() > ?, 1.5 * ?, 'x'", 0},
  {"UPDATE sbtest1 SET k = k + 1 WHERE id = ?", 3},
  {"SELECT k FROM sbtest1 WHERE id = ?", 3},
}
function event()
  local con = sysbench.sql.driver():connect()
  for i, cs in ipairs(cases) do
    local st = con:prepare(cs[1])
    local n = select(2, cs[1]:gsub("%?", "?"))
    local ps = {}
    for j = 1, n do ps[j] = st:bind_create(sysbench.sql.type.INT) end
    st:bind_param(unpack(ps))
    local out = {}
    for rep = 1, 2 do
      for j = 1, n do ps[j]:set(cs[2]) end
      local okx, rs = pcall(st.execute, st)
      if not okx then out[#out + 1] = "err" end
      if okx then out[#out + 1] = cs[1]:sub(1, 6) == "SELECT" and tostring(rs.nrows) or "ok" end
    end
    print(i .. ":" .. table.concat(out, ","))
    st:close()
  end
  local r = con:query("SELECT k FROM sbtest1 WHERE id = 3"):fetch_row()
  print("k:" .. r[1])
end
LUA
    q "CREATE DATABASE pst; USE pst; CREATE TABLE sbtest1 (id int PRIMARY KEY, k int, c varchar(20)); INSERT INTO sbtest1 VALUES (1, 5, 'b'), (2, 6, 'a'), (3, 7, 'b'), (4, 8, 'c'), (5, 9, 'a')" >/dev/null
    sb() { (cd "$T" && timeout 60 sysbench "$@" --db-driver=mysql --mysql-host=127.0.0.1 --mysql-port="$P" --mysql-user=u1 \
            --mysql-password=pw1 --mysql-ssl=off 2>&1); }
    ok "$(sb ./ps.lua --mysql-db=pst --events=1 run | grep -E '^[0-9k]+:|FATAL' | tr '\n' ' ' | sed 's/ $//')" \
       "1:1,1 2:0,0 3:4,4 4:1,1 5:3,3 6:1,1 7:ok,ok 8:1,1 k:9" \
       "prepared statements: each result's columns before its rows, none or several rows, an UPDATE between them"
    sb oltp_read_only --mysql-db=pst --tables=1 --table-size=200 prepare >/dev/null
    ok "$(sb oltp_read_only --mysql-db=pst --tables=1 --table-size=200 --events=50 run |
          grep -oE 'FATAL.*|transactions: +[0-9]+|ignored errors: +[0-9]+' | tr -s ' ' | tr '\n' ' ' | sed 's/ $//')" \
       "transactions: 50 ignored errors: 0" "sysbench's oltp_read_only over prepared statements"
    q "DROP DATABASE pst" >/dev/null
else
    echo "  SKIP: prepared statements need sysbench"
fi
# DOUBLE's decimals, ROUND and TRUNCATE, MySQL's text of a double, fixed-decimal comparisons and numbers in string
# functions, each answer MySQL 8.4.13's.
ok "$(q "SELECT PI(), PI()*2, PI()+1e0, PI()+1, PI()/2, -PI(), ABS(-PI()), PI()*1e0, DEGREES(PI()), SQRT(PI())")" \
   "3.141593|6.283185|4.141592653589793|4.141593|1.5707963268|-3.141593|3.141593|3.141592653589793|180|1.7724538509055159" \
   "a DOUBLE carries MySQL's decimals: PI() six, + - and * as MySQL adds them, / four more, a 1e0 literal none"
ok "$(q "SELECT ROUND(PI(),3), ROUND(PI()), ROUND(2.5e0), ROUND(-2.5e0), ROUND(0.125e0,2), ROUND(1.005e0,2), ROUND(12345.678e0,-2), ROUND(1e300,-400), ROUND(5,1), ROUND(15,-1), ROUND(-15,-1), ROUND('2.5',0), ROUND(2.5,0), ROUND(2.567,2), ROUND(NULL,1)")" \
   "3.142|3|2|-2|0.12|1|12300|0|5|20|-20|2|3|2.57|NULL" \
   "ROUND and TRUNCATE of a DOUBLE scale and round half to even, a DECIMAL half away from zero, an integer to tens"
ok "$(q "SELECT TRUNCATE(PI(),2), TRUNCATE(1e0/3,4), TRUNCATE(-1.999e0,1), TRUNCATE(5,1), TRUNCATE(15,-1), TRUNCATE(2.567,2), TRUNCATE(1e0/3,3)*3, TRUNCATE('2.59',1)")" \
   "3.14|0.3333|-1.9|5|10|2.56|0.9990000000000001|2.5" \
   "TRUNCATE of a DOUBLE, a DECIMAL, an integer and a string"
ok "$(q "SELECT SUM(PI()), AVG(PI()), MAX(PI()), IFNULL(PI(), 1), IF(1, PI(), 2), ROUND(PI(),3)+PI(), ROUND(1e0/3, 20)")" \
   "3.141593|3.1415926536|3.141593|3.141593|3.141593|6.283592653589793|0.3333333333333333" \
   "aggregates and IF keep a DOUBLE's decimals, AVG adds four, ROUND's result has none"
ok "$(q "SELECT CAST(PI() AS CHAR), CONCAT(PI(), ''), CONCAT('x', PI()*2), CAST(PI()-PI() AS CHAR), CONCAT(1e20), CAST(1e-7 AS CHAR), CONCAT(ROUND(PI(),2)), -0e0, 1e0-1e0")" \
   "3.141593|3.141593|x6.283185|0.000000|1e20|0.0000001|3.14|-0|0" \
   "a DOUBLE as text: fixed decimals in CONCAT and CAST, MySQL's exponents, a signed zero"
ok "$(q "SELECT 1e15, 1e14, 123456789012345.67e0, 1234567890123456.8e0, 1.2345678901234568e17, 1e-15, 1e-14, 1.5e-7, 3e0*1e100, -2e-300, 1e0/0.0000003")" \
   "1e15|100000000000000|123456789012345.67|1234567890123456.8|1.2345678901234568e17|0.000000000000001|0.00000000000001|0.00000015|3.0000000000000002e100|-2e-300|3333333.3333333335" \
   "a DOUBLE's text switches to an exponent where MySQL's does: past 15 digits before the point, past 14 zeros after it"
ok "$(q "SELECT PI() = 3.141593, PI() > 3.141592653589793, PI() = 3.14159, PI() < 3.1416, PI()*2 = 6.283185, PI() = 3")" \
   "1|0|0|1|1|0" \
   "two numbers with fixed decimals compare within half a unit of the last of them, as MySQL's compare_real_fixed"
ok "$(q "SELECT LENGTH(123), CHAR_LENGTH(1.5), UPPER(1), SUBSTRING(12345,2), REPLACE(123,2,9), LPAD(5,3,'0'), LEFT(12345,2), REVERSE(123), TRIM(5), LOCATE(2,123), RIGHT(PI(),2), INSTR(123,2), REPEAT(1,3), LENGTH(PI()), MD5(1), ASCII(5), LOWER(1e20), SUBSTRING_INDEX(1.25, '.', 1)")" \
   "3|3|1|2345|193|005|12|321|5|2|93|2|111|8|c4ca4238a0b923820dcc509a6f75849b|53|1e20|1" \
   "a string function takes a number as its text"
ok "$(q "CREATE DATABASE uca; USE uca; CREATE TABLE o (x varchar(10), KEY (x)); INSERT INTO o VALUES ('_a'),('1a'),('a'),('B'),('-'),('Ä'),(' z'),('#'),('a-b'),('ab'),('~'),('ﬁ'),('fi'),('Æ'),('ae'),('a9'),('a:'),('A9x'); SELECT GROUP_CONCAT(x ORDER BY x, HEX(x) SEPARATOR ' ') FROM o")" \
   " z _a - # ~ 1a a Ä a-b a: a9 A9x ab ae Æ B fi ﬁ" \
   "a varchar sorts by utf8mb4_0900_ai_ci's weights: punctuation before digits before letters, ligatures as their letters"
ok "$(q "USE uca; SELECT COUNT(*) FROM o WHERE x = 'ae'; SELECT COUNT(*) FROM o WHERE x = 'FI'; SELECT COUNT(*) FROM o WHERE x LIKE 'a9%'; SELECT GROUP_CONCAT(x ORDER BY HEX(x)) FROM o WHERE x > 'a' AND x < 'b'")" \
   "2 2 2 A9x,a-b,a9,a:,ab,ae,Æ" \
   "equality and ranges by weights through the index: Æ is ae, the ligature fi is FI, a LIKE prefix bounds by weights"
ok "$(q "USE uca; SELECT HEX(WEIGHT_STRING(x)) FROM o WHERE x IN ('Æ', '~', '_a') ORDER BY HEX(x); SELECT HEX(WEIGHT_STRING('aB_1')), HEX(WEIGHT_STRING(-1)), HEX(WEIGHT_STRING(12)), HEX(WEIGHT_STRING(0x6162)), WEIGHT_STRING(1.5) IS NULL; DROP DATABASE uca")" \
   "020B1C47 1C471CAA 0620 1C471CAA 1C471C60020B1C3E|7FFFFFFFFFFFFFFF|800000000000000C|6162|1" \
   "WEIGHT_STRING: a string's primary weights, an integer's sort key, a binary string's bytes, NULL for a decimal"
ok "$(q "SELECT HEX(WEIGHT_STRING('abc' AS CHAR(2))), HEX(WEIGHT_STRING('ab' AS BINARY(4))), HEX(WEIGHT_STRING('abcdef' AS BINARY(3))), HEX(WEIGHT_STRING('Äbc' AS CHAR(2))), HEX(WEIGHT_STRING(12 AS CHAR(1)))")" \
   "1C471C60|61620000|616263|1C471C60|800000000000000C" \
   "WEIGHT_STRING ... AS CHAR(n) weighs n characters, AS BINARY(n) cuts or fills the bytes to n"
ok "$(q "CREATE DATABASE wt; USE wt; CREATE TABLE d (a date, b datetime, c time, e datetime(3)); INSERT INTO d VALUES ('2020-01-02','2020-01-02 03:04:05','03:04:05','2020-01-02 03:04:05.678'); SELECT HEX(WEIGHT_STRING(a)), HEX(WEIGHT_STRING(b)), HEX(WEIGHT_STRING(c)), HEX(WEIGHT_STRING(e)), HEX(WEIGHT_STRING(DATE '1999-12-31')) FROM d; DROP DATABASE wt")" \
   "99A5440000000000|99A5443105000000|8000003105000000|99A54431050A5870|9963FE0000000000" \
   "WEIGHT_STRING of a DATE, DATETIME and TIME: MySQL's packed form as its sort key"
ok "$(q "SELECT GET_LOCK('k1', 0), IS_USED_LOCK('k1') = CONNECTION_ID(), IS_USED_LOCK('K1') = CONNECTION_ID(), IS_USED_LOCK('nope') IS NULL, RELEASE_LOCK('k1'), IS_USED_LOCK('k1') IS NULL")" \
   "1|1|1|1|1|1" \
   "IS_USED_LOCK names the holder's connection id, NULL for a lock nobody holds"
ok "$(q "CREATE DATABASE lk; USE lk; CREATE TABLE w (x varchar(10)); INSERT INTO w VALUES ('ß'),('ss'),('Äb'),('ﬁx'),('Æ'),('a-b'),('x'); SELECT GROUP_CONCAT(x ORDER BY HEX(x)) FROM w WHERE x LIKE 'ss'; SELECT GROUP_CONCAT(x ORDER BY HEX(x)) FROM w WHERE x LIKE 'a%'; SELECT GROUP_CONCAT(x ORDER BY HEX(x)) FROM w WHERE x LIKE '_'; SELECT GROUP_CONCAT(x ORDER BY HEX(x)) FROM w WHERE x LIKE 'S_'; DROP DATABASE lk")" \
   "ss a-b,Äb x,Æ,ß ss" \
   "LIKE on utf8mb4_0900_ai_ci matches character by character by weights: ß is one character, not ss"

ok "$(q "CREATE DATABASE tv; USE tv; CREATE TABLE t (id int PRIMARY KEY, v varchar(5)); INSERT INTO t VALUES (1,'q'),(2,'r'),(3,'r'); SELECT SUM(v = 'q'), SUM(v = 'r') FROM t; SELECT AVG(v = 'r'), MAX(v = 'q'), COUNT(v = 'q') FROM t; SELECT (v = 'q') + 1 FROM t ORDER BY id; SELECT SUM(id > 1), SUM(v IN ('q','r')), SUM(v LIKE 'r%'), SUM(NOT (v = 'q')) FROM t; SELECT (v = 'r') / 2, (v = 'r') DIV 1, -(v = 'r'), (v = 'r') * 2.5, ABS(v = 'r') FROM t ORDER BY id; SELECT ROUND(AVG(v = 'r'), 2), MIN(v = 'r'), SUM(v = 'r') * 2 FROM t; SELECT IF(v = 'q', 'y', 'n'), COALESCE(v = 'q', 0), v = 'q' FROM t ORDER BY id; DROP DATABASE tv")" \
   "1|2 0.6667|1|3 2 1 1 2|3|2|2 0.0000|0|0|0.0|0 0.5000|1|-1|2.5|1 0.5000|1|-1|2.5|1 0.67|0|4 y|1|1 n|0|0 n|0|0" \
   "a comparison is the number 0 or 1 beside numbers: SUM, AVG, arithmetic, ABS and COALESCE take it, as MySQL 8.4 answers"
echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
