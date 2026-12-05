#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A sql runtime on MySQL's protocol (--protocol mysql, plan sqldb_P61 P2) driven by the mysql client: sign-in by
# caching_sha2_password (its full path over the RSA key, then its cache), databases as schemas, MySQL's CREATE TABLE
# with AUTO_INCREMENT and its keys, DESCRIBE, SHOW, LAST_INSERT_ID, ON DUPLICATE KEY UPDATE, REPLACE, UPDATE and
# DELETE with ORDER BY and LIMIT, SQL_CALC_FOUND_ROWS, autocommit, a failed statement rolled back alone inside a
# transaction, user and system variables, the zero date, and several statements in one packet. Every expected answer
# is what MySQL 8.4.7 gave to the same client.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a sign-in that skips the secure-connection rule of the full path, a wrong password let in, a cache never used
#   * a MySQL name or function translated to another meaning, an error number or text other than MySQL's
#   * a key, a default or a type in DESCRIBE/SHOW INDEX unlike MySQL's (WordPress' dbDelta compares them)
#   * LAST_INSERT_ID or ROW_COUNT read before the statement before it ran, a FOUND_ROWS with the LIMIT
#   * autocommit=0 committing, a duplicate in a transaction rolling back the rows before it
#   * a packet's later statements run after an error, or its results out of order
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

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
