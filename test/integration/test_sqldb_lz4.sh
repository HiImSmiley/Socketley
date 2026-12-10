#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Rows past the leaf's inline bytes kept LZ4-compressed when that saves: their values read back as Postgres 18.7
# reads them through every path that writes pages -- a commit's apply, a load from the bottom (CREATE TABLE AS,
# INSERT ... SELECT into an empty table) -- after updates that shrink, grow and delete them, and after a restart; a
# row that does not compress kept as it is; the table's pages far fewer than its rows' bytes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a packed row read without opening it (its LZ4 block returned as the row), or its length taken for the row's
#   * a row that LZ4 does not shrink stored packed anyway, or one at inline_max packed and read short
#   * a load from the bottom writing packed bytes without the flag, or the flag without packed bytes
#   * an update or delete of a packed row leaving its overflow chain or reading its old bytes
#   * the pages of a restarted runtime read without the flag (the cell's flags refused by the page check)
#   * long compressible rows stored whole, the table as large as its rows
#   * COMPRESSION accepted on a fixed-length type or for a method that does not exist, attcompression empty after
#     CREATE TABLE or ALTER ... SET COMPRESSION or lost at a restart, \d+ and pg_dump without it, default_toast_compression
#     set to anything, pg_column_compression lz4 for a value never stored (Postgres: NULL) or NULL for a packed one
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_lz4
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2298))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: LZ4 for long rows ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres postgres "$@" | tr '\n' ' ' | sed 's/ $//'; }
s() { timeout 120 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }

s >/dev/null <<'SQL'
CREATE TABLE big (id int PRIMARY KEY, body text, doc jsonb);
INSERT INTO big SELECT g, repeat('socketley ' || g || ' ', 1000 + g), jsonb_build_object('n', g, 'pad', repeat('x', 3000)) FROM generate_series(1, 300) g;
INSERT INTO big SELECT 1000 + g, string_agg(md5((g * 1000 + i)::text), ''), NULL FROM generate_series(1, 20) g, generate_series(1, 120) i GROUP BY g;
INSERT INTO big VALUES (2000, repeat('a', 2040), NULL), (2001, repeat('b', 2100), NULL), (2002, 'short', '{"s": 1}');
CREATE TABLE big2 AS SELECT * FROM big;
CREATE TABLE big3 (id int PRIMARY KEY, body text);
SQL

# ── as written, and through a load from the bottom ───────────────────────────
check_all() {
    ok "$(q "SELECT count(*), sum(length(body)), md5(string_agg(md5(body), '' ORDER BY id)) FROM big WHERE id <= 300")" \
       "300|4719105|be6e346c1e66b987680b6e7c988c8a3e" "long compressible rows"
    ok "$(q "SELECT count(*), sum(length(body)), md5(string_agg(body, '' ORDER BY id)) FROM big WHERE id BETWEEN 1001 AND 1020")" \
       "20|76800|39a2b0526b294772a8d3d098e33faa59" "long rows that do not compress"
    ok "$(q "SELECT id, length(body), md5(body) FROM big WHERE id >= 2000 ORDER BY id")" \
       "2000|2040|f44facf5a7ee0af446ecf3e0f854441e 2001|2100|b6c0427849160a69b360dd3e36e8b91f 2002|5|4f09daa9d95bcb166a302407a0e0babe" "rows at the inline bound"
    ok "$(q "SELECT md5(doc::text), doc->>'n' FROM big WHERE id = 150")" \
       "12cfbed8862d280bff889b44549f73b4|150" "a jsonb document past the bound"
    ok "$(q "SELECT length(body), substr(body, 1, 30), right(body, 12) FROM big WHERE id = 77")" \
       "14001|socketley 77 socketley 77 sock|ocketley 77 " "one row by its key"
    ok "$(q "SELECT count(*), md5(string_agg(md5(body) || coalesce(md5(doc::text), ''), '' ORDER BY id)) FROM big2")" \
       "323|194b006201becd2c3285203c67c52e13" "a copy made by CREATE TABLE AS"
}
check_all
ok "$(s <<'SQL'
INSERT INTO big3 SELECT id, body FROM big;
SELECT count(*), md5(string_agg(md5(body), '' ORDER BY id)) FROM big3;
SQL
)" "323|8d3cea78a1553c7ac973db45c5b9d6c7" "INSERT ... SELECT into an empty table"
ok "$(q "SELECT pg_relation_size('big') < 600000")" "t" "the table's pages far fewer than its rows' 4.8 MB"

# ── rows that shrink, grow and go ─────────────────────────────────────────────
s >/dev/null <<'SQL'
UPDATE big SET body = body || 'tail' || id WHERE id % 10 = 0;
UPDATE big SET body = 'now short' WHERE id = 5;
UPDATE big SET body = repeat('grown ', 2000) WHERE id = 2002;
DELETE FROM big WHERE id BETWEEN 200 AND 210;
SQL
after="SELECT count(*), sum(length(body)), md5(string_agg(md5(body), '' ORDER BY id)) FROM big"
ok "$(q "$after")" "312|4614635|18cec872d56f09f6c0a2d28eb89d2200" "after updates that shrink and grow rows and a delete"

# ── the SQL side: COMPRESSION, attcompression, default_toast_compression, pg_column_compression, as Postgres 18.7 ──
err() { timeout 60 "$PSQL" -X "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c "$1" 2>&1 | grep -E '^(ERROR|HINT):' | sed -E 's/^(ERROR|HINT):  /\1: /' | tr '\n' ' ' | sed 's/ $//'; }
# Rows past 2 KiB are packed with LZ4 whatever the setting says, so it reports lz4 (Postgres' default is pglz).
ok "$(q "SHOW default_toast_compression")" "lz4" "default_toast_compression names what rows are packed with"
ok "$(err "SET default_toast_compression = ''")" \
   "ERROR: invalid value for parameter \"default_toast_compression\": \"\" HINT: Available values: pglz, lz4." "SET to nothing"
ok "$(err "SET default_toast_compression = 'I do not exist compression'")" \
   "ERROR: invalid value for parameter \"default_toast_compression\": \"I do not exist compression\" HINT: Available values: pglz, lz4." \
   "SET to a method that does not exist"
ok "$(err "CREATE TABLE bad (f1 int COMPRESSION pglz)")" "ERROR: column data type integer does not support compression" \
   "COMPRESSION on a fixed-length type"
ok "$(err "CREATE TABLE bad (a text COMPRESSION I_Do_Not_Exist_Compression)")" \
   "ERROR: invalid compression method \"i_do_not_exist_compression\"" "COMPRESSION of a method that does not exist"
q "CREATE TABLE cm (id int, f1 text COMPRESSION pglz, f2 text COMPRESSION lz4, f3 text, f4 bytea COMPRESSION default, f5 int)" >/dev/null
q "ALTER TABLE cm ALTER f3 SET COMPRESSION lz4, ALTER f1 SET COMPRESSION default" >/dev/null
ok "$(err "ALTER TABLE cm ALTER f5 SET COMPRESSION lz4")" "ERROR: column data type integer does not support compression" \
   "SET COMPRESSION on a fixed-length type"
ok "$(err "ALTER TABLE cm ALTER f3 SET COMPRESSION zz")" "ERROR: invalid compression method \"zz\"" "SET COMPRESSION of a method that does not exist"
attc="SELECT string_agg(attname || '=' || attcompression, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'cm'::regclass AND attnum > 0"
ok "$(q "$attc")" "id=,f1=,f2=l,f3=l,f4=,f5=" "attcompression after CREATE and ALTER"
q "INSERT INTO cm VALUES (1, repeat('1234567890', 1000), repeat('1234567890', 1000), 'short', NULL, 5)" >/dev/null
ok "$(q "SELECT pg_column_compression(f1), pg_column_compression(f2), pg_column_compression(f3), pg_column_compression(f5), pg_column_compression(repeat('x', 5000)), pg_column_compression(f2 || 'x') FROM cm")" \
   "lz4|lz4||||" "pg_column_compression of stored, short, fixed-length and computed values"
ok "$(timeout 60 "$PSQL" -X "host=127.0.0.1 port=$P user=postgres dbname=postgres" -c '\d+ cm' 2>&1 | awk -F'|' '$1 ~ /^ f[0-9]/ {gsub(/ /, "", $1); gsub(/ /, "", $7); printf "%s=%s,", $1, $7}')" \
   "f1=,f2=lz4,f3=lz4,f4=,f5=," "psql's \\d+ shows each column's compression"
if why=$(pg_dump_unfit); [ -n "$why" ]; then
    echo "  SKIP: pg_dump of the column compression: $why"
else
    ok "$(PGPASSWORD=postgres timeout 60 "$(pg_tool pg_dump)" --schema-only -t cm "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>&1 | grep -i 'SET COMPRESSION' | tr '\n' ' ' | sed 's/ $//')" \
       "ALTER TABLE ONLY public.cm ALTER COLUMN f2 SET COMPRESSION lz4; ALTER TABLE ONLY public.cm ALTER COLUMN f3 SET COMPRESSION lz4;" \
       "pg_dump writes each column's compression"
fi

# ── after a restart: every row from the pages ────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || echo "  FAIL: the runtime does not answer after its restart"
ok "$(q "$after")" "312|4614635|18cec872d56f09f6c0a2d28eb89d2200" "the changed table after a restart"
ok "$(q "SELECT count(*), md5(string_agg(md5(body), '' ORDER BY id)) FROM big3")" "323|8d3cea78a1553c7ac973db45c5b9d6c7" "the loaded table after a restart"
ok "$(q "SELECT count(*), md5(string_agg(md5(body) || coalesce(md5(doc::text), ''), '' ORDER BY id)) FROM big2")" \
   "323|194b006201becd2c3285203c67c52e13" "CREATE TABLE AS's copy after a restart"
ok "$(q "$attc")" "id=,f1=,f2=l,f3=l,f4=,f5=" "attcompression after a restart"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
