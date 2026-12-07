#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# The pages a DROP frees: a table loaded again after it takes them back, so the page file grows by no more than a
# tenth, and --max-bytes counts what the database holds, so a database refused for its size takes writes again once a
# DROP and a checkpoint have freed the room, as the refusal's hint says.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the pages of a dropped table never handed out again: the file grows by the whole table on each load
#   * --max-bytes not refusing a database past it
#   * the DROP that makes room refused at the cap, which leaves no way back
#   * --max-bytes counting free pages: 53100 after DROP and CHECKPOINT although the rows are gone
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sqldb_free_pages
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2311))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the pages a DROP frees ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
"$BIN" create sql fp -p "$P" --bind 127.0.0.1 --users "$T/users" --dir "$T/fp" --fsync never --cache 256M -s >/dev/null 2>&1
ok "$?" 0 "a runtime starts"
sql_ready "$P" >/dev/null 2>&1
q()  { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
size() { q "SELECT pg_database_size('postgres')"; }
# 1M rows of 128 hex characters each, which no page compression shrinks much.
LOAD="SELECT g, md5(g::text) || md5((g + 1)::text) || md5((g + 2)::text) || md5((g + 3)::text) FROM generate_series(1, 1000000) g"

q "CREATE TABLE t (id int PRIMARY KEY, pad text)" "INSERT INTO t $LOAD" "CHECKPOINT" >/dev/null
s1=$(size)
q "DROP TABLE t" "CHECKPOINT" >/dev/null
q "CREATE TABLE t (id int PRIMARY KEY, pad text)" "INSERT INTO t $LOAD" "CHECKPOINT" >/dev/null
s2=$(size)
echo "  info: one load $s1 bytes, after DROP and the same load again $s2"
ok "$([ "$s2" -le $((s1 * 11 / 10)) ] && echo reused || echo "grew $s1 -> $s2")" reused \
   "a table loaded again after DROP takes the freed pages back"

# --max-bytes counts the pages in use, the file less its free ones: a load frees pages of its own as it writes (a page's
# old version is free after the checkpoint), so the bound is set from the stats at one and a half loads in use.
used() { "$BIN" stats fc 2>/dev/null | awk -F': *' '$1 == "db_file_pages" { f = $2 } $1 == "db_free_pages" { r = $2 } END { print (f - r) * 8192 }'; }
P2=$((P + 1))
"$BIN" create sql fc -p "$P2" --bind 127.0.0.1 --users "$T/users" --dir "$T/fc" --fsync never --cache 256M -s >/dev/null 2>&1
sql_ready "$P2" >/dev/null 2>&1
c() { sql_psql "$P2" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
c "CREATE TABLE a (id int PRIMARY KEY, pad text)" "INSERT INTO a $LOAD" "CHECKPOINT" >/dev/null
u1=$(used)
cap=$((u1 * 3 / 2 / 1048576))M
"$BIN" edit fc --max-bytes "$cap" >/dev/null 2>&1
ok "$?" 0 "a runtime takes --max-bytes $cap at one and a half loads in use ($u1 bytes)"
sql_ready "$P2" >/dev/null 2>&1
c "CREATE TABLE b (id int PRIMARY KEY, pad text)" "INSERT INTO b $LOAD" "CHECKPOINT" >/dev/null
echo "  info: in use after a $u1, after a and b $(used), the file $(c "SELECT pg_database_size('postgres')")"
ok "$(c "INSERT INTO a VALUES (0, 'x')" | grep -o 'past --max-bytes' | head -1)" "past --max-bytes" \
   "a write past --max-bytes is refused (53100)"
ok "$(c "DROP TABLE b")" "" "the DROP that makes room is not refused"
c "CHECKPOINT" >/dev/null
ok "$(c "INSERT INTO a VALUES (0, 'x')")" "" "after DROP and a checkpoint the database takes writes again"
ok "$(c "SELECT count(*) FROM a")" "1000001" "and holds its rows"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
