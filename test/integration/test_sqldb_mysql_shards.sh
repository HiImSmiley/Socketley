#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A sql runtime of four shards on MySQL's protocol (plan sqldb_P61 item 5): every shard reads database postgres, where
# MySQL's schemas are, from a mirror of its owner's pages, and a connection moves to the owner at its first statement
# that must write there, with its user variables, sql_mode, schema, prepared statements and open transaction; the
# statement runs again on the owner. Driven by libmysqlclient through sysbench's Lua and by the mysql client.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * --protocol mysql refused with --shards, or a connection on a shard that does not own postgres refused
#   * a full sign-in's verifier kept on one shard, so a client without TLS or the key is refused by the others
#   * a write on a reading shard refused, or answered twice (the mirror's error, then the owner's answer)
#   * a moved session that lost a user variable, its sql_mode, its schema, LAST_INSERT_ID or a prepared statement
#   * a transaction begun on a mirror committed by the move, so its ROLLBACK keeps the row; autocommit=0 the same
#   * a savepoint made on the mirror missing on the owner, so ROLLBACK TO it fails there
#   * a REPEATABLE READ block moved to the owner with a new snapshot: a commit made after its first read seen there
#   * several statements in one packet whose SETs ran twice, once on the mirror and again on the owner
#   * a session whose state is past 64 KiB (400 prepared statements) ended instead of moved
#   * KILL that finds only the connections of its own shard
#   * a shard's worker that crashes on its stop after sessions moved (the snapshots they pinned freed after the stores)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

MYSQL=$(command -v mysql)
[ -n "$MYSQL" ] || { echo "  SKIP: the mysql client is required"; exit 0; }
command -v sysbench >/dev/null 2>&1 || { echo "  SKIP: sysbench is required"; exit 0; }

daemon_isolate sqldb_mysql_shards
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2350))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the MySQL protocol on four shards ==="
sql_users "$T/users" u1 pw1 --admin || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" u2 pw2 || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --protocol mysql --shards 4 --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a MySQL runtime of four shards starts"

my() { timeout 30 "$MYSQL" --force -h127.0.0.1 -P"$P" -uu1 -ppw1 --ssl-mode=DISABLED --get-server-public-key "$@" -N -B 2>&1 |
       grep -v 'Using a password' | tr '\t' '|' | tr '\n' ' ' | sed 's/ $//'; }
up=""
for i in $(seq 1 100); do
    up=$(my -e "SELECT 1")
    [ "$up" = 1 ] && break
    sleep 0.1
done
ok "$up" 1 "a full sign-in over the server's RSA key"
my -e "CREATE DATABASE shop; CREATE TABLE shop.t (id int AUTO_INCREMENT PRIMARY KEY, v varchar(20)); INSERT INTO shop.t (v) VALUES ('a'), ('b')" >/dev/null
OWNER=$("$BIN" stats db 2>/dev/null | awk -F'[: ]' '$1=="owns" && $0 ~ /postgres/ {print $2}')
ok "$([ -n "$OWNER" ] && echo found)" found "a shard owns database postgres"
stat_sum() { "$BIN" stats db 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }

cat > "$T/ms.lua" <<'LUA'
-- Connections on a shard that reads postgres from a mirror, each through a write that moves it to the owner.
local owner = tonumber(os.getenv("OWNER"))
local drv = sysbench.sql.driver()
local function say(k, v) print(k .. "|" .. tostring(v)) end
-- The first row's columns by commas, or the error's number, so one wrong answer does not end the script.
local function one(con, sql)
  local okx, rs = pcall(con.query, con, sql)
  if not okx then return "err " .. (string.match(tostring(rs), "errno = (%d+)") or tostring(rs)) end
  local r = rs:fetch_row()
  local out = {}
  for i = 1, rs.nfields do out[#out + 1] = tostring(r[i]) end
  return table.concat(out, ",")
end
local function shard(con) return math.floor(tonumber(one(con, "SELECT CONNECTION_ID()")) / 16777216) end
local function try(con, sql)
  local okx, e = pcall(con.query, con, sql)
  if okx then return "ok" end
  return "err " .. (string.match(tostring(type(e) == "table" and (e.sql_errno or e.message) or e), "errno = (%d+)") or
                    string.match(tostring(e), "^(%d+)$") or tostring(e))
end
-- A connection on a shard other than the owner, read there from its mirror; those on the owner are let go.
local function reader()
  for i = 1, 60 do
    local con = drv:connect()
    if shard(con) ~= owner then return con end
    con:disconnect()
  end
end
-- The rows a prepared SELECT found, which is what sysbench tells of a binary result.
local function exec_int(st, p, n)
  p:set(n)
  local rs = st:execute()
  return rs and tostring(rs.nrows) or "none"
end

-- The connections moved onto a shard, summed over all four.
local function moved_in()
  local h = io.popen(os.getenv("XBIN") .. " stats db 2>/dev/null")
  local n = 0
  for line in h:lines() do n = n + (tonumber(line:match("^moved_in:(%d+)")) or 0) end
  h:close()
  return n
end

-- A REPEATABLE READ block (READ ONLY, or its first statement moves it) whose read the mirror answered keeps that
-- snapshot when a later read moves it: a commit made between the two stays unseen (this front starts in READ-COMMITTED).
local function moved_block()
  local c = reader()
  c:query("SET SESSION transaction_isolation = 'REPEATABLE-READ'")
  c:query("START TRANSACTION READ ONLY")
  local m0 = moved_in()
  local seen0 = tonumber(one(c, "SELECT COUNT(*) FROM t"))
  say("the block read on the mirror", moved_in() == m0 and "yes" or "no")
  local o = drv:connect()
  o:query("INSERT INTO shop.t (v) VALUES ('other')")
  o:disconnect()
  c:query("SET socketley_debug_move = 'reads'")
  say("a moved block's snapshot", tonumber(one(c, "SELECT COUNT(*) FROM t")) - seen0)
  say("the block moved", moved_in() > m0 and "yes" or "no")
  c:query("COMMIT")
  say("after its commit", tonumber(one(c, "SELECT COUNT(*) FROM t")) - seen0)
  c:disconnect()
end

function event()
  if os.getenv("PART") == "moved_block" then return moved_block() end
  -- every shard signs a client without TLS or the key in, by the verifier the first full sign-in left
  local signed = 0
  for i = 1, 16 do
    local okx, con = pcall(drv.connect, drv)
    if okx then signed = signed + 1; con:disconnect() end
  end
  say("signed in without the key", signed)

  local c = reader()
  say("a reader found", c and "yes" or "no")
  if not c then return end
  local home = shard(c)
  c:query("SET @a = 41")
  c:query("SET sql_mode = 'PIPES_AS_CONCAT'")
  c:query("USE shop")
  local sel = c:prepare("SELECT v FROM t WHERE id = ? AND v IN ('a', 'x')")
  local sp = sel:bind_create(sysbench.sql.type.INT)
  sel:bind_param(sp)
  local ins = c:prepare("INSERT INTO t (v) VALUES (?)")
  local ip = ins:bind_create(sysbench.sql.type.VARCHAR, 20)
  ins:bind_param(ip)
  say("read on the mirror", exec_int(sel, sp, 1) .. "," .. exec_int(sel, sp, 2))
  ip:set("x")
  local okx = pcall(ins.execute, ins)
  say("a prepared INSERT moves", okx and "ok" or "err")
  say("its state on the owner", one(c, "SELECT LAST_INSERT_ID(), @a, 'p' || 'q', DATABASE(), @@autocommit"))
  say("its prepared statement on the owner", exec_int(sel, sp, 3))
  say("its number kept", shard(c) == home and "yes" or "no")
  ip:set("x2")
  say("and runs there again", pcall(ins.execute, ins) and one(c, "SELECT LAST_INSERT_ID()") or "err")
  c:disconnect()

  -- a transaction read on the mirror, its write moving it: the owner's ROLLBACK takes the row back
  c = reader()
  c:query("USE shop")
  c:query("START TRANSACTION")
  local before = one(c, "SELECT COUNT(*) FROM t")
  c:query("INSERT INTO t (v) VALUES ('y')")
  say("the transaction sees its row", tonumber(one(c, "SELECT COUNT(*) FROM t")) - tonumber(before))
  c:query("ROLLBACK")
  say("its ROLLBACK", one(c, "SELECT COUNT(*) FROM t WHERE v = 'y'"))
  c:disconnect()

  -- a savepoint made on the mirror is there on the owner for ROLLBACK TO
  c = reader()
  c:query("USE shop")
  c:query("START TRANSACTION")
  c:query("SELECT COUNT(*) FROM t")
  c:query("SAVEPOINT s1")
  c:query("INSERT INTO t (v) VALUES ('q')")
  say("ROLLBACK TO a savepoint made on the mirror", try(c, "ROLLBACK TO SAVEPOINT s1"))
  c:query("INSERT INTO t (v) VALUES ('r')")
  c:query("COMMIT")
  say("its rows", one(c, "SELECT SUM(v = 'q'), SUM(v = 'r') FROM t"))
  c:disconnect()

  -- autocommit=0: the block the first statement began moves with its write
  c = reader()
  c:query("SET autocommit = 0")
  c:query("SELECT COUNT(*) FROM shop.t")
  c:query("INSERT INTO shop.t (v) VALUES ('z')")
  c:query("ROLLBACK")
  say("autocommit=0 rolled back", one(c, "SELECT COUNT(*) FROM shop.t WHERE v = 'z'") .. "," .. one(c, "SELECT @@autocommit"))
  c:disconnect()

  -- a commit on the owner, read by readers on every shard
  c = reader()
  c:query("START TRANSACTION")
  c:query("INSERT INTO shop.t (v) VALUES ('w')")
  c:query("COMMIT")
  c:disconnect()
  local seen = 0
  for i = 1, 8 do
    local r = drv:connect()
    if one(r, "SELECT COUNT(*) FROM shop.t WHERE v = 'w'") == "1" then seen = seen + 1 end
    r:disconnect()
  end
  say("a commit read on every shard", seen)

  -- a session of 400 prepared statements, past what a handover carries: its state goes to the owner ahead of it
  c = reader()
  c:query("USE shop")
  local many = {}
  local pad = string.rep("p", 200)
  for i = 1, 400 do
    local st = c:prepare("SELECT v FROM t WHERE id = ? AND v <> '" .. pad .. i .. "'")
    local p = st:bind_create(sysbench.sql.type.INT)
    st:bind_param(p)
    many[i] = {st, p}
  end
  say("a large session moves", try(c, "INSERT INTO t (v) VALUES ('big')"))
  say("its 400th statement on the owner", exec_int(many[400][1], many[400][2], 1))
  c:disconnect()

  -- KILL of a connection another shard has
  local a = reader()
  local b
  for i = 1, 60 do
    b = drv:connect()
    if shard(b) ~= shard(a) then break end
    b:disconnect()
    b = nil
  end
  local id = one(a, "SELECT CONNECTION_ID()")
  say("KILL on another shard", b and try(b, "KILL " .. id) or "no pair")
  say("the killed connection", try(a, "SELECT 1"))
  say("KILL of no connection", b and try(b, "KILL 1234567") or "no pair")
  if b then b:disconnect() end
end
LUA
sb() { (cd "$T" && OWNER="$OWNER" XBIN="$BIN" timeout 120 sysbench "$@" --db-driver=mysql --mysql-host=127.0.0.1 --mysql-port="$P" \
        --mysql-user=u1 --mysql-password=pw1 --mysql-ssl=off 2>&1); }
moved0=$(stat_sum moved_in)
declare -A got
sb ./ms.lua --mysql-db=shop --events=1 run > "$T/sb.out"
while IFS='|' read -r k v; do got[$k]=$v; done < <(grep '|' "$T/sb.out")
grep -E 'FATAL|error' "$T/sb.out" | head -5 | sed 's/^/  sysbench: /'
v() { echo "${got[$1]:-missing}"; }
ok "$(v 'signed in without the key')" 16 "every shard signs a client without TLS in by the verifier one shard took"
ok "$(v 'a reader found')" yes "a connection read on a shard that does not own postgres"
ok "$(v 'read on the mirror')" "1,0" "a prepared SELECT answered from the mirror"
ok "$(v 'a prepared INSERT moves')" ok "a prepared INSERT on the mirror runs on the owner"
ok "$(v 'its state on the owner')" "3,41,pq,shop,1" "LAST_INSERT_ID, a user variable, sql_mode, the schema and autocommit moved"
ok "$(v 'its prepared statement on the owner')" 1 "the prepared SELECT runs on the owner under its number"
ok "$(v 'its number kept')" yes "CONNECTION_ID stays what the client was told"
ok "$(v 'and runs there again')" 4 "the prepared INSERT runs again on the owner"
ok "$(v 'the transaction sees its row')" 1 "a transaction begun on the mirror sees its row after the move"
ok "$(v 'its ROLLBACK')" 0 "its ROLLBACK on the owner takes the row back"
ok "$(v 'ROLLBACK TO a savepoint made on the mirror')" ok "ROLLBACK TO a savepoint made on the mirror, on the owner"
ok "$(v 'its rows')" "0,1" "the rows after the savepoint gone, the later one kept"
ok "$(v 'autocommit=0 rolled back')" "0,0" "autocommit=0's block moved with its write, and rolled back"
ok "$(v 'a commit read on every shard')" 8 "a commit on the owner read by connections on every shard"
ok "$(v 'a large session moves')" ok "a session of 400 prepared statements moves, its state sent ahead of it"
ok "$(v 'its 400th statement on the owner')" 1 "its last prepared statement runs on the owner"
ok "$(v 'KILL on another shard')" ok "KILL of a connection another shard has"
ok "$(v 'the killed connection')" "err 2013" "the killed connection is gone, closed unanswered as MySQL closes it"
ok "$(v 'KILL of no connection')" "err 1094" "KILL of no connection: 1094"
ok "$(( $(stat_sum moved_in) - moved0 >= 5 ))" 1 "the writes moved their connections to the owner"
ok "$(stat_sum move_refused)" 0 "no move refused"

# Several statements in one packet: a session moved by its INSERT is the one the packet found, so its SETs run once.
twice=0
for i in $(seq 1 12); do
    r=$(my shop <<< "DELIMITER //
SET @n = IFNULL(@n, 0) + 1; INSERT INTO t (v) VALUES (CONCAT('m', @n)); SELECT @n//")
    [ "$r" = 1 ] || { twice=$((twice+1)); echo "  packet $i: $r"; }
done
ok "$twice" 0 "a packet of several statements runs its SETs once on the owner"
ok "$(my -e "SELECT COUNT(*), MIN(v), MAX(v) FROM shop.t WHERE v LIKE 'm%'")" "12|m1|m1" "each packet's INSERT once"

# Restarted, every page is on the disk, so a mirror answers the block's first read and only socketley_debug_move moves it.
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
for i in $(seq 1 100); do
    [ "$("$BIN" stats db 2>/dev/null | grep -c '^protocol:mysql')" = 4 ] && [ "$(my -e "SELECT COUNT(*) > 0 FROM shop.t")" = 1 ] && break
    sleep 0.1
done
OWNER=$("$BIN" stats db 2>/dev/null | awk -F'[: ]' '$1=="owns" && $0 ~ /postgres/ {print $2}')
got=()
PART=moved_block sb ./ms.lua --mysql-db=shop --events=1 run > "$T/sb2.out"
while IFS='|' read -r k v; do got[$k]=$v; done < <(grep '|' "$T/sb2.out")
grep -E 'FATAL|error' "$T/sb2.out" | head -5 | sed 's/^/  sysbench: /'
ok "$(v 'the block read on the mirror')" yes "a REPEATABLE READ block's read answered on the mirror after a restart"
ok "$(v 'the block moved')" yes "its next read moves it to the owner"
ok "$(v "a moved block's snapshot")" 0 "the moved block reads on at its snapshot: not another's commit"
ok "$(v 'after its commit')" 1 "after its COMMIT the other's row"
ok "$("$BIN" stats db 2>/dev/null | grep -c '^protocol:mysql')" 4 "stats name the protocol on every shard"
# Stopped seconds after its sessions moved: every shard's worker ends cleanly, where one crashed on snapshots its moved
# sessions still pinned on stores the stop had closed.
ok "$(runtime_stop_reaped "$BIN" db)" "" "the runtime stops and every shard's worker ends cleanly"

echo ""
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
