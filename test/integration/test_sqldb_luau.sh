#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# LANGUAGE luau (plan sqlext_P58 6.5): Lua for a superuser's own code, in CREATE FUNCTION, PROCEDURE and DO, in a state
# of its own beside LANGUAGE lua's sandbox: io, os, package, load and writable globals, LuaJIT's compiler under the
# daemon's deadline watch, require("ffi") only on a runtime made with --lua-ffi, no C module and no debug library,
# LANGUAGE lua's values, sql.* and bounds. A loop the compiler keeps from the deadline's hook ends the worker, which the
# daemon starts again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a non-superuser allowed to make a luau function or run a luau block
#   * luau sharing lua's sandbox (no io, os or compiler) or lua reaching luau's libraries or globals
#   * require("ffi") open without --lua-ffi, or closed with it; package.loadlib, a C searcher or debug.sethook left
#   * a compiled endless loop holding the runtime past its deadline instead of ending its worker (on aarch64: of
#     being stopped in it)
#   * pg_language or pg_proc without the language, a luau function lost on restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_luau
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2405))
P2=$((SL_PORT_BASE + 2406))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: LANGUAGE luau ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" app app-pw || { echo "  FAIL: no second users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
"$BIN" create sql dbffi -p "$P2" --users "$T/users" --dir "$T/dbffi" --lua-ffi -s >/dev/null 2>&1 || { echo "  FAIL: the --lua-ffi runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
sql_ready "$P2" || { echo "  FAIL: the --lua-ffi runtime does not answer"; exit 1; }
"$BIN" db query "GRANT CREATE ON SCHEMA public TO app" >/dev/null 2>&1

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
# The statements on stdin through one session, its answers on one line.
s()  { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=${1:-$P} user=postgres dbname=postgres" 2>&1 |
       sed 's/^psql:<stdin>:[0-9]*: //' | grep -v '^HINT\|^LINE\|^ *^\|^CONTEXT' | tr '\n' ' ' | sed 's/ $//'; }
sa() { PGPASSWORD=app-pw timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres" 2>&1 |
       sed 's/^psql:<stdin>:[0-9]*: //' | grep -v '^HINT\|^LINE\|^ *^' | tr '\n' ' ' | sed 's/ $//'; }

ok "$(s <<'SQL'
CREATE FUNCTION libs() RETURNS text LANGUAGE luau AS $$
  return table.concat({type(io), type(os.time()), type(load), type(require), tostring(jit and jit.status()),
                       tostring(debug), tostring(package.loadlib), package.cpath}, ' ')
$$;
SELECT libs();
SQL
)" 'table number function function true nil nil ' 'luau has io, os, load, require and the compiler; no debug, loadlib or C path'

ok "$(s <<'SQL'
CREATE FUNCTION sandbox() RETURNS text LANGUAGE lua AS $$ return tostring(io) .. ' ' .. tostring(jit) .. ' ' .. tostring(os) $$;
SELECT sandbox();
SQL
)" 'nil nil nil' 'lua keeps its sandbox beside luau'

ok "$(s <<SQL
CREATE FUNCTION fileio(path text) RETURNS text LANGUAGE luau AS \$\$
  local f = assert(io.open(path, 'w')) f:write('kept ', 42) f:close()
  f = assert(io.open(path)) local t = f:read('*a') f:close() os.remove(path)
  return t
\$\$;
SELECT fileio('$T/luau.txt');
SQL
)" 'kept 42' 'a luau function writes and reads a file'

ok "$(s <<'SQL'
CREATE FUNCTION counter() RETURNS int LANGUAGE luau AS 'n = (n or 0) + 1 return n';
CREATE FUNCTION peek() RETURNS text LANGUAGE lua AS 'return tostring(n)';
SELECT counter(); SELECT counter(); SELECT peek();
SQL
)" '1 2 nil' "luau's globals last between calls and stay out of lua's state"

ok "$(s <<'SQL'
CREATE FUNCTION want(m text) RETURNS text LANGUAGE luau AS $$
  local ok, e = pcall(require, m) return tostring(ok) .. ' ' .. (ok and type(e) or tostring(e):match("^module '[^']*' not found") or e)
$$;
SELECT want('ffi'); SELECT want('socket'); SELECT want('lpeg');
SQL
)" "false module 'ffi' not found false module 'socket' not found false module 'lpeg' not found" \
   'without --lua-ffi neither ffi nor a C module is found'

ok "$(s "$P2" <<'SQL'
CREATE FUNCTION pid_ffi() RETURNS bool LANGUAGE luau AS $$
  local ffi = require('ffi') ffi.cdef('int getpid(void);') return ffi.C.getpid() > 0
$$;
SELECT pid_ffi();
CREATE FUNCTION ffi_in_lua() RETURNS text LANGUAGE lua AS 'return tostring(require)';
SELECT ffi_in_lua();
SQL
)" 't nil' 'with --lua-ffi luau requires ffi and calls C; lua still has no require'

ok "$(s <<'SQL'
CREATE TABLE seen (v int);
DO LANGUAGE luau $$ for i = 1, 3 do sql.exec('INSERT INTO seen VALUES ($1)', {i * (os.time() > 0 and 10 or 0)}) end $$;
CREATE PROCEDURE add_seen(x int) LANGUAGE luau AS $$ sql.exec('INSERT INTO seen VALUES ($1)', {x}) $$;
CALL add_seen(7);
SELECT string_agg(v::text, ',' ORDER BY v) FROM seen;
SQL
)" '7,10,20,30' 'DO and a procedure in luau run statements through sql.exec'

ok "$(sa <<'SQL'
CREATE FUNCTION mine() RETURNS int LANGUAGE luau AS 'return 1';
DO LANGUAGE luau 'return';
SQL
)" 'ERROR:  permission denied for language luau ERROR:  permission denied for language luau' \
   'a non-superuser makes no luau function and runs no luau block'

ok "$(s <<'SQL'
SELECT lanname, lanpltrusted, lanispl FROM pg_language WHERE lanname IN ('lua', 'luau') ORDER BY 1;
SELECT l.lanname FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.proname = 'counter';
SELECT pg_get_functiondef('counter'::regproc) LIKE '%LANGUAGE luau%';
SQL
)" 'lua|f|t luau|f|t luau t' 'pg_language has luau as untrusted, pg_proc and pg_get_functiondef name it'

ok "$(s <<'SQL'
CREATE FUNCTION slow() RETURNS int LANGUAGE luau AS 'jit.off(true, true) local i = 0 while true do i = i + 1 end';
SET statement_timeout = 200;
SELECT slow();
RESET statement_timeout;
SELECT counter() > 2;
SQL
)" 'ERROR:  canceling statement due to statement timeout t' \
   'an interpreted luau loop ends at statement_timeout with 57014, the worker and its globals kept'

# A compiled loop: the hook never fires in it, so the daemon's watch ends the worker and starts it again.
s <<'SQL' >/dev/null
CREATE FUNCTION spin() RETURNS int LANGUAGE luau AS 'local i = 0 while true do i = i + 1 end';
SQL
pid0=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
t0=$(date +%s%N)
out=$(printf 'SET statement_timeout = 300;\nSELECT spin();\n' | s)
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
echo "  spin ended after $ms ms: $out"
back=0
for i in $(seq 1 30); do
    [ "$(echo 'SELECT counter() > 0' | s)" = t ] && { back=1; break; }
    sleep 0.5
done
pid1=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
if [ "$(uname -m)" = aarch64 ]; then
    # A compiled trace sees the hook the watch's signal sets on aarch64 (test_lua_deadline_watched): 57014, same worker.
    ok "$([ "$ms" -lt 5000 ] && [ "$back" = 1 ] && [ "$pid0" = "$pid1" ] &&
          [ "$out" = 'ERROR:  canceling statement due to statement timeout' ] && echo yes)" yes \
       'a compiled endless loop under statement_timeout is stopped in its worker on aarch64, which answers again'
else
    ok "$([ "$ms" -lt 5000 ] && [ "$back" = 1 ] && [ -n "$pid1" ] && [ "$pid0" != "$pid1" ] && echo yes)" yes \
       'a compiled endless loop under statement_timeout ends the worker within its watch, and the runtime answers again'
fi

"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" >/dev/null || { echo "  FAIL: the runtime does not answer after a restart"; exit 1; }
ok "$(echo "SELECT counter(), libs() LIKE 'table number%'" | s)" '1|t' 'luau functions after a restart, their globals begun again'

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
