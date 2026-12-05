#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, device and port window, so it runs beside the others
# A driver that signs in while the database's catalog is still being written or read: the runtime's directory on a
# device that holds every flush 1.5 s (lib_power_cut.sh, dm-delay), so a new database's first catalog commit takes that
# long. asyncpg and psycopg connect the moment the port answers and send their first statement by Parse at once.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a sign-in answered before the catalog is read, whose Parse is then refused with 57P03 "the database system is
#     starting up" (a simple query waited, Parse did not): asyncpg and psycopg failed so in test_sqldb_drivers beside
#     eleven other files on the desktop, 2026-12-05, and only there
#   * a sign-in that waits for the catalog and never goes on (the time bound)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
. "$HERE/lib_power_cut.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a driver signing in while the catalog is written waits for it ==="
PY=${PYTHON:-python3}
"$PY" -c 'import asyncpg, psycopg' 2>/dev/null || { echo "  SKIP: asyncpg and psycopg are required"; exit 0; }
export PC_FLUSH_DELAY_MS=${PC_FLUSH_DELAY_MS:-1500}
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_sign_in_reading
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2357))
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
pc_make s "$T/ms" || { bad "the slow device" "dm-delay"; exit 1; }
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"

# Each driver connects again while the port refuses or the runtime says it starts, then sends its first statement.
drive() {
    timeout 120 "$PY" - "$P" "$1" > "$T/$1.out" 2>&1 <<'PY'
import asyncio, sys, time, traceback
port, which = int(sys.argv[1]), sys.argv[2]
t0 = time.monotonic()
def connected():
    print("connect_ms", int((time.monotonic() - t0) * 1000), flush=True)
async def via_asyncpg():
    import asyncpg
    while True:
        try:
            c = await asyncpg.connect(host="127.0.0.1", port=port, user="app", password="app-pw",
                                      database="postgres", ssl=False)
            break
        except (OSError, asyncpg.exceptions.CannotConnectNowError):
            if time.monotonic() - t0 > 60: raise
            await asyncio.sleep(0.02)
    connected()
    print("answer", await c.fetchval("select $1::int + 1", 41), flush=True)
    await c.close()
def via_psycopg():
    import psycopg
    while True:
        try:
            c = psycopg.connect(host="127.0.0.1", port=port, user="app", password="app-pw", dbname="postgres",
                                sslmode="disable")
            break
        except psycopg.OperationalError as e:
            if time.monotonic() - t0 > 60 or "starting up" not in str(e) and "refused" not in str(e): raise
            time.sleep(0.02)
    connected()
    print("answer", c.execute("select %s::int + 1", (41,), prepare=True).fetchone()[0], flush=True)
    c.close()
try:
    asyncio.run(via_asyncpg()) if which == "asyncpg" else via_psycopg()
except Exception:
    print("error", traceback.format_exc().strip().splitlines()[-1], flush=True)
    traceback.print_exc()
PY
}

# Both drivers wait at the port before the runtime is made, so they sign in while its first catalog is written.
drive asyncpg & A=$!
drive psycopg & B=$!
s0=$(date +%s)
"$BIN" create sql slow -p "$P" --users "$T/users" --dir "${PC_MNT[s]}/db" -s >/dev/null 2>&1 \
    || { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
wait "$A" "$B"
secs=$(( $(date +%s) - s0 ))
for d in asyncpg psycopg; do
    same "$d's first statement after signing in during the catalog's first write is answered" \
        "$(sed -n 's/^answer //p' "$T/$d.out" | head -1)" "42"
    grep -q '^error' "$T/$d.out" && sed 's/^/      /' "$T/$d.out" | tail -6
done
echo "    signed in after: asyncpg $(sed -n 's/^connect_ms //p' "$T/asyncpg.out") ms, psycopg $(sed -n 's/^connect_ms //p' "$T/psycopg.out") ms"
[ "$secs" -lt 90 ] && ok "both answered within 90 s (${secs} s)" || bad "both answered within 90 s" "${secs} s"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
