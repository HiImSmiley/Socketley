#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, device and port window, so it runs beside the others
# A write set moved to pages on a disk slower than the statement: the runtime's directory on a device that takes one
# write at a time, each held 2 ms (lib_power_cut.sh: dm-delay on writes, mounted sync), an INSERT of 400k rows of 300
# bytes past --max-tx-bytes 32M at --cache 16M. The worker's peak stays near the write set's bound, not the rows'.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the statement running ahead of the writes of the runs it moved to pages: each run's pages wait dirty in the pool
#     for the disk, so a slow disk holds every one of them at once (test_sqldb_memory_bound's 2M-row INSERT peaked at
#     622-669 MB instead of ~275 MB beside eleven other test files on the desktop, 2026-12-05)
#   * a statement that waits for them and never goes on (the count, and the time bound)
#
# RED on team/sql d4f0bc85c (desktop, 2 ms and 1 ms a write): peak 444 / 302 MB, the pool 12.5k dirty pages over its
# 2,048 for the first ~30 s; a wait per run of the write set (bulk_load::busy) changed nothing, each run being under
# its 1,024 writes.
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

echo "=== Integration: a write set moved to pages on a slow disk stays within its bound ==="
[ -n "$(psql_bin)" ] || { echo "  SKIP: psql is required"; exit 0; }
export PC_WRITE_DELAY_MS=${PC_WRITE_DELAY_MS:-2} PC_MOUNT_OPTS=sync PC_SIZE=1G
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_spill_slow
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2351))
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
"$BIN" create sql slow -p "$P" --users "$T/users" --dir "${PC_MNT[s]}/db" --fsync never --cache 16M \
    --max-tx-bytes 32M -s >/dev/null 2>&1 || { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" >/dev/null || { bad "the runtime answers" "no answer"; exit 1; }
WPID=$("$BIN" stats slow 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$P" app app-pw postgres "CREATE TABLE r (a int PRIMARY KEY, c text)" >/dev/null
( while kill -0 "$WPID" 2>/dev/null; do echo "$(date +%s) $(awk '/^VmRSS/{print $2}' "/proc/$WPID/status") $("$BIN" stats slow 2>/dev/null | grep -E 'dirty|pool|cache' | tr '\n' ' ')"; sleep 2; done ) > "$T/rss.log" 2>&1 &
s0=$(date +%s)
out=$(PGPASSWORD=app-pw timeout 600 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" \
      -c "INSERT INTO r SELECT g, repeat('x', 300) FROM generate_series(1, 400000) g" 2>&1)
secs=$(( $(date +%s) - s0 ))
same "an INSERT of 400k rows past --max-tx-bytes 32M answers" "$out" ""
hwm=$(( $(awk '/^VmHWM/{print $2}' "/proc/$WPID/status") / 1024 ))
cp "$T/rss.log" "${SPILL_RSS_LOG:-/dev/null}" 2>/dev/null
echo "    INSERT of 120 MB of rows on a disk of one 2 ms write at a time: ${secs} s, the worker's peak ${hwm} MB"
# The write set's 32 MB, the pool's 16 MB, one run's pages in flight and the process itself.
same "the peak stays under 128 MB, where the rows are 120 MB and the write set's bound 32 MB" \
   "$([ "$hwm" -lt 128 ] && echo bounded || echo "${hwm} MB")" bounded
same "every row is there once" "$(sql_psql "$P" app app-pw postgres "SELECT count(*), sum(length(c)) FROM r")" "400000|120000000"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
