#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, device and port window, so it runs beside the others
# A write set moved to pages on a disk slower than the statement: the runtime's directory on a device that takes one
# write at a time, each held 2 ms (lib_power_cut.sh: dm-delay on writes, mounted sync), an INSERT of rows of 300 bytes
# twice --max-tx-bytes at a --cache half of it. The worker's peak stays near the write set's bound, not the rows'.
# The statement's deadline comes from the device's measured write time: a VM's disk takes 4.4 times the desktop's.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the statement running ahead of the writes of the runs it moved to pages: each run's pages wait dirty in the pool
#     for the disk, so a slow disk holds every one of them at once (test_sqldb_memory_bound's 2M-row INSERT peaked at
#     622-669 MB instead of ~275 MB beside eleven other test files on the desktop, 2026-12-05)
#   * a statement that waits for them and never goes on (the count, and the deadline: a client the deadline stops
#     is a failure that says so, not an empty answer)
#   * COPY's reader fed all the session holds whenever a row is read: while the statement waits on the disk, the
#     session reads the client again and the reader ends up holding all that was sent
#
# RED on team/sql d4f0bc85c (desktop, 2 ms and 1 ms a write): peak 444 / 302 MB, the pool 12.5k dirty pages over its
# 2,048 for the first ~30 s; a wait per run of the write set (bulk_load::busy) changed nothing, each run being under
# its 1,024 writes. With these sizes (63 MB of rows, desktop, 2 ms): the brake off 180 MB, on 70 MB, both 115 s; at
# --max-tx-bytes 16M they part too little (88 against 52 MB).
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
# The sizes: the rows twice the write set's bound, the pool half of it; SPILL_TX_MB scales all three.
TX=${SPILL_TX_MB:-32}; CACHE=$((TX / 2)); ROWS=$((TX * 2 * 1024 * 1024 / 300)); BOUND=${SPILL_BOUND_MB:-$((TX * 2 + CACHE + 48))}
# The device's time for one write of the sync mount, which each page the statement moves out waits for.
t0=$(date +%s%N); sudo -n dd if=/dev/zero of="${PC_MNT[s]}/probe" bs=8k count=200 2>/dev/null; sudo -n rm -f "${PC_MNT[s]}/probe"
per_write_us=$(( ($(date +%s%N) - t0) / 1000 / 200 ))
# About one write per 11 rows (37k for 400k on the desktop), five times over, and a minute: a VM's write time moves
# with its load, and ran at twice the probe's (laptop VM: 13.8 ms probed, 618 s for the 223k rows).
DEADLINE=${SPILL_DEADLINE_S:-$(( ROWS / 11 * per_write_us * 5 / 1000000 + 60 ))}
echo "    the device: ${per_write_us} us a write; $ROWS rows past --max-tx-bytes ${TX}M at --cache ${CACHE}M, deadline ${DEADLINE} s"
"$BIN" create sql slow -p "$P" --users "$T/users" --dir "${PC_MNT[s]}/db" --fsync never --cache ${CACHE}M \
    --max-tx-bytes ${TX}M -s >/dev/null 2>&1 || { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" >/dev/null || { bad "the runtime answers" "no answer"; exit 1; }
WPID=$("$BIN" stats slow 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$P" app app-pw postgres "CREATE TABLE r (a int PRIMARY KEY, c text)" >/dev/null
( while kill -0 "$WPID" 2>/dev/null; do echo "$(date +%s) $(awk '/^VmRSS/{print $2}' "/proc/$WPID/status") $("$BIN" stats slow 2>/dev/null | grep -E 'dirty|pool|cache' | tr '\n' ' ')"; sleep 2; done ) > "$T/rss.log" 2>&1 &
s0=$(date +%s)
out=$(PGPASSWORD=app-pw timeout "$DEADLINE" "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" \
      -c "INSERT INTO r SELECT g, repeat('x', 300) FROM generate_series(1, $ROWS) g" 2>&1)
rc=$?
secs=$(( $(date +%s) - s0 ))
[ "$rc" = 124 ] && out="no answer: the deadline of $DEADLINE s stopped the client (${per_write_us} us a write; $(tail -1 "$T/rss.log"))"
same "an INSERT of $ROWS rows past --max-tx-bytes ${TX}M answers" "$out" ""
hwm=$(( $(awk '/^VmHWM/{print $2}' "/proc/$WPID/status") / 1024 ))
cp "$T/rss.log" "${SPILL_RSS_LOG:-/dev/null}" 2>/dev/null
echo "    INSERT of $((ROWS * 300 / 1048576)) MB of rows on a disk of one ${PC_WRITE_DELAY_MS} ms write at a time: ${secs} s, the worker's peak ${hwm} MB"
# The write set's bound, the pool, one run's pages in flight and the process itself.
same "the peak stays under $BOUND MB, where the rows are $((ROWS * 300 / 1048576)) MB and the write set's bound ${TX} MB" \
   "$([ "$hwm" -lt "$BOUND" ] && echo bounded || echo "${hwm} MB")" bounded
same "every row is there once" "$(sql_psql "$P" app app-pw postgres "SELECT count(*), sum(length(c)) FROM r")" "$ROWS|$((ROWS * 300))"

# Twice the rows by COPY into a fresh runtime on the slow device: the statement waits on its page writes again and
# again, and what the client sends meanwhile stays in the session's 8 MB and the reader's 8 MB, beside the write set
# and the pool, not all it sent (pgbench -i -s 100 grew a leader's COPY buffer by 428 MB, 2026-12-07).
P2=$((P + 1))
"$BIN" create sql copyslow -p "$P2" --users "$T/users" --dir "${PC_MNT[s]}/copy" --fsync never --cache ${CACHE}M \
    --max-tx-bytes ${TX}M -s >/dev/null 2>&1 || { bad "the COPY runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P2" >/dev/null || { bad "the COPY runtime answers" "no answer"; exit 1; }
CROWS=$((ROWS * 2))
CPID=$("$BIN" stats copyslow 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$P2" app app-pw postgres "CREATE TABLE r (a int PRIMARY KEY, c text)" >/dev/null
python3 -c "
import sys
pad = 'x' * 300
w = sys.stdout.write
for i in range(1, $CROWS + 1):
    w(f'{i}\t{pad}\n')
" > "$T/rows"
anon() { awk '/^RssAnon:/ {print int($2 / 1024)}' "/proc/$CPID/status"; }
before=$(anon); peak=$before
s0=$(date +%s)
PGPASSWORD=app-pw timeout "$DEADLINE" "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P2 user=app dbname=postgres sslmode=disable" \
    -c "COPY r FROM STDIN" < "$T/rows" > "$T/copy.out" 2>&1 &
COPY=$!
while kill -0 "$COPY" 2>/dev/null; do a=$(anon); [ "${a:-0}" -gt "$peak" ] && peak=$a; sleep 0.2; done
wait "$COPY"; rc=$?
CBOUND=$((TX / 8 + CACHE + 48))
echo "    COPY of $CROWS rows: ${rc} after $(( $(date +%s) - s0 )) s, the runtime grew $((peak - before)) MB (bound ${CBOUND})"
same "the COPY ends" "$rc $(head -c 200 "$T/copy.out")" "0 "
same "while the COPY waits on the disk the runtime holds its buffers, the write set and the pool, not the rows sent" \
   "$([ $((peak - before)) -lt "$CBOUND" ] && echo bounded || echo "grew $((peak - before)) MB")" bounded
same "every COPY row is there once" "$(sql_psql "$P2" app app-pw postgres "SELECT count(*), sum(length(c)) FROM r")" "$CROWS|$((CROWS * 300))"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
