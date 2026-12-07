#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory, devices and port window, so it runs beside the others
# Integration test: three sql nodes (--nodes) and one transaction of 170 MB at the leader whose write set moved to
# pages, so its delta trees go into the log as 'R' entries that every follower builds on its own pages. One follower
# logs at full speed (its database's raft directory on the fast temporary disk) and builds pages slowly (its page file
# on a device of one write at a time, 1 ms each: dm-delay mounted sync, lib_power_cut.sh), as a follower whose pages
# cost more than its log. Its dirty pages stay near its pool's bound (the pool's brake, as a spill's writer has), and
# it holds no more of the commit unread than the leader's pace lets it (the apply window: 96 pieces past what it was
# handed and did not build, counted at the leader), whatever the commit's size; every row reaches both followers.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a follower that builds another node's runs into its pool as fast as they come: each run's load stays under its
#     own bound, the commit's 21 runs together left 22.4k dirty pages (175 MB) at --cache 16M
#   * a leader that paces only by its followers' logs: a follower held by that brake keeps every committed entry it
#     has not built yet, and its memory grows with the commit
#   * a pause that is never let go: the commit does not answer
#   * rows lost or doubled on a follower that built the trees under the pace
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

echo "=== Integration: a follower slower to build pages than to log holds a bounded backlog ==="
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
# A delay layer on every device, 0 ms until the follower to slow is known.
export PC_WRITE_DELAY_MS=0 PC_SIZE=1G
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate sqldb_nodes_apply_window
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2451))
declare -A PORT=([a]=$B [b]=$((B + 10)) [c]=$((B + 20)))
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
for n in a b c; do pc_make $n "$T/m$n" || { bad "$n: device" "dm-delay"; exit 1; }; done
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m 127.0.0.1:${PORT[$m]} 127.0.0.1:$((PORT[$m] + 5))"; done
      echo "voters a b c"; echo "key cluster the-cluster-secret-0123456789"; } > "$T/$n.nodes"
    "$BIN" create sql $n -p "${PORT[$n]}" --users "$T/users" --dir "${PC_MNT[$n]}/db" --cache 16M --max-tx-bytes 64M \
        --nodes "$T/$n.nodes" -s >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for n in a b c; do sql_ready "${PORT[$n]}" >/dev/null 2>&1 || bad "node $n answers" "no answer"; done
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout "${4:-20}" "$(psql_bin)" -XAtq "host=127.0.0.1 port=${PORT[$1]} user=app dbname=${3:-shop}" -c "$2" 2>&1; }
leader_of() {   # [database]
    local n; for n in a b c; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="${1:-shop}" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
    echo none
}
for _ in $(seq 1 150); do for n in a b c; do [ -z "$(q $n "CREATE DATABASE shop" postgres)" ] && break 2; done; sleep 0.2; done
L=none; for _ in $(seq 1 150); do L=$(leader_of); [ "$L" != none ] && [ "$L" = "$(leader_of socketley_global)" ] && break; sleep 0.2; done
same "shop has a leader" "$([ "$L" != none ] && echo yes)" "yes"
S=""; F=""; for n in a b c; do [ $n = "$L" ] && continue; [ -z "$S" ] && S=$n || F=$n; done
q "$L" "CREATE TABLE t (a int PRIMARY KEY, b text)" >/dev/null
for _ in $(seq 1 100); do [ "$(q "$S" "SELECT count(*) FROM t")" = 0 ] && break; sleep 0.2; done

# The slow follower: shop's raft directory moved to the fast disk, its device then one 1 ms write at a time.
"$BIN" stop "$S" >/dev/null 2>&1
raft=$(ls -dt "${PC_MNT[$S]}"/db/db/*/raft 2>/dev/null | head -1)
[ -n "$raft" ] && mv "$raft" "$T/raft-$S" && ln -s "$T/raft-$S" "$raft" || { bad "shop's raft directory on $S" "'$raft'"; exit 1; }
f="/dev/mapper/${PC_DM[$S]}"
sudo -n dmsetup suspend --nolockfs "${PC_TOP[$S]}" &&
    sudo -n dmsetup reload "${PC_TOP[$S]}" --table "0 ${PC_SECTORS[$S]} delay $f 0 0 $f 0 1 $f 0 0" &&
    sudo -n dmsetup resume "${PC_TOP[$S]}" && sudo -n mount -o remount,sync "${PC_MNT[$S]}" ||
    { bad "follower $S slowed" "dmsetup or remount"; exit 1; }
# The device's time for one write, which each page the slow follower builds waits for: 1 ms meant, 42 ms on a VM's disk.
t0=$(date +%s%N); sudo -n dd if=/dev/zero of="${PC_MNT[$S]}/probe" bs=8k count=100 2>/dev/null; sudo -n rm -f "${PC_MNT[$S]}/probe"
per_write_us=$(( ($(date +%s%N) - t0) / 1000 / 100 ))
# The table's pages (about 26k for the 800k rows) three times over, five minutes at least: its wait for the last rows.
SLOW_S=$(( 800000 / 30 * per_write_us * 3 / 1000000 + 300 ))
"$BIN" start "$S" >/dev/null 2>&1
sql_ready "${PORT[$S]}" >/dev/null 2>&1 || bad "follower $S answers again" "no answer"
for _ in $(seq 1 150); do [ "$(q "$S" "SELECT count(*) FROM t")" = 0 ] && break; sleep 0.2; done

ROWS=800000
# What the slow follower holds, each second, for the report.
( while :; do echo "$(date +%s) $("$BIN" stats "$S" 2>/dev/null | grep -E '^db_(apply_backlog_peak|pages_dirty|pages_cached|page_reads|bundles|commits):' | tr '\n' ' ') $("$BIN" "$S" nodes 2>/dev/null | awk -F'\t' '$1=="shop"' | tr '\t' ' ')"; sleep 1; done ) > "$T/slow.log" 2>&1 &
WATCH=$!
s0=$(date +%s)
same "the leader commits $ROWS rows (170 MB) whose write set moved to pages" \
     "$(q "$L" "INSERT INTO t SELECT g, repeat('x', 200) FROM generate_series(1, $ROWS) g" shop 1200)" ""
echo "    the commit took $(( $(date +%s) - s0 )) s with follower $S's pages slowed"
echo "    the slow follower's device: ${per_write_us} us a write, its rows awaited ${SLOW_S} s"
for n in "$F" "$S"; do
    lim=300; [ "$n" = "$S" ] && lim=$SLOW_S; s1=$(date +%s); end=$(( s1 + lim )); got=""
    while [ "$(date +%s)" -lt "$end" ]; do
        got=$(q "$n" "SELECT count(*), count(DISTINCT a), max(a) FROM t" shop 60); [ "$got" = "$ROWS|$ROWS|$ROWS" ] && break; sleep 0.5
    done
    same "follower $n shows every row once" "$got" "$ROWS|$ROWS|$ROWS"
    echo "    follower $n had every row $(( $(date +%s) - s1 )) s after the commit"
done
kill "$WATCH" 2>/dev/null
echo "    the slow follower each second:"; sed 's/^/      /' "$T/slow.log" | head -40
peak() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^db_apply_backlog_peak: *//p' | head -1; }
ps=$(peak "$S"); pf=$(peak "$F")
echo "    backlog peak: slow follower $S $((${ps:-0} / 1048576)) MB, follower $F $((${pf:-0} / 1048576)) MB"
dirty=$(sed -n 's/.*db_pages_dirty:\([0-9]*\).*/\1/p' "$T/slow.log" | sort -n | tail -1)
echo "    the slow follower's most dirty pages: ${dirty:-none} (pool bound 2048)"
same "the slow follower's dirty pages stay near its pool's bound, not the commit's" \
     "$([ -n "$dirty" ] && [ "$dirty" -le 5120 ] && echo bounded || echo "${dirty:-none} pages")" "bounded"
same "the slow follower held at most 104 MB of the commit unread" \
     "$([ -n "$ps" ] && [ "$ps" -le $((104 << 20)) ] && echo bounded || echo "${ps:-none} bytes")" "bounded"
same "the slow follower read part of the commit through the window" "$([ "${ps:-0}" -gt $((8 << 20)) ] && echo yes)" "yes"

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
