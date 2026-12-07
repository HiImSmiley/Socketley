#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# A commit over shards killed at each of its steps: four transfers between leaves on other shards are held, one before
# PREPARE, one after it, one after its decision and one after its first participant's COMMIT PREPARED; the shards of
# their sessions (the coordinators) are killed, then in a second pass the other shards (the participants). After the
# restart each transfer is whole or gone as its step says, no row stays locked and the money adds up.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a participant that commits or rolls back other than the decision says: a transfer kept on one leaf and lost on
#     the other, so its pair's sum or the total changes
#   * a transfer without a decision committed, or one with a decision rolled back
#   * a participant in doubt, or a participant's open transaction whose coordinator died, that keeps its rows locked
#   * a hold that never happens (the step is not reached), which the first check of each pass shows
#   * a shard that stops while a participant's session or a call put off to a later turn still holds a transaction of
#     its closed engine: it dies on SIGSEGV, and runtime_stop_reaped names the signal
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL=$(pg_tool psql)
[ -n "$PSQL" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sqldb_part_commit_kill
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2327))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a commit over shards killed at each step ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
daemon_start "$BIN"
"$BIN" create sql pk -p "$P" --shards 8 --bind 127.0.0.1 --users "$T/users" --dir "$T/pk" --fsync always -s >/dev/null 2>&1
ok "$?" 0 "a runtime of eight shards starts"
sql_ready "$P" >/dev/null 2>&1
q() { sql_psql "$P" postgres postgres postgres "$@" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }

leaves=""; for i in 0 1 2 3 4 5 6 7; do leaves+="CREATE TABLE acc$i PARTITION OF acc FOR VALUES WITH (MODULUS 8, REMAINDER $i);"; done
q "CREATE TABLE acc (id int PRIMARY KEY, bal int NOT NULL) PARTITION BY HASH (id)" "$leaves" \
  "INSERT INTO acc SELECT g, 1000 FROM generate_series(1, 800) g" >/dev/null
ok "$(q "SELECT count(*), sum(bal) FROM acc")" "800|800000" "the accounts are loaded"
steps=(prepare prepared hold partial)
# Each step's transfer moves 7 from the first account of one leaf to the first of the next: two leaves, two shards.
declare -A from to
for k in 0 1 2 3; do
    from[$k]=$(q "SELECT min(id) FROM acc$((2 * k))"); to[$k]=$(q "SELECT min(id) FROM acc$((2 * k + 1))")
done
pair() { q "SELECT (SELECT bal FROM acc WHERE id = ${from[$1]}) || ',' || (SELECT bal FROM acc WHERE id = ${to[$1]})"; }

pass() {
    local who=$1 held0 k pids=() coord="" all victims="" s
    held0=$(grep -c 'socketley.debug_part_commit holds' "$SOCKETLEY_DLOG")
    for k in 0 1 2 3; do
        printf '%s\n' "SET socketley.debug_part_commit = ${steps[$k]};" "SELECT pg_backend_pid();" "BEGIN;" \
            "UPDATE acc SET bal = bal - 7 WHERE id = ${from[$k]};" "UPDATE acc SET bal = bal + 7 WHERE id = ${to[$k]};" \
            "COMMIT;" | timeout 60 "$PSQL" -X -qAt -h 127.0.0.1 -p "$P" -U postgres -d postgres -f - > "$T/s$k" 2>&1 &
        pids+=($!)
    done
    for _ in $(seq 1 100); do
        [ "$(( $(grep -c 'socketley.debug_part_commit holds' "$SOCKETLEY_DLOG") - held0 ))" -ge 4 ] && break; sleep 0.1
    done
    ok "$(( $(grep -c 'socketley.debug_part_commit holds' "$SOCKETLEY_DLOG") - held0 ))" 4 \
       "$who: the four transfers are held at their steps"
    for k in 0 1 2 3; do s=$(head -1 "$T/s$k"); [ -n "$s" ] && coord+=" $((s >> 24))"; done
    all=$("$BIN" stats pk 2>/dev/null | sed -n 's/^shard_pids://p' | tr ',' ' ')
    local i=0 p
    for p in $all; do
        case " $coord " in *" $i "*) [ "$who" = coordinators ] && victims+=" $p";; *) [ "$who" = participants ] && victims+=" $p";; esac
        i=$((i + 1))
    done
    [ -n "$victims" ] && kill -9 $victims
    # The sessions still held end with the stop, which the shards not killed take without a signal.
    local crashed0 crashed1
    crashed0=$(grep -cE 'killed by signal (6|11)' "$SOCKETLEY_DLOG")
    runtime_stop_reaped "$BIN" pk >/dev/null
    crashed1=$(grep -cE 'killed by signal (6|11)' "$SOCKETLEY_DLOG")
    ok "$((crashed1 - crashed0))" 0 "$who: the shards not killed stop without a crash"
    wait "${pids[@]}" 2>/dev/null
    "$BIN" start pk >/dev/null 2>&1
    sql_ready "$P" >/dev/null 2>&1
    # The participants wait 30 s for their coordinator before they ask; every row is free once all have settled.
    local free=""
    for _ in $(seq 1 90); do
        free=$(printf '%s\n' "SET lock_timeout = '300ms';" "UPDATE acc SET bal = bal;" | "$PSQL" -X -At -h 127.0.0.1 -p "$P" \
            -U postgres -d postgres -f - 2>&1 | sed 's/^psql:[^:]*:[0-9]*: //' | tr '\n' ' ')
        [ "$free" = "SET UPDATE 800 " ] && break; sleep 1
    done
    ok "$free" "SET UPDATE 800 " "$who: no row stays locked after the restart"
    ok "$(q "SELECT sum(bal) FROM acc")" 800000 "$who: the money adds up"
    ok "$(pair 0)" "${want[0]}" "$who: the transfer held before PREPARE is gone"
    ok "$(pair 1)" "${want[1]}" "$who: the transfer held after PREPARE, without a decision, is gone"
    ok "$(pair 2)" "${want[2]}" "$who: the transfer held after its decision is whole"
    ok "$(pair 3)" "${want[3]}" "$who: the transfer held after one COMMIT PREPARED is whole"
}

declare -A want
want[0]="1000,1000"; want[1]="1000,1000"; want[2]="993,1007"; want[3]="993,1007"
pass coordinators
want[2]="986,1014"; want[3]="986,1014"
pass participants

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
