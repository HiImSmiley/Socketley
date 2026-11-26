#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --replicate through a power cut of the source, of the replica, and of both at once, then of a
# second replica on --fsync interval.  Each runtime's directory lies on its own dm-flakey device (lib_power_cut.sh);
# the cut devices drop every write from then on, every process is killed and the cut filesystems unmounted, then
# mounted again as the disks hold them and the runtimes started.  The source and the first replica run --fsync always.  "Acknowledged" is the source's answer: a write the source answered succeeded is
# the one promise, and the replica's is to end up with what the source holds -- every acknowledged write, nothing the
# source lost.  test_search_replica.sh is the kill -9 case (the page cache outlives the process, so it cannot see a
# missing sync).  Needs sudo without a password and dm-flakey.
#
# What a replica may lose by design: what it had taken but not yet synced when the power went -- the last tasks it read
# from the stream, applied or still queued, and the position it saved after them.  It promised no one those (writes go
# to the source, the replica answers 403); started again it asks the source from the position its disk holds and
# takes them again.  What it showed a reader before the cut it may not show again until it has caught up.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a source that answers a write succeeded before its journal's sync reached the disk (the sync taken out or
#     answered early): an acknowledged document gone after its cut
#   * a source that sends a replica a task before the task is on its disk, so the replica keeps a write the cut took
#     from the source (a write in flight at the cut, found on one side only)
#   * a replica that saves its position before the task it brought is on its disk: after its cut it asks from past
#     what it holds, and the documents in between never come (the replica short of the source, for good)
#   * the same under --fsync interval, where the task log and the journal are synced once a tick: a position written
#     with its own sync instead of behind the tick's (seen: all 20 writes of the last window missing for good)
#   * a replica or source that does not start on the disk a cut left (a torn journal, task log or position file)
#   * a replica that does not follow on after a cut of the source, or of both at once
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_power_cut.sh"

echo "=== Integration: --replicate through a power cut of the source, the replica and both ==="
pc_need || exit 0

daemon_isolate search_replica_power_cut
T="$SOCKETLEY_TMPD"
A=$((SL_PORT_BASE+1941)); B=$((SL_PORT_BASE+1942)); C=$((SL_PORT_BASE+1943))
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
search_keys "$T/keys"
printf '%s\n' "$SKEY" > "$T/replica-key"

# write <id> <value>: one document on the source, waited for; prints its id when the source answered succeeded.
write() {
    local t
    t=$(api "$A" POST /indexes/r/documents --data "[{\"id\":$1,\"v\":\"$2\"}]" --max-time 10 | task_of)
    [ -n "$t" ] && [ "$(wait_task "$A" "$t")" = succeeded ] && echo "$1"
}
# ids <port>: every document id the runtime holds, in order.
ids() { api "$1" GET '/indexes/r/documents?limit=10000&fields=id' | jq_py 'print(" ".join(str(i) for i in sorted(x["id"] for x in d.get("results",[]))))'; }
# has <port> <ids>: those of the ids the runtime holds.
has() { local i out=""; for i in $2; do [ "$(api "$1" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] && out="$out $i"; done; echo "${out# }"; }
# caught_up [port]: the replica (B unless named) holding what the source holds, waited for up to 30 s; prints both
# when they differ.
caught_up() {
    local a b
    for _ in $(seq 1 150); do
        a=$(ids "$A"); b=$(ids "${1:-$B}")
        [ -n "$a" ] && [ "$a" = "$b" ] && { echo same; return; }
        sleep 0.2
    done
    echo "source [$a] replica [$b]"
}
pids_on() { ss -ltnpH "sport = :$1" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | sort -u; }
# the_cut <device>...: those devices drop every write, every process is killed, the cut filesystems unmounted and
# mounted again as the disks hold them, and both runtimes started.
the_cut() {
    local d p
    pc_cut "$@" || bad "$*: drop writes" "dmsetup"
    p=$( (pids_on "$A"; pids_on "$B"; pids_on "$C") | tr '\n' ' ')
    # shellcheck disable=SC2086
    kill -9 "$SOCKETLEY_DPID" $p 2>/dev/null
    wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    for d in "$@"; do pc_unmount "$d" || bad "$d: unmount" "the mount stayed busy"; done
    for d in "$@"; do pc_restore "$d" || bad "$d: mount again" "the device did not mount after the cut"; done
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
    for _ in $(seq 1 100); do
        curl -s -o /dev/null "http://127.0.0.1:$A/health" && curl -s -o /dev/null "http://127.0.0.1:$B/health" &&
            { [ -z "${PC_DM[lazy]:-}" ] || curl -s -o /dev/null "http://127.0.0.1:$C/health"; } && break
        "$BIN" start src >/dev/null 2>&1; "$BIN" start rep >/dev/null 2>&1
        [ -n "${PC_DM[lazy]:-}" ] && "$BIN" start lazy >/dev/null 2>&1
        sleep 0.2
    done
}
up() { echo "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$A/health") $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$B/health")"; }

pc_make src "$T/src" || { bad "device src" "dm-flakey"; exit 1; }
pc_make rep "$T/rep" || { bad "device rep" "dm-flakey"; exit 1; }
daemon_start "$BIN"
"$BIN" create search src -p "$A" --keys "$T/keys" --dir "$T/src/s" --fsync always -s >/dev/null 2>&1 ||
    bad "create source" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$A"
write 0 base >/dev/null
"$BIN" create search rep -p "$B" --keys "$T/keys" --dir "$T/rep/s" --fsync always --replicate "http://127.0.0.1:$A" \
    --replicate-key "$T/replica-key" -s >/dev/null 2>&1 || bad "create replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$B"
same "the replica has its first copy" "$(wait_docs "$B" r 1 300)" "1"
sync   # both indexes made and settled, so what each cut takes is the writes after

# ── the source cut, a write in flight ──────────────────────────────────────
acked=$(for n in $(seq 1 20); do write "$n" "one $n"; done | tr '\n' ' '); acked=${acked% }
api "$A" POST /indexes/r/documents --data '[{"id":1001,"v":"in flight"}]' --max-time 3 >/dev/null &
flying=$!
sleep 0.0$((RANDOM % 5))
the_cut src
wait "$flying" 2>/dev/null
same "source cut: both start on their disks" "$(up)" "200 200"
same "source cut: the writes acknowledged" "$(echo "$acked" | wc -w)" "20"
same "source cut: every acknowledged document is on the source" "$(has "$A" "$acked")" "$acked"
after=$(for n in $(seq 21 25); do write "$n" "after $n"; done | tr '\n' ' ')
same "source cut: the source takes writes again" "$(echo "$after" | wc -w)" "5"
same "source cut: the replica ends with what the source holds, the write in flight on both or neither" "$(caught_up)" "same"

# ── the replica cut, while it follows ──────────────────────────────────────
acked=$(for n in $(seq 26 45); do write "$n" "two $n"; done | tr '\n' ' '); acked=${acked% }
the_cut rep
same "replica cut: both start on their disks" "$(up)" "200 200"
same "replica cut: the writes acknowledged" "$(echo "$acked" | wc -w)" "20"
same "replica cut: the replica takes again what it lost and ends with what the source holds" "$(caught_up)" "same"
same "replica cut: and holds every acknowledged document" "$(has "$B" "$acked")" "$acked"

# ── both cut at once ───────────────────────────────────────────────────────
acked=$(for n in $(seq 46 65); do write "$n" "three $n"; done | tr '\n' ' '); acked=${acked% }
api "$A" POST /indexes/r/documents --data '[{"id":1002,"v":"in flight"}]' --max-time 3 >/dev/null &
flying=$!
sleep 0.0$((RANDOM % 5))
the_cut src rep
wait "$flying" 2>/dev/null
same "both cut: both start on their disks" "$(up)" "200 200"
same "both cut: the writes acknowledged" "$(echo "$acked" | wc -w)" "20"
same "both cut: every acknowledged document is on the source" "$(has "$A" "$acked")" "$acked"
write 66 after >/dev/null
same "both cut: the replica ends with what the source holds" "$(caught_up)" "same"
same "both cut: none of the 66 acknowledged writes missing on either side" "$(ids "$A" | wc -w) $(has "$B" "$(seq -s ' ' 0 66)" | wc -w)" "$(( 67 + $(has "$A" "1001 1002" | wc -w) )) 67"
echo "  (copies sent to the replica over the three cuts: $(stat_of rep replica_resets))"

# ── a replica on --fsync interval cut while it follows ─────────────────────
# Its appends are synced once a tick, so what it took in the last window may go -- and is taken again only if the
# position it saved is not ahead of that: the position is written behind the tick's sync, never on its own.
pc_make lazy "$T/lazy" || { bad "device lazy" "dm-flakey"; exit 1; }
"$BIN" create search lazy -p "$C" --keys "$T/keys" --dir "$T/lazy/s" --fsync interval --replicate "http://127.0.0.1:$A" \
    --replicate-key "$T/replica-key" -s >/dev/null 2>&1 || bad "create the interval replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$C"
same "interval replica: its first copy" "$(caught_up "$C")" "same"
sleep 7; sync   # the copy settled and its position written, so what the cut takes is the writes after
acked=$(for n in $(seq 67 86); do write "$n" "four $n"; done | tr '\n' ' '); acked=${acked% }
the_cut lazy
same "interval replica cut: all three start on their disks" "$(up) $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$C/health")" "200 200 200"
same "interval replica cut: the writes acknowledged" "$(echo "$acked" | wc -w)" "20"
same "interval replica cut: it takes again what it lost and ends with what the source holds" "$(caught_up "$C")" "same"
same "interval replica cut: and holds every acknowledged document" "$(has "$C" "$acked")" "$acked"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 20 ] || exit 1
