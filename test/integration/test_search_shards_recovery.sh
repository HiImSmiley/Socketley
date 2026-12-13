#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a task acknowledged by a --shards runtime is there after a crash -- any one of its three
# shard workers killed with -9 again and again while a client writes through whichever shard takes the connection,
# each write waited for until it succeeded, and every acknowledged document found after the runtime is whole again.
# test_search_recovery.sh is the one-worker case; AGENTS.md (what_the_invariants_cannot_see) names a sharded runtime
# among what it is silent on.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write acknowledged before the shard that holds its document wrote it (a partition is answered once its batch's
#     segment file is built and published, search_parts.cpp apply_part): lost with that shard's worker
#   * a shard started again that does not replay its journal, or replays a batch twice or out of order
#   * a task list on shard 0 that loses a task it answered succeeded for
#   * a runtime that does not become whole again after one shard of three is killed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_shards_recovery
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1936))
trap daemon_stop EXIT

echo "=== Integration: a --shards runtime's acknowledged writes survive kill -9 of any shard ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'r private partitions=3\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --shards 3 -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
# The shard workers listening on the port (each its own listener), the daemon aside.
shard_pids() { ss -ltnpH "sport = :$P" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | sort -u; }
whole() { [ "$(shard_pids | wc -l)" -eq 3 ] && curl -s -o /dev/null "http://127.0.0.1:$P/health"; }
for _ in $(seq 1 100); do whole && break; sleep 0.1; done
same "three shard workers listen" "$(shard_pids | wc -l | tr -d ' ')" "3"

acked=()
n=0
killed=""
for round in $(seq 1 9); do
    # Writes in a burst, each its own connection (so its own shard); the documents spread over the shards by id.
    for i in $(seq 1 6); do
        n=$((n+1))
        t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$n,\"v\":\"round $round\"}]" --max-time 10 | task_of)
        [ -n "$t" ] && [ "$(wait_task "$P" "$t")" = succeeded ] && acked+=("$n")
    done
    # An update in the same round keeps its order over the replay.
    t=$(api "$P" POST /indexes/r/documents --data "[{\"id\":$n,\"v\":\"changed $round\"}]" --max-time 10 | task_of)
    [ -n "$t" ] && [ "$(wait_task "$P" "$t")" = succeeded ] && last=$round
    api "$P" POST /indexes/r/documents --data "[{\"id\":$((n+1000)),\"v\":\"in flight\"}]" --max-time 3 >/dev/null &
    flying=$!
    # One of the three listeners in turn (by pid order, so shard 0 -- the tasks -- among them every few rounds).
    mapfile -t pids < <(shard_pids)
    victim=${pids[$((round % ${#pids[@]}))]:-}
    # Every other round at once after the last acknowledgement, so an answer given before the partition's segment
    # is written has no time to be made good; the others a little later, with the in-flight write half done.
    [ $((round % 2)) = 1 ] && sleep 0.0$((RANDOM % 9))
    [ -n "$victim" ] && kill -9 "$victim" && killed="$killed $victim"
    wait "$flying"
    for _ in $(seq 1 100); do whole && break; "$BIN" start s >/dev/null 2>&1; sleep 0.2; done
done
same "the runtime is whole again after nine kills" "$(shard_pids | wc -l | tr -d ' ') $(echo $killed | wc -w)" "3 9"
missing=""
for i in "${acked[@]}"; do
    [ "$(api "$P" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] || missing="$missing $i"
done
same "every acknowledged document is there" "$missing" ""
same "the writes acknowledged" "$([ ${#acked[@]} -ge 40 ] && echo enough)" "enough"
same "an update acknowledged before the last kill is the value found" "$(api "$P" GET "/indexes/r/documents/$n" | jq_py 'print(d["v"])')" "changed ${last:-?}"
# Each acknowledged document once: a batch replayed twice adds none, so the count is the acknowledged ones and at most
# the in-flight writes besides.
cnt=$(api "$P" GET /indexes/r/stats | jq_py 'print(d["numberOfDocuments"])')
same "and none doubled" "$([ "$cnt" -ge ${#acked[@]} ] && [ "$cnt" -le $(( ${#acked[@]} + 9 )) ] && echo ok || echo "$cnt for ${#acked[@]}")" "ok"
same "a search over the shards finds them all" "$(api "$P" POST /indexes/r/search --data '{"q":"","limit":1}' | jq_py "print(d['estimatedTotalHits'] >= ${#acked[@]})")" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
