#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --replicate -- a copy of another search runtime: the first copy, every write followed in order,
# writes refused with 403 and the source's Location, the stream held to an admin key, and restarts and a kill -9 of
# the source picked up where they were, without a second copy and without a write lost.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a new replica not given the indexes' documents and settings
#   * a write, a deletion or a new index on the source not reaching the copy
#   * a write taken on the copy, or refused without saying where to make it, or in the wrong API's shape
#   * the stream open to a key that is not an admin key
#   * a restart of either side starting over with a copy (replica_resets) or skipping a task
#   * a source killed mid-follow losing a write the copy should hold
#   * a copy behind a task the source deleted not sent a copy, or its worker aborted taking it while it holds an
#     index (the reset walked the indexes while each deletion it enqueued took one out: bad_alloc in a cluster)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_replica
T="$SOCKETLEY_TMPD"
A=$((SL_PORT_BASE+1991)); B=$((SL_PORT_BASE+1992))
trap daemon_stop EXIT

echo "=== Integration: a search runtime copying another ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'reader readerKey0123456789xyz\n' >> "$T/keys"
printf '%s\n' "$SKEY" > "$T/replica-key"
"$BIN" create search src -p "$A" --keys "$T/keys" --dir "$T/src" -s >/dev/null 2>&1 || bad "create source" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$A"
t=$(api "$A" POST /indexes/books/documents --data '[{"id":1,"title":"Dune","genre":"sf"},{"id":2,"title":"Emma","genre":"novel"},{"id":3,"title":"Ubik","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
t=$(api "$A" PATCH /indexes/books/settings --data '{"filterableAttributes":["genre"],"synonyms":{"sand":["dune"]}}' | task_of); wait_task "$A" "$t" >/dev/null

"$BIN" create search rep -p "$B" --keys "$T/keys" --dir "$T/rep" --replicate "http://127.0.0.1:$A" --replicate-key "$T/replica-key" -s >/dev/null 2>&1 || bad "create replica" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$B"
same "the first copy brings every document" "$(wait_docs "$B" books 3)" "3"
same "and the settings, a synonym and a filter working" "$(api "$B" POST /indexes/books/search --data '{"q":"sand","filter":"genre = sf"}' | hit_ids)" "1"

t=$(api "$A" POST /indexes/books/documents --data '[{"id":4,"title":"Solaris","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
t=$(api "$A" DELETE /indexes/books/documents/2 | task_of); wait_task "$A" "$t" >/dev/null
t=$(api "$A" POST /indexes/films/documents --data '[{"id":"a","title":"Alien"}]' | task_of); wait_task "$A" "$t" >/dev/null
got=""; for _ in $(seq 1 100); do got=$(api "$B" POST /indexes/books/search --data '{"q":"solaris"}' | hit_ids)$(api "$B" POST /indexes/books/search --data '{"q":"emma"}' | hit_ids); [ "$got" = 4 ] && break; sleep 0.1; done
same "an addition and a deletion followed" "$(wait_docs "$B" books 3) $got" "3 4"
same "a new index followed" "$(wait_docs "$B" films 1)" "1"

h=$(curl -s -D - -o "$T/body" -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$B/indexes/books/documents?x=1" --data '[{"id":9}]' | tr -d '\r')
same "a write on the copy is 403" "$(echo "$h" | head -1 | cut -d' ' -f2)" "403"
same "naming where to make it" "$(echo "$h" | awk -F': ' 'tolower($1)=="location" {print $2}')" "http://127.0.0.1:$A/indexes/books/documents?x=1"
same "an ES write is refused in ES's shape" "$(curl -s -X PUT -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$B/books/_doc/9" --data '{"title":"x"}' | jq_py 'print(d["error"]["type"], d["status"])')" "cluster_block_exception 403"
same "an ES search on the copy is answered" "$(curl -s -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$B/books/_search" --data '{"query":{"match":{"title":"dune"}}}' | jq_py 'print(d["hits"]["total"]["value"])')" "1"
same "the stream refuses a key that is not admin" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer readerKey0123456789xyz' "http://127.0.0.1:$A/~replicate?since=0")" "403"

"$BIN" stop rep >/dev/null 2>&1; "$BIN" start rep >/dev/null 2>&1; wait_health "$B"
t=$(api "$A" POST /indexes/books/documents --data '[{"id":5,"title":"Neuromancer","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
same "after the copy's restart it goes on" "$(wait_docs "$B" books 4)" "4"
same "without a second copy" "$(stat_of rep replica_resets)" "0"

# The source's worker killed with a write just made: the copy has it once the source is back.
t=$(api "$A" POST /indexes/books/documents --data '[{"id":6,"title":"Hyperion","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
pid=$(ss -ltnpH "sport = :$A" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
[ -n "$pid" ] && kill -9 "$pid"
for _ in $(seq 1 100); do [ "$(stat_of src indexes)" != "" ] && curl -s -o /dev/null "http://127.0.0.1:$A/health" && break; sleep 0.1; done
"$BIN" start src >/dev/null 2>&1; wait_health "$A"
t=$(api "$A" POST /indexes/books/documents --data '[{"id":7,"title":"Foundation","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
same "after a kill -9 of the source every write is on the copy" "$(wait_docs "$B" books 6 300)" "6"
same "still without a second copy" "$(stat_of rep replica_resets)" "0"
same "and the copy answers what the source answers" "$(api "$B" POST /indexes/books/search --data '{"q":"","sort":[]}' | jq_py 'print(d["estimatedTotalHits"])') $(api "$A" POST /indexes/books/search --data '{"q":""}' | jq_py 'print(d["estimatedTotalHits"])')" "6 6"

# The copy away while the source takes a write and then deletes its task: the copy cannot take the writes after its
# last one, so it is sent a copy -- and drops the index it holds first (each deletion enqueued from a list of the
# names, not while walking the map the first deletion takes the index out of: that read a freed name, bad_alloc).
"$BIN" stop rep >/dev/null 2>&1
t=$(api "$A" POST /indexes/books/documents --data '[{"id":8,"title":"Solaris","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
td=$(api "$A" DELETE "/tasks?uids=$t" | task_of)
same "a write the copy has not taken, its task deleted on the source" "$(wait_task "$A" "$td") $(api "$A" GET "/tasks/$t" -o /dev/null -w '%{http_code}')" "succeeded 404"
t=$(api "$A" POST /indexes/books/documents --data '[{"id":9,"title":"Ubik II","genre":"sf"}]' | task_of); wait_task "$A" "$t" >/dev/null
"$BIN" start rep >/dev/null 2>&1; wait_health "$B"
same "the copy back behind it holds every document" "$(wait_docs "$B" books 8 300)" "8"
# The worker's figures reach `stats` a publish later than its documents reach a search: waited for.
for _ in $(seq 1 50); do [ "$(stat_of rep replica_resets)" = 1 ] && break; sleep 0.1; done
same "by a copy, the index it held dropped first" "$(stat_of rep replica_resets)" "1"
sf='{"q":"","filter":"genre = sf","sort":[],"limit":100}'
same "with the source's settings" "$(api "$B" POST /indexes/books/search --data "$sf" | hit_ids | tr ',' '\n' | sort -n | tr '\n' ' ') $(api "$B" POST /indexes/books/search --data '{"q":"sand"}' | hit_ids)" \
    "$(api "$A" POST /indexes/books/search --data "$sf" | hit_ids | tr ',' '\n' | sort -n | tr '\n' ' ') 1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 18 ] || exit 1
