#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --shards with partitions -- every kind of search answered by 2 and 4 shards as by one (ids, order,
# totals, facets), writes and deletions seen by every shard, keys made on shard 0 working everywhere, and
# search-repartition keeping every answer while the index moves to 3 partitions and back to 1.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * partitions merged in the wrong order, or their totals or facet counts not summed
#   * a page mode, a multi-search or a facet search answered differently over shards
#   * a deletion by id or by filter, or a settings change, not seen on every shard
#   * a key made through /keys not known to the other shards
#   * a document read sent to shard 0 instead of answered where it landed, or one that misses a finished deletion
#   * a repartition changing an answer, or leaving its temporary directories
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_shards
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE+1946)); P2=$((SL_PORT_BASE+1947)); P4=$((SL_PORT_BASE+1948))
trap daemon_stop EXIT

echo "=== Integration: searches over shards and partitions ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search one -p "$P1" --keys "$T/keys" --dir "$T/one" -s >/dev/null 2>&1 || bad "create one" "$(tail -3 "$SOCKETLEY_DLOG")"
# Declared in as many partitions as shards, which an index is kept in only when asked.
printf 'm private partitions=2\n' > "$T/schema2"; printf 'm private partitions=4\nq private partitions=3\n' > "$T/schema4"
"$BIN" create search two -p "$P2" --keys "$T/keys" --dir "$T/two" --schema "$T/schema2" --shards 2 -s >/dev/null 2>&1 || bad "create two" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search four -p "$P4" --keys "$T/keys" --dir "$T/four" --schema "$T/schema4" --shards 4 -s >/dev/null 2>&1 || bad "create four" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$P1" "$P2" "$P4"; do wait_health "$p"; done
python3 - > "$T/docs.json" <<'PY'
import json, random
random.seed(4)
words = "red green blue apple pear plum fast slow river stone light dark north south".split()
colors = ["red", "green", "blue", "black"]
docs = [{"id": i, "title": " ".join(random.choice(words) for _ in range(4)), "color": random.choice(colors),
         "price": random.randint(1, 500), "tags": random.sample(words, 2)} for i in range(2000)]
print(json.dumps(docs))
PY
for p in "$P1" "$P2" "$P4"; do
    wait_task "$p" "$(api "$p" PATCH /indexes/m/settings --data '{"filterableAttributes":["color","price","tags"],"sortableAttributes":["price"],"pagination":{"maxTotalHits":5000}}' | task_of)" >/dev/null
    wait_task "$p" "$(api "$p" POST /indexes/m/documents --data-binary @"$T/docs.json" | task_of)" >/dev/null
done

same "a declared index is kept in its partitions" "$(ls "$T/four/indexes/m" | grep -c '^p[0-9]')" "4"
# Made at start from its line, which is in force before the task that makes it runs.
same "and one declared in fewer partitions than shards in those" "$(ls "$T/four/indexes/q" 2>/dev/null | grep -c '^p[0-9]')" "3"
# Undeclared indexes are one partition each.
for i in 0 1 2 3 4 5 6 7; do wait_task "$P4" "$(api "$P4" POST /indexes/x$i/documents --data '[{"id":1,"t":"one"},{"id":2,"t":"two"}]' | task_of)" >/dev/null; done
plain=0; for i in 0 1 2 3 4 5 6 7; do [ -e "$T/four/indexes/x$i/MANIFEST" ] && plain=$((plain+1)); done
same "an index nothing declares is one partition" "$plain" "8"
# Written by shard 0, as the first partition of every index: its shares of m and q and all eight.
written=$("$BIN" stats four 2>/dev/null | awk -F: '$1=="partitions_written" {printf "%s ", $2}')
same "and written by shard 0" "$written" "10 2 2 1 "

# What a search answers that does not hang on how ties fall: the totals and facets, each hit's ranking in order, and
# the ids of each run of hits ranked alike (as a set: one index breaks ties by when a document came, partitions
# cannot know that across one another).
answer() {
    local port=$1 path=$2 body=$3
    api "$port" POST "$path" --data "$body" | jq_py '
import hashlib
def shape(r):
    out = {k: r.get(k) for k in ("estimatedTotalHits", "totalHits", "totalPages", "facetDistribution", "facetHits")}
    runs, last = [], None
    for h in r.get("hits", []):
        rank = json.dumps(h.get("_rankingScoreDetails"), sort_keys=True)
        if rank != last:
            runs.append([rank, []]); last = rank
        runs[-1][1].append(h["id"])
    out["runs"] = [[k, sorted(v)] for k, v in runs]
    return out
d = [shape(r) for r in d["results"]] if "results" in d else shape(d)
print(hashlib.sha1(json.dumps(d, sort_keys=True).encode()).hexdigest())'
}
check() {
    local what=$1 path=$2 body=$3
    local a b c
    a=$(answer "$P1" "$path" "$body"); b=$(answer "$P2" "$path" "$body"); c=$(answer "$P4" "$path" "$body")
    same "$what: 2 shards as one" "$( [ -n "$a" ] && [ "$a" = "$b" ] && echo same)" "same"
    same "$what: 4 shards as one" "$( [ -n "$a" ] && [ "$a" = "$c" ] && echo same)" "same"
}
check "words" /indexes/m/search '{"q":"red apple","limit":2000,"showRankingScoreDetails":true}'
check "a filter, a sort and facets" /indexes/m/search '{"q":"stone","filter":"price > 100 AND color != black","sort":["price:desc"],"facets":["color","tags"],"limit":2000,"showRankingScoreDetails":true}'
check "page mode" /indexes/m/search '{"q":"river","sort":["price:asc"],"page":3,"hitsPerPage":7,"showRankingScoreDetails":true}'
check "a multi-search" /multi-search '{"queries":[{"indexUid":"m","q":"plum","limit":2000,"showRankingScoreDetails":true},{"indexUid":"m","q":"north","filter":"color = red","limit":2000,"showRankingScoreDetails":true}]}'
check "a facet search" /indexes/m/facet-search '{"facetName":"tags","facetQuery":"st"}'

for p in "$P1" "$P2" "$P4"; do
    wait_task "$p" "$(api "$p" DELETE /indexes/m/documents/7 | task_of)" >/dev/null
    wait_task "$p" "$(api "$p" POST /indexes/m/documents/delete --data '{"filter":"color = black"}' | task_of)" >/dev/null
done
check "after deletions by id and by filter" /indexes/m/search '{"q":"","limit":2000,"facets":["color"],"showRankingScoreDetails":true}'
key=$(api "$P4" POST /keys --data '{"actions":["search"],"indexes":["m"],"expiresAt":null}' | jq_py 'print(d["key"])')
codes=""; for _ in $(seq 1 12); do codes="$codes$(curl -s -o /dev/null -w '%{http_code} ' -H "Authorization: Bearer $key" -X POST -H 'Content-Type: application/json' "http://127.0.0.1:$P4/indexes/m/search" --data '{"q":"red"}')"; done
same "a key made on shard 0 works on every shard" "$(echo "$codes" | tr ' ' '\n' | sort -u | tr '\n' ' ')" " 200 "

# Document reads on new connections, so reuseport spreads them over the shards, each answered where it landed.
mesh() { "$BIN" stats four 2>/dev/null | awk -F: '$1=="mesh_direct" {n+=$2} END {print n+0}'; }
m0=$(mesh); got=""
for _ in $(seq 1 24); do got="$got$(api "$P4" GET /indexes/m/documents/3 | jq_py 'print(d.get("id"))') "; done
for _ in $(seq 1 8); do got="$got$(api "$P4" POST /indexes/m/documents/fetch --data '{"ids":["3"]}' | jq_py 'print(d["results"][0]["id"])') "; done
same "a document read answers on every shard" "$(echo "$got" | tr ' ' '\n' | sort -u | tr '\n' ' ')" " 3 "
same "and none crosses to shard 0" "$(( $(mesh) - m0 < 4 ))" "1"
gone=""; for _ in $(seq 1 16); do gone="$gone$(api "$P4" GET /indexes/m/documents/7 | jq_py 'print(d.get("code"))') "; done
same "a document deleted by a finished task is gone on every shard" "$(echo "$gone" | tr ' ' '\n' | sort -u | tr '\n' ' ')" " document_not_found "

Q='{"q":"blue","filter":"price < 300","sort":["price:asc"],"facets":["tags"],"limit":2000,"showRankingScoreDetails":true}'
before=$(answer "$P2" /indexes/m/search "$Q")
"$BIN" search-repartition two m 3 >/dev/null 2>&1; rc=$?
same "a repartition to 3 is silent and succeeds" "$rc $(ls "$T/two/indexes/m" | grep -c '^p[0-9]')" "0 3"
same "and keeps the answers" "$(answer "$P2" /indexes/m/search "$Q")" "$before"
"$BIN" search-repartition two m 1 >/dev/null 2>&1
same "back to one partition: the plain directory, nothing left behind" "$(ls "$T/two/indexes/m" | grep -cE '^p[0-9]|repartition|\.old')" "0"
same "and the same answers" "$(answer "$P2" /indexes/m/search "$Q")" "$before"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 24 ] || exit 1
