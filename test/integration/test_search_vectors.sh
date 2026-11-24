#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: vectors of a userProvided embedder -- semantic and hybrid searches, semanticHitCount,
# retrieveVectors, a vector of the wrong length refused, /similar by POST and GET, and the vectors kept over a restart.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a semantic search not ordered by cosine nearness, or a document with no vector among its hits
#   * a hybrid search not mixing the word and vector rankings, or semanticHitCount not counting the vector hits
#   * retrieveVectors not giving a hit's vector back
#   * a vector of the wrong length taken
#   * /similar answering the document asked about among its hits, or not taking offset and filter
#   * the vectors or the graph lost when the runtime starts again, from the journal or from a segment's .v file
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_vectors
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1984))
trap daemon_stop EXIT

echo "=== Integration: vectors, semantic and hybrid search, /similar ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
t=$(api "$P" PATCH /indexes/v/settings --data '{"embedders":{"e":{"source":"userProvided","dimensions":3}},"filterableAttributes":["kind"]}' | task_of)
same "a userProvided embedder is a setting" "$(wait_task "$P" "$t")" "succeeded"
t=$(api "$P" POST /indexes/v/documents --data '[{"id":1,"t":"red apple","kind":"fruit","_vectors":{"e":[1,0,0]}},{"id":2,"t":"green apple","kind":"fruit","_vectors":{"e":[0.9,0.1,0]}},{"id":3,"t":"blue sky","kind":"sky","_vectors":{"e":[0,0,1]}},{"id":4,"t":"apple pie","kind":"food","_vectors":{"e":[0.5,0.5,0]}},{"id":5,"t":"apple tart","kind":"food"}]' | task_of)
same "documents with and without vectors are taken" "$(wait_task "$P" "$t")" "succeeded"

s() { api "$P" POST /indexes/v/search --data "$1"; }
same "a semantic search ranks by nearness, no vector no hit" "$(s '{"q":"","vector":[1,0,0],"hybrid":{"embedder":"e","semanticRatio":1}}' | hit_ids)" "1,2,4,3"
same "it says how many hits the vectors brought" "$(s '{"q":"","vector":[1,0,0],"hybrid":{"embedder":"e","semanticRatio":1}}' | jq_py 'print(d["semanticHitCount"])')" "4"
same "a hybrid search mixes the words with the vectors" "$(s '{"q":"apple","vector":[0,0,1],"hybrid":{"embedder":"e","semanticRatio":0.5},"limit":10}' | jq_py 'h=[x["id"] for x in d["hits"]]; print(3 in h, all(i in h for i in (1,2,4,5)))')" "True True"
same "retrieveVectors gives a hit's vector" "$(s '{"q":"","vector":[0,0,1],"hybrid":{"embedder":"e","semanticRatio":1},"retrieveVectors":true,"limit":1}' | jq_py 'print(d["hits"][0]["_vectors"]["e"]["embeddings"])')" "[[0.0, 0.0, 1.0]]"
same "a vector of the wrong length is refused" "$(s '{"q":"","vector":[1,0],"hybrid":{"embedder":"e"}}' | jq_py 'print(d["code"])')" "invalid_vector_dimensions"
same "a document with a wrong-length vector is refused" "$(wait_task "$P" "$(api "$P" POST /indexes/v/documents --data '[{"id":9,"_vectors":{"e":[1]}}]' | task_of)")" "failed"

same "/similar leaves the document out" "$(api "$P" POST /indexes/v/similar --data '{"id":1,"embedder":"e"}' | hit_ids)" "2,4,3"
same "/similar takes offset and limit" "$(api "$P" POST /indexes/v/similar --data '{"id":1,"embedder":"e","offset":1,"limit":1}' | hit_ids)" "4"
same "/similar takes a filter" "$(api "$P" POST /indexes/v/similar --data '{"id":1,"embedder":"e","filter":"kind = food"}' | hit_ids)" "4"
same "/similar by GET" "$(api "$P" GET '/indexes/v/similar?id=2&embedder=e&limit=1' | hit_ids)" "1"
same "/similar of a document that is not" "$(api "$P" POST /indexes/v/similar --data '{"id":77,"embedder":"e"}' | jq_py 'print(d["code"])')" "not_found_similar_id"

"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "the vectors are kept over a restart" "$(s '{"q":"","vector":[1,0,0],"hybrid":{"embedder":"e","semanticRatio":1},"limit":2}' | hit_ids)" "1,2"

# Left alone for 30 s the index writes its RAM segment out, the graph to seg-N.v; a restart then reads it from there.
for _ in $(seq 1 90); do
    [ -n "$(find "$T/s" -name 'seg-*.v' 2>/dev/null)" ] && break
    sleep 1
done
same "an index left alone writes its graph to a file" "$([ -n "$(find "$T/s" -name 'seg-*.v')" ] && echo yes)" "yes"
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "and a restart reads it back from there" "$(s '{"q":"","vector":[1,0,0],"hybrid":{"embedder":"e","semanticRatio":1},"limit":2}' | hit_ids)" "1,2"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 16 ] || exit 1
