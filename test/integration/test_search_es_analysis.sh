#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an Elasticsearch index's analysis through the official Python client (elasticsearch-py) on a
# search runtime's ES API -- a German chain (decompounder, _german_ stop words, german_normalization, light_german),
# English with synonyms, edge n-grams indexed and searched without -- each index's hits read and compared with what
# Elasticsearch 9.5.5 answers for the same mapping, documents and queries; and the chains the index cannot cut
# refused by name.  Skipped without the client (SOCKETLEY_ES_PYTHON: a python with `elasticsearch` installed).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a German or English chain refused, or taken and not applied: a compound's part (a listed word inside it,
#     whether or not the listed words make up the whole compound), a written-out umlaut, an inflected form or a
#     stop word found otherwise than Elasticsearch finds it
#   * synonyms of the chain not found, or an edge n-gram field not found by its start
#   * the default cutting changed by the switches: an index without analysis stemming or normalizing
#   * a chain the index cannot cut (two analyzers on two fields, synonyms from a file, a gram filter on the query
#     side) taken quietly, or an analysis change on an open index acknowledged and not applied
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

PY="${SOCKETLEY_ES_PYTHON:-python3}"
"$PY" -c 'import elasticsearch' >/dev/null 2>&1 || { echo "  SKIP: the elasticsearch Python client is required (SOCKETLEY_ES_PYTHON)"; exit 0; }

daemon_isolate search_es_analysis
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1993))
trap daemon_stop EXIT

echo "=== Integration: an Elasticsearch index's analysis through elasticsearch-py ==="
daemon_start "$BIN"
printf 'elastic s3cretkey0123456789 admin\n' > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"

# The client's answers, one line a question: the ids of the hits in order, or the status and the error's reason.
cat > "$T/ask.py" <<'PY'
import sys
from elasticsearch import Elasticsearch, ApiError
es = Elasticsearch(sys.argv[1], basic_auth=("elastic", sys.argv[3] if len(sys.argv) > 3 else "s3cretkey0123456789"), request_timeout=30)
GERMAN = {"settings": {"analysis": {
    "filter": {"de_parts": {"type": "dictionary_decompounder", "word_list": ["fussball", "welt", "meisterschaft", "spiel", "platz"]},
               "de_stop": {"type": "stop", "stopwords": "_german_"},
               "de_stem": {"type": "stemmer", "language": "light_german"}},
    "analyzer": {"de": {"type": "custom", "tokenizer": "standard",
                        "filter": ["lowercase", "de_parts", "de_stop", "german_normalization", "de_stem"]}}}},
    "mappings": {"properties": {"title": {"type": "text", "analyzer": "de"}, "body": {"type": "text", "analyzer": "de"},
                                "tag": {"type": "keyword"}}}}
DOCS = {"1": {"title": "Die Häuser am Fluss", "body": "Zwei alte Häuser stehen am Ufer."},
        "2": {"title": "Fussballweltmeisterschaft", "body": "Das Endspiel war in Muenchen."},
        "3": {"title": "Ein Haus", "body": "Das Haus ist alt und groß."},
        "4": {"title": "Der Ball", "body": "Der Ball und das Spiel."},
        "5": {"title": "Kinderspielplatz", "body": "Draußen im Park."}}
ENGLISH = {"settings": {"analysis": {
    "filter": {"syn": {"type": "synonym", "synonyms": ["football, soccer", "car => automobile"]}},
    "analyzer": {"en": {"type": "custom", "tokenizer": "standard", "filter": ["lowercase", "syn", "porter_stem"]}}}},
    "mappings": {"properties": {"text": {"type": "text", "analyzer": "en"}}}}
EDOCS = {"1": {"text": "Soccer players running"}, "2": {"text": "An automobile for sale"}, "3": {"text": "The car ran"}}
GRAMS = {"settings": {"analysis": {
    "filter": {"starts": {"type": "edge_ngram", "min_gram": 2, "max_gram": 6}},
    "analyzer": {"typed": {"type": "custom", "tokenizer": "standard", "filter": ["lowercase", "starts"]}}}},
    "mappings": {"properties": {"name": {"type": "text", "analyzer": "typed", "search_analyzer": "standard"}}}}
GDOCS = {"1": {"name": "Hello World"}, "2": {"name": "Help desk"}, "3": {"name": "Yellow"}}

def ids(index, q, fields):
    r = es.search(index=index, query={"multi_match": {"query": q, "fields": fields}}, size=10, sort=["_doc"])
    return ",".join(sorted(h["_id"] for h in r["hits"]["hits"])) or "-"

def made(index, body, docs):
    es.indices.create(index=index, **body)
    for i, d in docs.items():
        es.index(index=index, id=i, document=d)
    es.indices.refresh(index=index)

def refused(fn):
    try:
        fn()
        return "taken"
    except ApiError as e:
        return f"{e.meta.status} {e.body['error']['type']}"

what = sys.argv[2]
if what == "german":
    made("de", GERMAN, DOCS)
    for q in ("haus", "häuser", "münchen", "meisterschaft", "fussball", "der", "spiele", "platz"):
        print(q, ids("de", q, ["title", "body"]))
elif what == "plain":
    made("plain", {"mappings": GERMAN["mappings"] | {"properties": {"title": {"type": "text"}, "body": {"type": "text"}}}}, DOCS)
    for q in ("haus", "münchen", "meisterschaft"):
        print(q, ids("plain", q, ["title", "body"]))
elif what == "english":
    made("en", ENGLISH, EDOCS)
    for q in ("football", "car", "run"):
        print(q, ids("en", q, ["text"]))
elif what == "grams":
    made("grams", GRAMS, GDOCS)
    for q in ("he", "hel", "yell", "world"):
        print(q, ids("grams", q, ["name"]))
elif what == "refusals":
    two = {"settings": GERMAN["settings"], "mappings": {"properties": {"a": {"type": "text", "analyzer": "de"},
                                                                       "b": {"type": "text", "analyzer": "standard"}}}}
    path = {"settings": {"analysis": {"filter": {"s": {"type": "synonym", "synonyms_path": "analysis/syn.txt"}},
                                      "analyzer": {"x": {"type": "custom", "tokenizer": "standard", "filter": ["s"]}}}}}
    qgrams = {"settings": GRAMS["settings"], "mappings": {"properties": {"name": {"type": "text", "analyzer": "typed"}}}}
    print("two-analyzers", refused(lambda: es.indices.create(index="two", **two)))
    print("synonyms-path", refused(lambda: es.indices.create(index="path", **path)))
    print("query-grams", refused(lambda: es.indices.create(index="qgrams", **qgrams)))
    print("open-index", refused(lambda: es.indices.put_settings(index="de", settings={"analysis": GERMAN["settings"]["analysis"]})))
PY
A() { "$PY" "$T/ask.py" "http://127.0.0.1:$P" "$1" 2>&1 | tr '\n' ';'; }

# The hits Elasticsearch 9.5.5 gives for the same mapping, documents and queries (cachyos, 2026-11-29).
same "the German chain: stems, compounds, written-out umlauts and stop words as Elasticsearch finds them" "$(A german)" \
    "haus 1,3;häuser 1,3;münchen 2;meisterschaft 2;fussball 2;der -;spiele 2,4,5;platz 5;"
same "an index without analysis cuts as before: no stems, no parts, no umlauts read" "$(A plain)" \
    "haus 3;münchen -;meisterschaft -;"
same "English with synonyms: football finds soccer, car finds automobile, run finds running" "$(A english)" \
    "football 1;car 2,3;run 1;"
same "edge n-grams indexed and the query cut without: a name found by its start" "$(A grams)" \
    "he 1,2;hel 1,2;yell 3;world 1;"
same "what the index cannot cut refused by name, an open index's analysis not changed" "$(A refusals)" \
    "two-analyzers 400 illegal_argument_exception;synonyms-path 400 illegal_argument_exception;query-grams 400 illegal_argument_exception;open-index 400 illegal_argument_exception;"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
