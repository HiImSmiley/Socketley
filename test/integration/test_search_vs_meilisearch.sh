#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the same documents and requests to a search runtime and to a real Meilisearch, the answers
# compared after the normalization 7 of the plan names (processingTimeMs, request and task uids, dates, ties).
# MEILISEARCH_BIN names the Meilisearch binary; without it, and without `meilisearch` on the PATH, it skips.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * hits in another order than Meilisearch's, for words, typos, prefixes, phrases, filters and sorts
#   * a ranking score or its details computed otherwise
#   * facet counts, the shape of an answer, or an error code that differs
#   * the default settings object differing from Meilisearch's
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

MEILI="${MEILISEARCH_BIN:-$(command -v meilisearch || true)}"
[ -n "$MEILI" ] && [ -x "$MEILI" ] || { echo "  SKIP: no Meilisearch binary (MEILISEARCH_BIN)"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate search_vs_meilisearch
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1960))
M=$((SL_PORT_BASE+1961))
MEILI_PID=
cleanup() { [ -n "$MEILI_PID" ] && kill "$MEILI_PID" 2>/dev/null; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: the search runtime against Meilisearch ($("$MEILI" --version 2>/dev/null)) ==="

daemon_start "$BIN"
printf 'admin masterKey0123456789 admin\n' > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/skl" -s >/dev/null 2>&1
"$MEILI" --http-addr "127.0.0.1:$M" --db-path "$T/meili" --dump-dir "$T/meili.dumps" --master-key masterKey0123456789 \
    --no-analytics --env development >"$T/meili.log" 2>&1 &
MEILI_PID=$!
ready_tcp 127.0.0.1 "$P" || bad "port $P listens" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$M" || bad "Meilisearch listens" "$(tail -3 "$T/meili.log")"

cat > "$T/vs.py" <<'PY'
import http.client, json, sys, time
ports = {"skl": int(sys.argv[1]), "meili": int(sys.argv[2])}
KEY = "masterKey0123456789"
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400]))
def call(side, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", ports[side], timeout=30)
    h = {"Authorization": "Bearer " + KEY}
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        h["Content-Type"] = "application/json"
    c.request(method, path, data, h)
    r = c.getresponse()
    text = r.read()
    return r.status, json.loads(text) if text else None
def wait(side, task):
    for _ in range(500):
        s, t = call(side, "GET", "/tasks/%d" % task["taskUid"])
        if t["status"] in ("succeeded", "failed", "canceled"):
            return t
        time.sleep(0.02)
def both(method, path, body=None):
    out = {}
    for side in ports:
        s, b = call(side, method, path, body)
        if isinstance(b, dict) and "taskUid" in b:
            b = wait(side, b)
        out[side] = (s, b)
    return out
def strip(x):
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if k not in ("processingTimeMs", "requestUid")}
    if isinstance(x, list):
        return [strip(v) for v in x]
    return x

docs = [
    {"id": 1, "title": "The Quick Brown Fox", "body": "jumps over the lazy dog", "tags": ["animal", "classic"], "year": 1990, "price": 9.5},
    {"id": 2, "title": "Quick Guide to Brown Bread", "body": "baking at home, quickly", "tags": ["food"], "year": 2015, "price": 14},
    {"id": 3, "title": "Foxes of the North", "body": "a field guide to the red fox", "tags": ["animal", "guide"], "year": 2020, "price": 25},
    {"id": 4, "title": "Brown v. Board", "body": "a case that changed schools", "tags": ["history"], "year": 2004, "price": 18},
    {"id": 5, "title": "The Lazy Gardener", "body": "a guide to gardens that look after themselves", "tags": ["garden", "guide"], "year": 2018, "price": 12},
    {"id": 6, "title": "Dog Days", "body": "summer in the city, the quick and the dead", "tags": ["fiction"], "year": 1999, "price": 7},
    {"id": 7, "title": "Quickstart Rust", "body": "a fast introduction to systems programming", "tags": ["code"], "year": 2021, "price": 30},
    {"id": 8, "title": "Brownies and More", "body": "chocolate, butter, sugar", "tags": ["food", "dessert"], "year": 2012, "price": 11},
    {"id": 9, "title": "Über Füchse", "body": "Ein Buch über den Fuchs und die Straße", "tags": ["animal", "german"], "year": 2008, "price": 16},
    {"id": 10, "title": "The fox, the dog and the brown cow", "body": "a children's story", "tags": ["fiction", "animal"], "year": 1985, "price": 6},
]
r = both("POST", "/indexes/books/documents", docs)
say("both index the documents", all(r[s][1]["status"] == "succeeded" for s in r), r)
r = both("GET", "/indexes/books/settings")
say("the default settings are the same object, in the same order", json.dumps(r["skl"][1]) == json.dumps(r["meili"][1]),
    (r["skl"][1], r["meili"][1]))
r = both("PATCH", "/indexes/books/settings", {"filterableAttributes": ["tags", "year", "price"], "sortableAttributes": ["price", "year"]})
say("both take the settings", all(r[s][1]["status"] == "succeeded" for s in r), r)

queries = [
    {"q": "quick brown fox"}, {"q": "fox"}, {"q": "brwn"}, {"q": "quick"}, {"q": "qui"}, {"q": "lazy dog"},
    {"q": "\"brown fox\""}, {"q": "guide -fox"}, {"q": "the"}, {"q": "fuchs"}, {"q": "strasse"}, {"q": "über"},
    {"q": "brown", "filter": "year > 2000"}, {"q": "", "sort": ["price:asc"]}, {"q": "guide", "sort": ["year:desc"]},
    {"q": "", "filter": "tags = ANIMAL AND price < 20"}, {"q": "", "filter": "year 2000 TO 2015"},
    {"q": "dog", "matchingStrategy": "all"}, {"q": "brown cow quick", "matchingStrategy": "last"},
    {"q": "fox", "showRankingScore": True, "showRankingScoreDetails": True},
    {"q": "quick brown", "showRankingScore": True},
]
for q in queries:
    body = dict(q)
    body.setdefault("limit", 20)
    r = both("POST", "/indexes/books/search", body)
    a, b = r["skl"][1], r["meili"][1]
    ids_a, ids_b = [h["id"] for h in a["hits"]], [h["id"] for h in b["hits"]]
    same = ids_a == ids_b and a["estimatedTotalHits"] == b["estimatedTotalHits"]
    if "showRankingScore" in q:
        same = same and [round(h["_rankingScore"], 9) for h in a["hits"]] == [round(h["_rankingScore"], 9) for h in b["hits"]]
    if "showRankingScoreDetails" in q:
        same = same and [h["_rankingScoreDetails"] for h in a["hits"]] == [h["_rankingScoreDetails"] for h in b["hits"]]
    say("search %s" % json.dumps(q, ensure_ascii=False), same, (ids_a, ids_b, a.get("estimatedTotalHits"), b.get("estimatedTotalHits")))
r = both("POST", "/indexes/books/search", {"q": "", "facets": ["tags", "year"], "limit": 0})
say("facet distribution and stats", strip(r["skl"][1]) == strip(r["meili"][1]), (strip(r["skl"][1]), strip(r["meili"][1])))
r = both("POST", "/indexes/books/search", {"q": "fox", "attributesToHighlight": ["title"], "attributesToCrop": ["body:4"], "showMatchesPosition": True})
say("highlight, crop and match positions", strip(r["skl"][1]) == strip(r["meili"][1]), (strip(r["skl"][1]), strip(r["meili"][1])))
for bad_req, code in [({"sort": ["title:asc"]}, "invalid_search_sort"), ({"filter": "body = x"}, "invalid_search_filter"),
                      ({"filter": "year >"}, "invalid_search_filter"), ({"limit": -1}, "invalid_search_limit"),
                      ({"facets": ["body"]}, "invalid_search_facets"), ({"matchingStrategy": "some"}, "invalid_search_matching_strategy")]:
    r = both("POST", "/indexes/books/search", bad_req)
    say("error %s" % code, r["skl"][0] == r["meili"][0] and r["skl"][1]["code"] == r["meili"][1]["code"] == code,
        (r["skl"], r["meili"]))
PY

tally < <(python3 "$T/vs.py" "$P" "$M" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 32 ] || exit 1
