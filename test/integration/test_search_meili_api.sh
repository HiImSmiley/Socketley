#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's Meilisearch API, as the SDKs call it, with Python's standard library alone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a request without a key let in, or a wrong one answered otherwise than Meilisearch's 401 and 403
#   * the default keys missing by name, or a key not HMAC-SHA256(master key, uid) as Meilisearch derives it
#   * a document write answered before its task exists, or a task never reaching succeeded
#   * JSON, NDJSON or CSV documents read otherwise than Meilisearch reads them (a CSV number typed as a string)
#   * a typo, a prefix, a phrase or a negation found otherwise; a filter, a facet count, a sort or a page wrong
#   * the default settings object differing from Meilisearch's by a key or its order, a PATCH not merging
#   * a tenant token's rule filter not applied, or a token signed with another key taken
#   * federation not merging two indexes into one list, facet search not finding a value by its prefix
#   * documents, settings, keys or tasks lost by a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate search_meili_api
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1950))
trap daemon_stop EXIT

echo "=== Integration: the search runtime's Meilisearch API ==="

daemon_start "$BIN"
printf 'admin masterKey0123456789 admin\n' > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/data" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "port $P listens" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/api.py" <<'PY'
import base64, hashlib, hmac, http.client, json, sys, time
port, phase = int(sys.argv[1]), sys.argv[2]
MASTER = "masterKey0123456789"
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + phase + ": " + name + ("" if cond else ": " + str(why)[:300]))
def call(method, path, body=None, key=MASTER, ctype="application/json", raw=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h = {}
    if key is not None:
        h["Authorization"] = "Bearer " + key
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        h["Content-Type"] = ctype
    c.request(method, path, data, h)
    r = c.getresponse()
    text = r.read()
    try:
        return r.status, json.loads(text) if text else None
    except ValueError:
        return r.status, text
def wait(task):
    # Sixty seconds: four were too few for a task under a parallel suite's load.
    end = time.time() + 60
    while True:
        s, t = call("GET", "/tasks/%d" % task["taskUid"])
        if t["status"] in ("succeeded", "failed", "canceled") or time.time() > end:
            return t
        time.sleep(0.02)
def ids(res):
    return [h["id"] for h in res["hits"]]

if phase == "first":
    s, b = call("GET", "/health", key=None)
    say("health answers without a key", s == 200 and b == {"status": "available"}, (s, b))
    s, b = call("GET", "/indexes", key=None)
    say("no key is 401 missing_authorization_header", s == 401 and b["code"] == "missing_authorization_header", (s, b))
    s, b = call("GET", "/indexes", key="wrong")
    say("a wrong key is 403 invalid_api_key", s == 403 and b["code"] == "invalid_api_key", (s, b))
    s, b = call("GET", "/version")
    say("version names a 1.56 Meilisearch", s == 200 and b["pkgVersion"].startswith("1.56"), b)
    s, keys = call("GET", "/keys")
    names = [k["name"] for k in keys["results"]]
    say("the four default keys, newest first", names == ["Default Search API Key", "Default Admin API Key",
        "Default Read-Only Admin API Key", "Default Chat API Key"], names)
    k0 = keys["results"][0]
    say("a key is HMAC-SHA256 of its uid under the master key",
        k0["key"] == hmac.new(MASTER.encode(), k0["uid"].encode(), hashlib.sha256).hexdigest(), k0)
    search_key = k0["key"]
    s, b = call("GET", "/indexes", key=search_key)
    say("the search key may not list indexes", s == 403, (s, b))

    s, t = call("POST", "/indexes", {"uid": "movies", "primaryKey": "id"})
    say("an index creation is enqueued", s == 202 and t["type"] == "indexCreation" and t["status"] == "enqueued", t)
    say("it succeeds", wait(t)["status"] == "succeeded")
    docs = [{"id": 1, "title": "Wonder Woman", "genres": ["Action", "Drama"], "year": 2017, "rating": 7.4},
            {"id": 2, "title": "Carol", "genres": ["Romance", "Drama"], "year": 2015, "rating": 6.9},
            {"id": 3, "title": "Mad Max: Fury Road", "genres": ["Action"], "year": 2015, "rating": 8.1},
            {"id": 4, "title": "Moana", "genres": ["Animation"], "year": 2016, "rating": 7.6},
            {"id": 5, "title": "Philadelphia", "genres": ["Drama"], "year": 1993, "rating": 7.7}]
    s, t = call("POST", "/indexes/movies/documents", docs)
    done = wait(t)
    say("five documents indexed", done["status"] == "succeeded" and done["details"] == {"receivedDocuments": 5, "indexedDocuments": 5}, done)
    s, t = call("POST", "/indexes/movies/documents", raw=b'{"id":6,"title":"The Wonder Years"}\n{"id":7,"title":"Wonderstruck"}\n', ctype="application/x-ndjson")
    say("NDJSON documents indexed", wait(t)["status"] == "succeeded")
    s, t = call("POST", "/indexes/books/documents", raw=b'id,title,price:number\n1,"Dune, the book",9.5\n2,Emma,\n', ctype="text/csv")
    say("CSV documents make their index", wait(t)["status"] == "succeeded")
    s, b = call("GET", "/indexes/books/documents/1")
    say("a CSV number is a number, a quoted comma kept", b == {"id": "1", "title": "Dune, the book", "price": 9.5}, b)
    s, b = call("POST", "/indexes/movies/documents", raw=b'[{"id":1', ctype="application/json")
    say("a malformed payload is 400 malformed_payload", s == 400 and b["code"] == "malformed_payload", (s, b))

    s, t = call("PATCH", "/indexes/movies/settings", {"filterableAttributes": ["genres", "year"], "sortableAttributes": ["rating"]})
    say("settings updated", wait(t)["status"] == "succeeded")
    s, b = call("GET", "/indexes/movies/settings")
    say("settings keep Meilisearch's order, the defaults filled in", list(b.keys())[:6] == ["displayedAttributes",
        "searchableAttributes", "filterableAttributes", "sortableAttributes", "rankingRules", "stopWords"] and
        b["filterableAttributes"] == ["genres", "year"] and b["pagination"] == {"maxTotalHits": 1000}, b)
    s, b = call("PUT", "/indexes/movies/settings/typo-tolerance", {"enabled": False})
    say("a PATCH path refuses PUT with 405", s == 405, s)

    s, b = call("POST", "/indexes/movies/search", {"q": "wondr"})
    say("a typo finds its word", 1 in ids(b), b)
    s, b = call("POST", "/indexes/movies/search", {"q": "wond"})
    say("the last word is a prefix", sorted(ids(b)) == [1, 6, 7], ids(b))
    s, b = call("POST", "/indexes/movies/search", {"q": "\"fury road\""})
    say("a phrase", ids(b) == [3], ids(b))
    s, b = call("POST", "/indexes/movies/search", {"q": "wonder -woman"})
    say("a negation leaves out what holds it", 1 not in ids(b) and 6 in ids(b), ids(b))
    s, b = call("POST", "/indexes/movies/search", {"filter": "genres = drama AND year < 2016", "sort": ["rating:desc"]})
    say("a filter, case-insensitive, with a sort", ids(b) == [5, 2], ids(b))
    s, b = call("POST", "/indexes/movies/search", {"facets": ["genres"], "limit": 0})
    say("facets count over every candidate", b["facetDistribution"]["genres"] == {"Action": 2, "Animation": 1, "Drama": 3, "Romance": 1}, b)
    s, b = call("POST", "/indexes/movies/search", {"hitsPerPage": 2, "page": 2})
    say("page mode", b["totalHits"] == 7 and b["totalPages"] == 4 and len(b["hits"]) == 2, b)
    s, b = call("POST", "/indexes/movies/search", {"q": "wonder", "attributesToHighlight": ["title"], "showRankingScore": True, "limit": 1})
    h = b["hits"][0]
    say("highlighting and a score", h["_formatted"]["title"].startswith("<em>Wonder</em>") and 0 < h["_rankingScore"] <= 1, h)
    s, b = call("POST", "/indexes/movies/search", {"sort": ["title:asc"]})
    say("sorting on a field not sortable is refused", s == 400 and b["code"] == "invalid_search_sort", b)
    s, b = call("GET", "/indexes/movies/search?q=carol&attributesToRetrieve=title")
    say("a GET search", b["hits"] == [{"title": "Carol"}], b)

    # A tenant token signed with the search key, its rule a filter.
    def b64(x):
        return base64.urlsafe_b64encode(json.dumps(x, separators=(",", ":")).encode()).rstrip(b"=").decode()
    head = b64({"alg": "HS256", "typ": "JWT"})
    body = b64({"searchRules": {"movies": {"filter": "year = 2015"}}, "apiKeyUid": k0["uid"]})
    sig = base64.urlsafe_b64encode(hmac.new(search_key.encode(), (head + "." + body).encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    token = head + "." + body + "." + sig
    s, b = call("POST", "/indexes/movies/search", {"q": ""}, key=token)
    say("a tenant token's rule filters the search", s == 200 and sorted(ids(b)) == [2, 3], (s, b))
    s, b = call("POST", "/indexes/books/search", {"q": ""}, key=token)
    say("a tenant token reaches no index its rules leave out", s == 403, (s, b))
    forged = head + "." + body + "." + base64.urlsafe_b64encode(hmac.new(MASTER.encode(), (head + "." + body).encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    s, b = call("POST", "/indexes/movies/search", {"q": ""}, key=forged)
    say("a token signed with another key is refused", s == 403, (s, b))

    s, b = call("POST", "/multi-search", {"federation": {"limit": 3}, "queries": [{"indexUid": "movies", "q": "carol"}, {"indexUid": "books", "q": "dune"}]})
    say("federation merges two indexes", sorted(h["_federation"]["indexUid"] for h in b["hits"]) == ["books", "movies"], b)
    s, t = call("PATCH", "/indexes/movies/settings", {"filterableAttributes": [{"attributePatterns": ["genres"], "features": {"facetSearch": True}}]})
    wait(t)
    s, b = call("POST", "/indexes/movies/facet-search", {"facetName": "genres", "facetQuery": "dra"})
    say("facet search finds a value by its start", b["facetHits"] == [{"value": "Drama", "count": 3}], b)

    s, t = call("POST", "/keys", {"actions": ["search"], "indexes": ["mov*"], "expiresAt": None, "name": "scoped"})
    say("a key is made", s == 201 and t["name"] == "scoped", (s, t))
    s, t = call("DELETE", "/indexes/movies/documents/4")
    say("a document deleted", wait(t)["details"]["deletedDocuments"] == 1)
    s, t = call("POST", "/dumps")
    say("a dump succeeds", wait(t)["status"] == "succeeded")
    s, b = call("GET", "/tasks?limit=2")
    say("tasks newest first", s == 200 and b["results"][0]["uid"] > b["results"][1]["uid"], b)
else:
    s, b = call("GET", "/indexes/movies/stats")
    say("the documents are still there after a restart", s == 200 and b["numberOfDocuments"] == 6, (s, b))
    s, b = call("POST", "/indexes/movies/search", {"q": "wondr"})
    say("and are found by a typo", 1 in ids(b), b)
    s, b = call("GET", "/indexes/movies/settings/filterable-attributes")
    say("the settings are still there", b and b[0]["attributePatterns"] == ["genres"], b)
    s, b = call("GET", "/keys")
    say("the key made is still there", "scoped" in [k["name"] for k in b["results"]], b)
    s, b = call("GET", "/tasks?limit=1")
    say("the eight tasks are still there, the dump last", s == 200 and b["total"] == 8 and b["results"][0]["type"] == "dumpCreation", b)
PY

tally < <(python3 "$T/api.py" "$P" first 2>&1)
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "port $P listens again" "$(tail -3 "$SOCKETLEY_DLOG")"
tally < <(python3 "$T/api.py" "$P" restarted 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 41 ] || exit 1
