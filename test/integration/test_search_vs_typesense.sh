#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: host -- its containers are on the host's network, which a network namespace of its own cannot reach
# Integration test: the search runtime's Typesense API against typesense-server 30.2 itself -- the same collection,
# documents and searches sent to both with Typesense's own HTTP API, and their answers compared: found, the hits'
# ids in order, facet counts, groups, an import's per-line results, a scoped key's filter.  Against typesense-server
# 30.2 itself where TYPESENSE_BIN or PATH names it, else its image (typesense/typesense:30.2); skipped without either.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a search, a filter, a sort, a facet or a group answered otherwise than Typesense answers it
#   * an import line's result (a bad int32, a duplicate id under create) differing
#   * a scoped key's filter held otherwise
#   * Typesense 30's synonym and curation sets not taken, or taken otherwise, by a collection that names them
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

IMAGE=typesense/typesense:30.2
# typesense-server 30.2 itself where TYPESENSE_BIN or PATH has it, else its image under docker.
TS_BIN=${TYPESENSE_BIN:-$(command -v typesense-server 2>/dev/null)}
if [ -z "$TS_BIN" ] || [ ! -x "$TS_BIN" ]; then
    TS_BIN=""
    command -v docker >/dev/null 2>&1 && docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "  SKIP: typesense-server 30.2 (TYPESENSE_BIN) or docker with $IMAGE is required"; exit 0; }
fi

daemon_isolate search_vs_typesense
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1956))
TP=$((SL_PORT_BASE+1957))
NAME="skl-vs-typesense-$$"
TS_PID=""
trap '[ -n "$TS_PID" ] && kill "$TS_PID" 2>/dev/null; [ -z "$TS_BIN" ] && docker rm -f "$NAME" >/dev/null 2>&1; daemon_stop' EXIT

echo "=== Integration: the Typesense API against typesense-server 30.2 ==="
if [ -n "$TS_BIN" ]; then
    mkdir -p "$T/ts"
    "$TS_BIN" --data-dir "$T/ts" --api-key=tsAdminKey0123456789 --api-port "$TP" --peering-port $((TP+1)) --enable-cors \
        >"$T/ts.log" 2>&1 &
    TS_PID=$!
    for _ in $(seq 1 100); do curl -s "http://127.0.0.1:$TP/health" | grep -q '"ok":true' && break; sleep 0.2; done
    curl -s "http://127.0.0.1:$TP/health" | grep -q '"ok":true' || { echo "  SKIP: typesense did not start"; exit 0; }
else
    docker run -d --rm --name "$NAME" --network host --tmpfs /data "$IMAGE" --data-dir /data --api-key=tsAdminKey0123456789 \
        --api-port "$TP" --enable-cors >/dev/null 2>&1 || { echo "  SKIP: typesense did not start"; exit 0; }
fi
daemon_start "$BIN"
printf 'admin tsAdminKey0123456789 admin\n' > "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --apis meilisearch,typesense -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
for _ in $(seq 1 100); do curl -s "http://127.0.0.1:$TP/health" | grep -q '"ok":true' && break; sleep 0.2; done

cat > "$T/vs.py" <<'PY'
import base64, hashlib, hmac, json, sys, urllib.request, urllib.parse
ours, theirs = sys.argv[1], sys.argv[2]
KEY = "tsAdminKey0123456789"
def call(port, m, path, body=None, key=KEY, ctype="application/json"):
    data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    r = urllib.request.Request("http://127.0.0.1:%s%s" % (port, path), data=data, method=m,
                               headers={"X-TYPESENSE-API-KEY": key, "Content-Type": ctype})
    try:
        with urllib.request.urlopen(r, timeout=20) as x:
            text = x.read().decode()
    except urllib.error.HTTPError as e:
        text = e.read().decode()
    try:
        return json.loads(text)
    except Exception:
        return [json.loads(l) for l in text.splitlines() if l.strip()]
SCHEMA = {"name": "books", "fields": [{"name": "title", "type": "string"}, {"name": "author", "type": "string", "facet": True},
          {"name": "year", "type": "int32", "facet": True}, {"name": "tags", "type": "string[]", "facet": True, "optional": True},
          {"name": "rating", "type": "float", "optional": True}], "default_sorting_field": "year"}
DOCS = [{"id": "1", "title": "The Hobbit", "author": "Tolkien", "year": 1937, "tags": ["fantasy"], "rating": 4.7},
        {"id": "2", "title": "The Silmarillion", "author": "Tolkien", "year": 1977, "tags": ["fantasy", "myth"]},
        {"id": "3", "title": "Dune", "author": "Herbert", "year": 1965, "tags": ["scifi"], "rating": 4.5},
        {"id": "4", "title": "Bad", "author": "X", "year": "notanumber"},
        {"id": "5", "title": "Children of Dune", "author": "Herbert", "year": 1976, "tags": ["scifi"]},
        {"id": "6", "title": "Dune Messiah", "author": "Herbert", "year": 1969},
        {"id": "1", "title": "Duplicate", "author": "Nobody", "year": 2000}]
SEARCHES = ["q=dune&query_by=title", "q=*&query_by=title&filter_by=year:>1960&sort_by=year:desc",
            "q=*&query_by=title&filter_by=author:[Tolkien,Herbert] %26%26 year:<1970&sort_by=year:asc",
            "q=*&query_by=title&facet_by=author,tags&sort_by=year:asc", "q=the&query_by=title&sort_by=year:asc",
            "q=*&query_by=title&group_by=author&group_limit=1&sort_by=year:asc", "q=hobit&query_by=title",
            "q=*&query_by=title&filter_by=tags:=scifi&sort_by=year:desc", "q=*&query_by=title&per_page=2&page=2&sort_by=year:asc",
            "q=messiah dune&query_by=title", "q=*&query_by=title&filter_by=year:[1960..1970]&sort_by=year:asc"]
def shape(a):
    if not isinstance(a, dict):
        return a
    out = {"found": a.get("found"), "ids": [h["document"]["id"] for h in a.get("hits", [])]}
    if "facet_counts" in a:
        out["facets"] = {f["field_name"]: sorted((c["value"], c["count"]) for c in f["counts"]) for f in a["facet_counts"]}
    if "grouped_hits" in a:
        out["groups"] = [(g["group_key"], [h["document"]["id"] for h in g["hits"]]) for g in a["grouped_hits"]]
    if "message" in a:
        out["message"] = a["message"]
    return out
res = {}
for port in (ours, theirs):
    r = {}
    call(port, "POST", "/collections", SCHEMA)
    lines = "\n".join(json.dumps(d) for d in DOCS).encode()
    r["import"] = [x.get("success") for x in call(port, "POST", "/collections/books/documents/import?action=create", lines, ctype="text/plain")]
    for s in SEARCHES:
        q = urllib.parse.quote(s, safe="=&*:,[]%.<>")
        r[s] = shape(call(port, "GET", "/collections/books/documents/search?" + q))
    # Typesense 30's synonym and curation sets, taken by the collection through a PATCH.
    call(port, "PUT", "/synonym_sets/books-syn", {"items": [{"id": "s1", "synonyms": ["sand", "dune"]},
                                                           {"id": "s2", "root": "hobbit", "synonyms": ["halfling"]}]})
    call(port, "PUT", "/curation_sets/books-cur", {"items": [{"id": "o1", "rule": {"query": "dune", "match": "exact"},
         "includes": [{"id": "2", "position": 1}], "excludes": [{"id": "6"}]}]})
    r["a set not there refused"] = shape(call(port, "PATCH", "/collections/books", {"synonym_sets": ["nope"]})).get("message")
    call(port, "PATCH", "/collections/books", {"synonym_sets": ["books-syn"], "curation_sets": ["books-cur"]})
    r["synonym"] = shape(call(port, "GET", "/collections/books/documents/search?q=sand&query_by=title"))
    r["one-way synonym"] = [shape(call(port, "GET", "/collections/books/documents/search?q=" + w + "&query_by=title")) for w in ("hobbit", "halfling")]
    r["curation"] = shape(call(port, "GET", "/collections/books/documents/search?q=dune&query_by=title"))
    r["a set's item"] = {k: v for k, v in call(port, "GET", "/synonym_sets/books-syn/items/s2").items() if k in ("id", "root", "synonyms")}
    k = call(port, "POST", "/keys", {"description": "s", "actions": ["documents:search"], "collections": ["books"]})["value"]
    p = json.dumps({"filter_by": "author:Herbert"})
    d = base64.b64encode(hmac.new(k.encode(), p.encode(), hashlib.sha256).digest()).decode()
    scoped = base64.b64encode((d + k[:4] + p).encode()).decode()
    r["scoped"] = shape(call(port, "GET", "/collections/books/documents/search?q=*&query_by=title&sort_by=year:asc&filter_by=year:<1970", key=scoped))
    res[port] = r
for key in res[ours]:
    a, b = res[ours][key], res[theirs][key]
    print(("ok as Typesense: %s" % key) if a == b else ("bad as Typesense %s: ours %s, Typesense %s" % (key, a, b)))
PY
while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done < <(python3 "$T/vs.py" "$P" "$TP")

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 18 ] || exit 1
