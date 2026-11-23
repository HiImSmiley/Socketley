#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the Typesense API on the search runtime's port -- collections with a schema, import, search with
# highlights, filter_by/sort_by/facet_by/group_by, synonyms, overrides, aliases, keys and scoped keys, export, delete by
# filter.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a schema's type not enforced on import, or one bad line failing the rest
#   * a search, a filter, a sort, facet counts or groups answered wrongly
#   * a synonym, an override's pinned or hidden document, an alias not taken
#   * a scoped key's embedded filter not held to, escaped by a parenthesis or a field name in the query's own filter_by,
#     or a search-only key allowed to delete
#   * export or delete by filter answering wrongly
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_typesense
P=$((SL_PORT_BASE+1953))
trap daemon_stop EXIT

echo "=== Integration: the Typesense API ==="
daemon_start "$BIN"
printf 'admin tsAdminKey0123456789 admin\n' > "$SOCKETLEY_TMPD/keys"
"$BIN" create search s -p "$P" --keys "$SOCKETLEY_TMPD/keys" --dir "$SOCKETLEY_TMPD/s" --apis meilisearch,typesense -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
cat > "$SOCKETLEY_TMPD/ts.sh" <<'SH'
B="http://127.0.0.1:$P"
T() { local m=$1 p=$2; shift 2; curl -s -X "$m" -H 'X-TYPESENSE-API-KEY: tsAdminKey0123456789' -H 'Content-Type: application/json' "$B$p" "$@"; }
J() { python3 -c "import sys,json
d=json.load(sys.stdin)
$1"; }
T POST /collections --data '{"name":"books","fields":[{"name":"title","type":"string"},{"name":"author","type":"string","facet":true},{"name":"year","type":"int32","facet":true},{"name":"rating","type":"float","optional":true}],"default_sorting_field":"year"}' | J 'print("create", d.get("name"), d.get("num_documents"), d.get("message"))'
printf '%s\n' '{"id":"1","title":"The Hobbit","author":"Tolkien","year":1937,"rating":4.7}' '{"id":"2","title":"The Silmarillion","author":"Tolkien","year":1977}' '{"id":"3","title":"Dune","author":"Herbert","year":1965,"rating":4.5}' '{"id":"4","title":"Bad","author":"X","year":"notanumber"}' '{"id":"5","title":"Children of Dune","author":"Herbert","year":1976}' | T POST '/collections/books/documents/import?action=create' -H 'Content-Type: text/plain' --data-binary @- ; echo
T GET '/collections/books/documents/search?q=dune&query_by=title' | J 'print("search", d["found"], [h["document"]["id"] for h in d["hits"]], d["hits"][0]["highlights"][0]["snippet"] if d["hits"] else None)'
T GET '/collections/books/documents/search?q=*&query_by=title&filter_by=year:>1960%20%26%26%20author:Herbert&sort_by=year:desc' | J 'print("filter+sort", [h["document"]["title"] for h in d["hits"]])'
T GET '/collections/books/documents/search?q=*&query_by=title&facet_by=author' | J 'print("facets", sorted((c["value"], c["count"]) for c in d["facet_counts"][0]["counts"]))'
T GET '/collections/books/documents/search?q=*&query_by=title&group_by=author&group_limit=1' | J 'print("group_by", d["found"], [(g["group_key"], len(g["hits"])) for g in d["grouped_hits"]])'
T PUT /collections/books/synonyms/s1 --data '{"synonyms":["sand","dune"]}' | J 'print("synonym", d.get("id"))'
T GET '/collections/books/documents/search?q=sand&query_by=title' | J 'print("by synonym", sorted(h["document"]["id"] for h in d["hits"]))'
T PUT /collections/books/overrides/o1 --data '{"rule":{"query":"tolkien","match":"exact"},"includes":[{"id":"3","position":1}],"excludes":[{"id":"2"}]}' | J 'print("override", d.get("id"))'
T GET '/collections/books/documents/search?q=tolkien&query_by=author' | J 'print("curated", [h["document"]["id"] for h in d["hits"]])'
T PUT /aliases/library --data '{"collection_name":"books"}' | J 'print("alias", d)'
T GET '/collections/library/documents/search?q=hobbit&query_by=title' | J 'print("via alias", [h["document"]["id"] for h in d["hits"]])'
KEY=$(T POST /keys --data '{"description":"search only","actions":["documents:search"],"collections":["books"]}' | J 'print(d["value"])')
echo "key made: ${#KEY} chars"
SCOPED=$(python3 -c "import hmac,hashlib,base64,json,sys
k=sys.argv[1]; p=json.dumps({'filter_by':'author:Tolkien'})
d=base64.b64encode(hmac.new(k.encode(),p.encode(),hashlib.sha256).digest()).decode()
print(base64.b64encode((d+k[:4]+p).encode()).decode())" "$KEY")
curl -s -H "X-TYPESENSE-API-KEY: $SCOPED" "$B/collections/books/documents/search?q=*&query_by=title" | J 'print("scoped", sorted(h["document"]["id"] for h in d["hits"]))'
S() { curl -s -G -H "X-TYPESENSE-API-KEY: $SCOPED" "$B/collections/books/documents/search" --data-urlencode 'q=*' --data-urlencode 'query_by=title' --data-urlencode "filter_by=$1"; }
S 'author:Herbert) || (author:Herbert' | J 'print("escape", sorted(h["document"]["id"] for h in d.get("hits", [])))'
S 'author = Herbert OR author:Tolkien' | J 'print("name injection", sorted(h["document"]["id"] for h in d.get("hits", [])))'
S '(author:Herbert || author:Tolkien)' | J 'print("joined", sorted(h["document"]["id"] for h in d.get("hits", [])))'
curl -s -H "X-TYPESENSE-API-KEY: $KEY" -X DELETE "$B/collections/books" | J 'print("search key may not delete", d.get("message"))'
T GET /collections/books/documents/export | wc -l | sed 's/^/export lines: /'
T DELETE '/collections/books/documents?filter_by=author:Herbert' | J 'print("deleted", d)'
T GET /collections/books | J 'print("left", d["num_documents"])'
SH
out=$(P="$P" bash "$SOCKETLEY_TMPD/ts.sh" 2>&1)
line() { echo "$out" | grep "^$1" | head -1; }
same "a collection made with its schema" "$(line 'create')" 'create books 0 None'
same "a search with its highlight" "$(line 'search ')" 'search 2 ['\''3'\'', '\''5'\''] <mark>Dune</mark>'
same "filter_by and sort_by" "$(line 'filter+sort')" 'filter+sort ['\''Children of Dune'\'', '\''Dune'\'']'
same "facet_by" "$(line 'facets')" 'facets [('\''Herbert'\'', 2), ('\''Tolkien'\'', 2)]'
same "group_by" "$(line 'group_by')" 'group_by 2 [(['\''Tolkien'\''], 1), (['\''Herbert'\''], 1)]'
same "a synonym" "$(line 'by synonym')" 'by synonym ['\''3'\'', '\''5'\'']'
same "an override pins and hides" "$(line 'curated')" 'curated ['\''3'\'', '\''1'\'']'
same "an alias" "$(line 'via alias')" 'via alias ['\''1'\'']'
same "a scoped key's filter is held to" "$(line 'scoped')" 'scoped ['\''1'\'', '\''2'\'']'
same "a query's filter cannot close the scoped key's parenthesis" "$(line 'escape')" 'escape []'
same "nor speak the filter's language through a field name" "$(line 'name injection')" 'name injection []'
same "a query's own filter is joined to the key's" "$(line 'joined')" 'joined ['\''1'\'', '\''2'\'']'
same "a search key may not delete" "$(line 'search key may not delete')" 'search key may not delete Forbidden - a valid `x-typesense-api-key` header must be sent.'
same "export" "$(line 'export lines')" 'export lines: 3'
same "delete by filter" "$(line 'deleted')" 'deleted {'\''num_deleted'\'': 2}'
same "what is left" "$(line 'left')" 'left 2'
same "an import: each line its result, a bad int32 refused" "$(echo "$out" | grep -c '"success":true') $(echo "$out" | grep -o 'must be an int32')" "4 must be an int32"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || exit 1
