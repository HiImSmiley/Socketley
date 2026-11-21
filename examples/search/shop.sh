#!/usr/bin/env bash
# A shop's product search over the Meilisearch API: typos forgiven, facets for brand and colour, sorting by price,
# a search-only key for the browser.
#
#   bash shop.sh            makes the keys, the runtime, the index and its settings, and adds three products
set -euo pipefail

KEYS=/etc/socketley/search.keys
MASTER=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')

# The admin key is Meilisearch's master key; the keys made through /keys derive from it.
printf 'admin %s admin\n' "$MASTER" > "$KEYS"
chmod 600 "$KEYS"
socketley create search shop-search --keys "$KEYS" -s

api() { curl -s -H "Authorization: Bearer $MASTER" -H 'Content-Type: application/json' "$@"; }
api -X POST localhost:7700/indexes -d '{"uid":"products","primaryKey":"sku"}'
api -X PATCH localhost:7700/indexes/products/settings -d '{
  "searchableAttributes": ["title", "description"],
  "filterableAttributes": ["brand", "color", "price"],
  "sortableAttributes": ["price"],
  "synonyms": {"sneaker": ["trainer"], "trainer": ["sneaker"]}
}'
api -X POST localhost:7700/indexes/products/documents -d '[
  {"sku":"a1","title":"Running Trainer","description":"light and quick","brand":"Pace","color":"red","price":79},
  {"sku":"a2","title":"Court Sneaker","description":"white leather","brand":"Lob","color":"white","price":95},
  {"sku":"a3","title":"Trail Trainer","description":"grip for wet rock","brand":"Pace","color":"green","price":120}
]'
sleep 1

# What a shop front sends: a typo, a filter, facets, a sort.
api -X POST localhost:7700/indexes/products/search -d '{"q":"traner","filter":"price < 100","facets":["brand","color"],"sort":["price:asc"]}'
echo

# The key a browser may hold: Meilisearch's default search key, which can search and nothing else.
api localhost:7700/keys | python3 -c 'import json,sys; print([k["key"] for k in json.load(sys.stdin)["results"] if k["name"] == "Default Search API Key"][0])'
