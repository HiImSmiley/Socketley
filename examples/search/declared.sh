#!/usr/bin/env bash
# Indexes declared in a file rather than made through the API, a script that shapes documents and searches, an idp's
# accounts searching their own documents, and four shards answering searches side by side.
#
#   bash declared.sh        needs an idp runtime named `id` with a client `app` (socketley create idp id ...)
set -euo pipefail

D=/etc/socketley
MASTER=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf 'admin %s admin\n' "$MASTER" > $D/notes.keys
chmod 600 $D/notes.keys

# One line an index: name, who reaches it, its settings. A line taken out later deletes nothing.
cat > $D/notes.schema <<'SCHEMA'
handbook  public   pk=id search=title,body filter=topic facets=topic
notes     private  pk=id search=title,body filter=owner max_docs=1000000
SCHEMA

cp "$(dirname "$0")/notes.lua" $D/notes.lua
socketley create search notes -p 7710 --keys $D/notes.keys --schema $D/notes.schema --lua $D/notes.lua \
  --idp id --idp-audience app --shards 4 -s

api() { curl -s -H "Authorization: Bearer $MASTER" -H 'Content-Type: application/json' "$@"; }
# Each account finds only its own notes: the filter is put in with its id at every search it makes.
api -X PATCH localhost:7710/indexes/notes/settings -d '{"x-socketley-tenantFilter":"owner = {sub}"}'
api -X POST localhost:7710/indexes/handbook/documents -d '[{"id":1,"title":"Expenses","body":"how to claim","topic":"money"}]'
sleep 1
# The handbook is public: no key needed.
curl -s 'localhost:7710/indexes/handbook/search?q=claim'
echo
