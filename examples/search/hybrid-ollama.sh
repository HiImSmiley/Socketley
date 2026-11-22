#!/usr/bin/env bash
# Hybrid search with Ollama as the embedder: the documents are found by their words at once and get their vectors
# from the model beside them; a search mixes the two by semanticRatio.
#
#   ollama pull nomic-embed-text      once, on the same machine
#   bash hybrid-ollama.sh             makes the keys, the runtime, the index and its embedder, adds three articles
set -euo pipefail

KEYS=/etc/socketley/search.keys
MASTER=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf 'admin %s admin\n' "$MASTER" > "$KEYS"
chmod 600 "$KEYS"
socketley create search kb --keys "$KEYS" -s

api() { curl -s -H "Authorization: Bearer $MASTER" -H 'Content-Type: application/json' "$@"; }
api -X POST localhost:7700/indexes/articles/documents -d '[
  {"id":1,"title":"Resetting a forgotten password","body":"Open the sign-in page and follow the link to reset it."},
  {"id":2,"title":"Two-factor codes","body":"Codes come from the authenticator app and last thirty seconds."},
  {"id":3,"title":"Closing an account","body":"An account closed is kept for thirty days, then deleted."}
]'
# The template says what of a document the model reads; the vectors come once the words are indexed.
api -X PATCH localhost:7700/indexes/articles/settings -d '{
  "embedders": {"ollama": {
    "source": "ollama",
    "model": "nomic-embed-text",
    "documentTemplate": "{{ doc.title }}. {{ doc.body | truncatewords: 60 }}"
  }}
}'
until api localhost:7700/indexes/articles/stats | grep -q '"x-socketley-pendingEmbeddings":{"ollama":0}'; do sleep 1; done

# No word of the question is in the answer: the vectors find it, the words rank what they share.
api -X POST localhost:7700/indexes/articles/search -d '{"q":"I cannot log in any more",
  "hybrid":{"embedder":"ollama","semanticRatio":0.7},"limit":2}'
echo
# The articles nearest to the first, by its own vector.
api -X POST localhost:7700/indexes/articles/similar -d '{"id":1,"embedder":"ollama","limit":2}'
echo
