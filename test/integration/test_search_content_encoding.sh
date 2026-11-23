#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: request bodies sent compressed, as Meilisearch's clients send them -- gzip and deflate (zlib)
# opened, br and others refused by name, a damaged body or one that opens past the payload bound refused; and
# documents/edit refused, as the runtime runs no scripts.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a gzip or deflate body taken as it came (JSON that does not parse), or its documents lost
#   * a search body sent compressed not answered
#   * an encoding the runtime cannot open taken, or a damaged one answered as an empty body
#   * a body that opens past --max-packet held in memory whole
#   * documents/edit answered as if it edited
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_content_encoding
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1998))
trap daemon_stop EXIT

echo "=== Integration: compressed request bodies ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
python3 - "$T" <<'PY'
import gzip, json, sys, zlib
t = sys.argv[1]
docs = json.dumps([{"id": i, "t": "compressed lantern %d" % i} for i in range(50)]).encode()
open(t + "/docs.gz", "wb").write(gzip.compress(docs))
open(t + "/docs.zz", "wb").write(zlib.compress(docs))
open(t + "/search.gz", "wb").write(gzip.compress(json.dumps({"q": "lantern", "limit": 3}).encode()))
open(t + "/bad.gz", "wb").write(gzip.compress(docs)[:-9] + b"garbage!!")
open(t + "/bomb.gz", "wb").write(gzip.compress(b" " * (150 << 20)))
PY
send() { curl -s -o "$T/out" -w '%{http_code}' -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' \
    -H "Content-Encoding: $1" "http://127.0.0.1:$P$2" --data-binary @"$3"; }
code=$(send gzip /indexes/gz/documents "$T/docs.gz")
same "a gzip body of documents is taken" "$code $(wait_task "$P" "$(task_of < "$T/out")")" "202 succeeded"
code=$(send deflate /indexes/zz/documents "$T/docs.zz")
same "a deflate (zlib) body too" "$code $(wait_task "$P" "$(task_of < "$T/out")")" "202 succeeded"
same "and holds every document" "$(api "$P" GET /indexes/zz/stats | jq_py 'print(d["numberOfDocuments"])')" "50"
send gzip /indexes/gz/search "$T/search.gz" >/dev/null
same "a gzip search body is answered" "$(jq_py 'print(len(d["hits"]))' < "$T/out")" "3"
same "br is refused by name" "$(send br /indexes/gz/documents "$T/docs.gz") $(jq_py 'print(d["code"])' < "$T/out")" "415 invalid_content_type"
same "a damaged gzip body is refused" "$(send gzip /indexes/gz/documents "$T/bad.gz") $(jq_py 'print(d["code"])' < "$T/out")" "400 malformed_payload"
same "one that opens past the payload bound too" "$(send gzip /indexes/gz/documents "$T/bomb.gz")" "400"
same "documents/edit is refused: no scripts run here" "$(api "$P" POST /indexes/gz/documents/edit --data '{"function":"doc.t = \"x\""}' | jq_py 'print(d["code"])')" "not_implemented"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 8 ] || exit 1
