#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's records routed to a search runtime's index (--routes `<topic> search://<runtime>/<index>`, B.81): a JSON
# object is a document, its id the record's key unless it names one; a later record of the key replaces it; a
# tombstone deletes the key's document.
#
# What each part would catch:
#   * a record not indexed, or indexed under another id than its key
#   * a document's own id overridden by the key
#   * a second record of a key added beside the first instead of replacing it
#   * a tombstone leaving the document, or deleting another
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's records routed to a search index ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamroutesearch
T=$SOCKETLEY_TMPD
PK=$((SL_PORT_BASE + 1683))
PS=$((SL_PORT_BASE + 1684))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'admin masterKey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create search find -p "$PS" --keys "$T/keys" --dir "$T/idx" -s >/dev/null 2>&1 || bad "a search runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'products   search://find/products   from=earliest\n' > "$T/routes"
"$BIN" create stream ev -p "$PK" --shards 1 --anonymous --routes "$T/routes" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "a stream routing to it is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$PS/health" && break; sleep 0.1; done
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PK " && break; sleep 0.1; done
"$BIN" ev topic create products --partitions 1 >/dev/null 2>&1 || bad "the topic is made" ""

produce() {   # <json list of [key, value or null]>
    timeout 60 python3 - "$PK" "$HERE" "$1" <<'PY'
import json, sys; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(int(sys.argv[1]))
recs = [(kk.encode(), None if v is None else v.encode(), []) for kk, v in json.loads(sys.argv[3])]
print(k.produce(c, "products", 0, k.batch(recs))[1])
PY
}
api() { curl -s -H 'Authorization: Bearer masterKey0123456789' "$@"; }
doc() { api -o "$T/doc" -w '%{http_code}' "http://127.0.0.1:$PS/indexes/products/documents/$1"; }
until_code() {   # <id> <code>: the document's GET answers that within 20 s
    for _ in $(seq 1 80); do [ "$(doc "$1")" = "$2" ] && return 0; sleep 0.25; done; return 1
}

e=$(produce '[["p1","{\"name\":\"Lamp\",\"price\":30}"],["p2","{\"id\":\"x9\",\"name\":\"Desk\"}"]]')
[ "$e" = 0 ] && ok || bad "two records written" "$e"
until_code p1 200 && grep -q '"name":"Lamp"' "$T/doc" && ok || bad "an object is a document whose id is the key" "$(cat "$T/doc" 2>/dev/null)"
until_code x9 200 && grep -q '"name":"Desk"' "$T/doc" && ok || bad "a document's own id is kept" "$(cat "$T/doc" 2>/dev/null)"
[ "$(doc p2)" = 404 ] && ok || bad "and the key is not made its id too" "$(cat "$T/doc")"

produce '[["p1","{\"name\":\"Lamp\",\"price\":25}"]]' >/dev/null
ok_price=0; for _ in $(seq 1 80); do doc p1 >/dev/null; grep -q '"price":25' "$T/doc" && { ok_price=1; break; }; sleep 0.25; done
[ $ok_price = 1 ] && ok || bad "a later record of the key replaces its document" "$(cat "$T/doc")"
n=$(api "http://127.0.0.1:$PS/indexes/products/documents?limit=100" | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("results", [])))' 2>/dev/null)
[ "$n" = 2 ] && ok || bad "the index holds two documents, not three" "$n"

produce '[["p1",null]]' >/dev/null
until_code p1 404 && ok || bad "a tombstone deletes the key's document" "$(cat "$T/doc")"
[ "$(doc x9)" = 200 ] && ok || bad "and no other" "$(cat "$T/doc")"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
