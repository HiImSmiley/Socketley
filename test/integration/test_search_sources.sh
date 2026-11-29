#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index following a db collection (source=db:// in --schema): the collection copied, its changes
# followed (a new document, a change, a deletion), and a restart going on from where the index stood.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the collection's documents not copied, or under other ids than the db's
#   * a change, an addition or a deletion in the db not reaching the index
#   * where the index stands not kept, so a restart copies everything again or misses a change
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_sources
T="$SOCKETLEY_TMPD"
PD=$((SL_PORT_BASE+1970)); P=$((SL_PORT_BASE+1971))
trap daemon_stop EXIT

echo "=== Integration: an index following a db collection ==="
daemon_start "$BIN"
printf 'pub  public\n' > "$T/dbschema"
printf 'backend dbsecret0123456789abcdef\n' > "$T/dbkeys"; chmod 600 "$T/dbkeys"
"$BIN" create db data -p "$PD" --schema "$T/dbschema" --keys "$T/dbkeys" -s >/dev/null 2>&1 || bad "create db" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PD/" && break; sleep 0.1; done
DB() { curl -s -X "$1" -H 'Authorization: Bearer dbsecret0123456789abcdef' -H 'Content-Type: application/json' "http://127.0.0.1:$PD$2" "${@:3}"; }
DB PUT /c/pub/a --data '{"name":"red apple","color":"red"}' >/dev/null
DB PUT /c/pub/b --data '{"name":"green pear","color":"green"}' >/dev/null
search_keys "$T/keys"
printf 'products private search=name filter=color source=db://data/pub\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" -s >/dev/null 2>&1 || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
same "the collection is copied" "$(wait_docs "$P" products 2 150)" "2"
same "under the db's ids" "$(api "$P" POST /indexes/products/search --data '{"q":"apple"}' | hit_ids)" "a"
DB PUT /c/pub/c --data '{"name":"yellow apple","color":"yellow"}' >/dev/null
DB DELETE /c/pub/b >/dev/null
DB PUT /c/pub/a --data '{"name":"red apple crisp","color":"red"}' >/dev/null
got=""; for _ in $(seq 1 100); do got=$(api "$P" POST /indexes/products/search --data '{"q":"apple","filter":"color = yellow"}' | hit_ids); [ "$got" = c ] && break; sleep 0.1; done
same "an addition is followed" "$got" "c"
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/products/documents/b -o /dev/null -w '%{http_code}')" = 404 ] && break; sleep 0.1; done
same "a deletion is followed" "$(api "$P" GET /indexes/products/documents/b -o /dev/null -w '%{http_code}')" "404"
# The change is the last of the three, after the deletion waited for: waited for itself.
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/products/documents/a | jq_py 'print(d.get("name"))')" = "red apple crisp" ] && break; sleep 0.1; done
same "a change is followed" "$(api "$P" GET /indexes/products/documents/a | jq_py 'print(d["name"])')" "red apple crisp"
wait_idle "$P"; sleep 1
n0=$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')
"$BIN" stop s >/dev/null 2>&1
DB PUT /c/pub/d --data '{"name":"blue plum","color":"blue"}' >/dev/null
"$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "a change made while it was stopped is taken after" "$(wait_docs "$P" products 3 150)" "3"
wait_idle "$P"
same "without the collection copied again: one task more" "$(( $(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])') - n0 ))" "1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
