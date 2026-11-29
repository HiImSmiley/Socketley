#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index following a stream topic (source=stream:// in --schema) and a stream route into a search
# index (search://), each record a document.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a topic's records not reaching the index, or one partition of two left out
#   * a record's key not the document's id, or a text value dropped
#   * a key written again making a second document
#   * where each partition stood not kept, or kept before the page was indexed
#   * a record made while the index was stopped lost, or a page read twice after a restart
#   * a route's record not indexed, or one the index refuses not sent to the dead letters
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_stream
T="$SOCKETLEY_TMPD"
SP=$((SL_PORT_BASE+1996)); P=$((SL_PORT_BASE+1997))
trap daemon_stop EXIT

echo "=== Integration: a topic into an index, and a route into one ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'orders private pk=id source=stream://ev/orders\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" -s >/dev/null 2>&1 || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
printf 'orders search://s/routed from=earliest\n' > "$T/routes"
"$BIN" create stream ev -p "$SP" --dir "$T/ev" --routes "$T/routes" --anonymous -s >/dev/null 2>&1 || bad "create stream" "$(tail -3 "$SOCKETLEY_DLOG")"
sleep 0.3
"$BIN" ev topic create orders --partitions 2 >/dev/null 2>&1
"$BIN" ev produce orders --key a1 '{"title":"red shoes","price":30}' >/dev/null
"$BIN" ev produce orders --key a2 '{"title":"blue hat","price":12}' >/dev/null
"$BIN" ev produce orders 'plain text line' >/dev/null

same "every record of both partitions is a document" "$(wait_docs "$P" orders 3)" "3"
same "a JSON record's key is its id" "$(api "$P" POST /indexes/orders/search --data '{"q":"shoes"}' | hit_ids)" "a1"
same "a text record is kept as value" "$(api "$P" POST /indexes/orders/search --data '{"q":"plain"}' | jq_py 'print(d["hits"][0]["value"], d["hits"][0]["id"].startswith("orders-"))')" "plain text line True"
"$BIN" ev produce orders --key a2 '{"title":"blue cap","price":11}' >/dev/null
# The second write's document is waited for, as the count was already three before it: under load it lands later.
for _ in $(seq 1 300); do [ "$(api "$P" POST /indexes/orders/search --data '{"q":"cap"}' | hit_ids)" = a2 ] && break; sleep 0.1; done
same "a key written again replaces its document, the later write kept" \
    "$(wait_docs "$P" orders 3) $(api "$P" POST /indexes/orders/search --data '{"q":"cap"}' | hit_ids) [$(api "$P" POST /indexes/orders/search --data '{"q":"hat"}' | hit_ids)]" "3 a2 []"
for _ in $(seq 1 100); do [ "$(sort "$T/s/sources/orders.stream" 2>/dev/null | tr '\n' ' ')" = "0 1 1 3 " ] && break; sleep 0.1; done
same "where each partition stands is kept" "$(sort "$T/s/sources/orders.stream" | tr '\n' ' ')" "0 1 1 3 "

"$BIN" stop s >/dev/null 2>&1
"$BIN" ev produce orders --key a4 '{"title":"wool socks","price":5}' >/dev/null
"$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "a record made while it was stopped is indexed after" "$(wait_docs "$P" orders 4)" "4"
wait_idle "$P"
same "and nothing is read twice: five records, five documents received" "$(api "$P" GET '/tasks?indexUids=orders&types=documentAdditionOrUpdate&limit=100' | jq_py 'print(sum(r["details"]["receivedDocuments"] for r in d["results"]))')" "5"

# Four keys among five records: a2 was written twice.
for _ in $(seq 1 300); do [ "$(api "$P" GET /indexes/routed/stats | jq_py 'print(d.get("numberOfDocuments"))')" = 4 ] && break; sleep 0.1; done
same "the route indexes every record" "$(api "$P" GET /indexes/routed/stats | jq_py 'print(d.get("numberOfDocuments"))') $(api "$P" POST /indexes/routed/search --data '{"q":"cap"}' | hit_ids)" "4 a2"
"$BIN" ev produce orders --key 'bad key!' '{"id":"no spaces allowed","title":"x"}' >/dev/null
dl=""; for _ in $(seq 1 100); do dl=$("$BIN" ev consume orders.dlq --count 5 --format json 2>/dev/null | jq_py 'print(d.get("key"))'); [ -n "$dl" ] && break; sleep 0.1; done
same "a record the index refuses goes to the dead letters" "$dl" "bad key!"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
