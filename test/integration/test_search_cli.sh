#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's command-line verbs -- `search <rt> <index> [query]` (and `<rt> search ...`),
# search-drop and search-repair -- against an index filled over the API.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a search from the command line not reaching the index, or --filter, --limit or --json not taken
#   * the runtime-first form not reading as the command it stands for
#   * an index or a runtime that is not answered with what is wrong and a failing exit
#   * a repair that loses documents, or a drop that leaves the index, or either not waiting for its task
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got $(printf %q "$2") want $(printf %q "$3")"; }

daemon_isolate search_cli
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1980))
trap daemon_stop EXIT

echo "=== Integration: the search runtime's command-line verbs ==="
daemon_start "$BIN"
printf 'admin masterKey0123456789 admin\n' > "$T/keys"
"$BIN" create search find -p "$P" --keys "$T/keys" --dir "$T/idx" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create server notsearch -p $((P+1)) -s >/dev/null 2>&1
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P/health" && break; sleep 0.1; done
api() { curl -s -H 'Authorization: Bearer masterKey0123456789' -H 'Content-Type: application/json' "$@"; }
api -X POST "http://127.0.0.1:$P/indexes/movies/documents" -d '[
  {"id":1,"title":"Wonder Woman","genre":"Action"},{"id":2,"title":"Carol","genre":"Drama"},
  {"id":3,"title":"Wonderland","genre":"Drama"}]' >/dev/null
api -X PATCH "http://127.0.0.1:$P/indexes/movies/settings" -d '{"filterableAttributes":["genre"]}' >/dev/null
for _ in $(seq 1 100); do
    [ "$(api "http://127.0.0.1:$P/tasks?statuses=enqueued,processing" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')" = 0 ] && break
    sleep 0.1
done

ids() { python3 -c 'import json,sys; print(",".join(str(json.loads(l)["id"]) for l in sys.stdin.read().splitlines()[:-1]))'; }
out=$("$BIN" search find movies wonder); rc=$?
same "a search prints each hit's document a line" "$(echo "$out" | ids) $rc" "1,3 0"
same "and then how many there are in all" "$(echo "$out" | tail -1)" "2 in all"
same "--limit" "$("$BIN" search find movies wonder --limit 1 | ids)" "1"
same "--filter" "$("$BIN" search find movies --filter 'genre = Drama' | ids)" "2,3"
same "--json prints the API's answer" "$("$BIN" search find movies carol --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["hits"][0]["title"], d["estimatedTotalHits"])')" "Carol 1"
same "the runtime-first form" "$("$BIN" find search movies wonder --limit 1 | ids)" "1"
out=$("$BIN" search find nosuch x 2>&1); rc=$?
same "an index that is not: Meilisearch's message, exit 1" "$out $rc" "Index \`nosuch\` not found. 1"
out=$("$BIN" search notsearch movies x 2>&1); rc=$?
same "a runtime that is no search runtime: said, exit 1" "$out $rc" "no search runtime named notsearch 1"
out=$("$BIN" search find 2>&1); rc=$?
same "a search short of its index: the usage, exit 1" "$(echo "$out" | grep -c 'search <search> <index>') $rc" "1 1"
out=$("$BIN" search-repair find movies 2>&1); rc=$?
same "search-repair is silent, and the documents are still found" "$out $rc $("$BIN" search find movies wonder | tail -1)" " 0 2 in all"
out=$("$BIN" search-drop find movies 2>&1); rc=$?
same "search-drop is silent and waits: the index is gone" "$out $rc $("$BIN" search find movies wonder 2>&1)" " 0 Index \`movies\` not found."

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
