#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's flags -- refusals with their text, the flags kept over a daemon restart,
# --schema lines made, kept, changed and refused, a public index without a key, --origins, wrong keys barred,
# --max-bytes failing a write and telling a webhook, and each path told to its API.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a relative path or --anonymous beside --idp taken
#   * a flag lost when the daemon starts again
#   * a --schema line not making its index and settings, a restart adding tasks, a changed line not applied, a removed
#     line deleting its index, a bad file replacing the good one read before
#   * a switch (no-typo, stemming, decompound) not taken as a bare word, or the old typo=off taken
#   * a private index answered without a key, or a public one refused
#   * a page of an origin --origins does not name answered, or a preflight refused
#   * a client guessing keys never made to wait
#   * a write past --max-bytes taken, or quota.reached not sent
#   * a path answered by the wrong API (api_of)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_flags
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1940)); Q=$((SL_PORT_BASE+1941)); HOOK=$((SL_PORT_BASE+1942))
trap 'kill $SINK 2>/dev/null; daemon_stop' EXIT
SINK=""

echo "=== Integration: the search runtime's flags ==="
daemon_start "$BIN"
search_keys "$T/keys"
out=$("$BIN" create search bad -p "$Q" --keys keys -s 2>&1); rc=$?
same "a --keys file that is not there is refused at start" "$rc $("$BIN" ls 2>/dev/null | grep ' bad ' | grep -c Failed)" "1 1"
"$BIN" remove bad >/dev/null 2>&1
out=$("$BIN" create search bad -p "$Q" --anonymous --idp nowhere -s 2>&1); rc=$?
same "--anonymous beside --idp is refused" "$([ $rc -ne 0 ] && echo refused)" "refused"
"$BIN" remove bad >/dev/null 2>&1

# A webhook sink that writes each body it is sent.
python3 - "$HOOK" "$T/hook.log" <<'PY' &
import sys, http.server
port, log = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); b = self.rfile.read(n)
        open(log, 'ab').write(b + b"\n"); self.send_response(204); self.end_headers()
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
PY
SINK=$!
printf 'hook http://127.0.0.1:%s/\n' "$HOOK" > "$T/targets"
printf 'movies public pk=id search=title filter=genre\nnotes private pk=id max_docs=2\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --notify-targets "$T/targets" \
    --origins https://app.example.com --max-bytes 1G --apis meilisearch,elasticsearch -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"; wait_idle "$P"
same "a --schema line makes its index" "$(api "$P" GET /indexes | jq_py 'print(",".join(sorted(r["uid"] for r in d["results"])))')" "movies,notes"
same "with its settings" "$(api "$P" GET /indexes/movies/settings | jq_py 'print(d["searchableAttributes"], d["filterableAttributes"])')" "['title'] ['genre']"
n0=$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')

daemon_restart; wait_health "$P"; wait_idle "$P"
same "the flags are kept over a daemon restart" "$("$BIN" show s 2>/dev/null | grep -cE '"(schema|notify_targets|origins|max_bytes)"')" "4"
same "an unchanged --schema adds no task at a start" "$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')" "$n0"
printf 'movies public pk=id search=title,genre filter=genre\nnotes private pk=id max_docs=2\n' > "$T/schema"
for _ in $(seq 1 100); do [ "$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')" != "$n0" ] && break; sleep 0.1; done
wait_idle "$P"
same "a changed line is one settings task" "$(( $(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])') - n0 )) $(api "$P" GET /indexes/movies/settings | jq_py 'print(d["searchableAttributes"])')" "1 ['title', 'genre']"
# A switch is a bare word: no-typo, stemming and decompound, and the old key=on|off refused with the word to use.
printf 'movies public pk=id search=title,genre filter=genre\nnotes private pk=id max_docs=2\nwords public pk=id lang=de no-typo stemming decompound\n' > "$T/schema"
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/words/settings | jq_py 'print("typoTolerance" in d)')" = True ] && break; sleep 0.1; done
wait_idle "$P"
same "the switches no-typo, stemming and decompound are bare words" \
    "$(api "$P" GET /indexes/words/settings | jq_py 'print(d["typoTolerance"]["enabled"], d.get("x-socketley-stemming"), d.get("x-socketley-decompound"))')" "False de True"
printf 'movies public pk=id search=title,genre filter=genre\nnotes private pk=id max_docs=2\nwords public pk=id typo=off\n' > "$T/schema"
for _ in $(seq 1 100); do grep -q 'typo= is gone' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
same "typo=off is refused, naming no-typo" "$(grep -c 'typo= is gone: a switch is a bare word, given for on (no-typo turns typos off)' "$SOCKETLEY_DLOG" | awk '$1 > 0 {print "yes"}')" "yes"
printf 'notes private pk=id max_docs=2\nthis is not a line\n' > "$T/schema"
sleep 6
same "a bad file keeps what was read, a removed line deletes nothing" "$(api "$P" GET /indexes | jq_py 'print(",".join(sorted(r["uid"] for r in d["results"])))')" "movies,notes,words"

wait_task "$P" "$(api "$P" POST /indexes/movies/documents --data '[{"id":1,"title":"Dune","genre":"sf"}]' | task_of)" >/dev/null
same "a public index answers without a key" "$(curl -s "http://127.0.0.1:$P/indexes/movies/search?q=dune" | hit_ids)" "1"
same "a private one does not" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/indexes/notes/search?q=x")" "401"

same "a page of another origin is refused" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: https://evil.example' -H "Authorization: Bearer $SKEY" "http://127.0.0.1:$P/indexes")" "403"
same "a preflight of the named origin is answered" "$(curl -s -D - -o /dev/null -X OPTIONS -H 'Origin: https://app.example.com' -H 'Access-Control-Request-Method: POST' "http://127.0.0.1:$P/indexes/movies/search" | tr -d '\r' | awk 'NR==1 {print $2} tolower($1)=="access-control-allow-origin:" {print $2}' | tr '\n' ' ')" "200 https://app.example.com "
# What --origins says of one origin is kept for its next request, and is no answer to another origin's.
same "the other origin right after it is still refused" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: https://evil.example' -H "Authorization: Bearer $SKEY" "http://127.0.0.1:$P/indexes")" "403"
same "and the named one after that is answered as itself, twice" "$(for _ in 1 2; do curl -s -D - -o /dev/null -H 'Origin: https://app.example.com' -H "Authorization: Bearer $SKEY" "http://127.0.0.1:$P/indexes" | tr -d '\r' | awk 'NR==1 {print $2} tolower($1)=="access-control-allow-origin:" {print $2}' | tr '\n' ' '; done)" "200 https://app.example.com 200 https://app.example.com "

# This machine's own address is the entrance and never barred; a client behind it is named by X-Forwarded-For.
for _ in $(seq 1 12); do curl -s -o /dev/null -H 'X-Forwarded-For: 203.0.113.9' -H 'Authorization: Bearer wrongwrongwrongwrong' "http://127.0.0.1:$P/indexes"; done
h=$(curl -s -D - -o /dev/null -H 'X-Forwarded-For: 203.0.113.9' -H 'Authorization: Bearer wrongwrongwrongwrong' "http://127.0.0.1:$P/indexes" | tr -d '\r')
same "a client guessing keys waits" "$(echo "$h" | head -1 | cut -d' ' -f2) $(echo "$h" | grep -ci '^retry-after:')" "429 1"

for i in 1 2; do wait_task "$P" "$(api "$P" POST /indexes/notes/documents --data "[{\"id\":$i}]" | task_of)" >/dev/null; done
t=$(api "$P" POST /indexes/notes/documents --data '[{"id":3}]' | task_of)
same "a write past a line's max_docs fails" "$(wait_task "$P" "$t") $(api "$P" GET "/tasks/$t" | jq_py 'print(d["error"]["code"])')" "failed no_space_left_on_device"
for _ in $(seq 1 50); do grep -q quota.reached "$T/hook.log" 2>/dev/null && break; sleep 0.1; done
same "and the webhook is told quota.reached" "$(grep -c quota.reached "$T/hook.log" 2>/dev/null | head -1)" "1"
same "a task's end is told as well" "$([ "$(grep -c 'task.succeeded' "$T/hook.log" 2>/dev/null)" -ge 1 ] && echo yes)" "yes"

same "an ES path answers ES" "$(curl -s -H "Authorization: Bearer $SKEY" "http://127.0.0.1:$P/_cluster/health" | jq_py 'print(d["status"])')" "green"
same "a Typesense path --apis leaves out is not found" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-TYPESENSE-API-KEY: x' "http://127.0.0.1:$P/collections")" "404"
same "a Meilisearch path answers Meilisearch" "$(curl -s "http://127.0.0.1:$P/version" -H "Authorization: Bearer $SKEY" | jq_py 'print("pkgVersion" in d)')" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 23 ] || exit 1
