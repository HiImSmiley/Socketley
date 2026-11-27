#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: x-socketley-stemming and x-socketley-decompound -- other forms of a word found, the written form
# first, German and French too, null turning it off, an index without it answering as Meilisearch does, compounds
# found by their parts.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a stem not indexed, or found where the setting is off
#   * a stem ranked as an exact match, above the word as written
#   * a setting change not cutting the documents again
#   * a compound not found by a part
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_stemming
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1936))
trap daemon_stop EXIT

echo "=== Integration: stemming and decompounding per index ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
q() { api "$P" POST "/indexes/$1/search" --data "{\"q\":\"$2\"}" | hit_ids; }
wait_task "$P" "$(api "$P" POST /indexes/en/documents --data '[{"id":1,"t":"she runs"},{"id":2,"t":"running late"},{"id":3,"t":"a run"}]' | task_of)" >/dev/null
same "without stemming only the written form" "$(q en runs)" "1"
wait_task "$P" "$(api "$P" PATCH /indexes/en/settings --data '{"x-socketley-stemming":"en"}' | task_of)" >/dev/null
# Snowball's stemmer is built in where the tree has it (premake5.lua asks for this file); a build with it gives its forms.
SKIPPED=0
if [ -f "$HERE/../../thirdparty/libstemmer/lib/libstemmer.a" ]; then
    same "with it every form, the written one first" "$(q en runs | cut -d, -f1) $(q en runs | tr ',' '\n' | sort | tr '\n' ' ')" "1 1 2 3 "
else
    echo "  SKIP: built without Snowball (no thirdparty/libstemmer/lib/libstemmer.a; ./scripts/build-thirdparty.sh stemmer): English's forms are not checked"
    SKIPPED=1
fi
wait_task "$P" "$(api "$P" POST /indexes/de/documents --data '[{"id":1,"t":"die Häuser"},{"id":2,"t":"das Haus"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/de/settings --data '{"x-socketley-stemming":"de"}' | task_of)" >/dev/null
same "German" "$(q de haus | tr ',' '\n' | sort | tr '\n' ' ')" "1 2 "
wait_task "$P" "$(api "$P" POST /indexes/fr/documents --data '[{"id":1,"t":"les chevaux"},{"id":2,"t":"un cheval"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/fr/settings --data '{"x-socketley-stemming":"fr"}' | task_of)" >/dev/null
same "French" "$(q fr cheval | tr ',' '\n' | sort | tr '\n' ' ')" "1 2 "
wait_task "$P" "$(api "$P" PATCH /indexes/en/settings --data '{"x-socketley-stemming":null}' | task_of)" >/dev/null
same "null turns it off again" "$(q en runs)" "1"
same "an index without it shows no such setting" "$(api "$P" GET /indexes/en/settings | jq_py 'print("x-socketley-stemming" in d)')" "False"
wait_task "$P" "$(api "$P" POST /indexes/c/documents --data '[{"id":1,"t":"Hausboot"},{"id":2,"t":"Haus"},{"id":3,"t":"Boot"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/c/settings --data '{"x-socketley-decompound":true}' | task_of)" >/dev/null
same "a compound found by its parts" "$(q c boot | tr ',' '\n' | sort | tr '\n' ' ')" "1 3 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq $((7 - SKIPPED)) ] || exit 1
