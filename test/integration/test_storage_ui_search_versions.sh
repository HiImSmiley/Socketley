#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the storage web interface's search -- where each hit matched (for highlighting), and with
# versions=1 every version of a matching key, the newest marked, a delete marker as deleted.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a hit without its match ranges, or ranges off the matched word
#   * a deleted object found by a search of current objects
#   * an older version or a delete marker missing from versions=1, or the newest not marked latest
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate storage_ui_search_versions
T="$SOCKETLEY_TMPD"
PS=$((SL_PORT_BASE+1965))
trap daemon_stop EXIT

echo "=== Integration: storage search with match ranges and versions ==="
daemon_start "$BIN"
"$BIN" create storage st --search-builtin -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PS/")" != 000 ] && break; sleep 0.1; done
B="http://127.0.0.1:$PS"
curl -s -X PUT "$B/docs" -o /dev/null
curl -s -X PUT "$B/docs?versioning" --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' -o /dev/null
curl -s -X PUT "$B/docs/reports/Quarterly-Report.pdf" --data 'v1' -o /dev/null
curl -s -X PUT "$B/docs/reports/Quarterly-Report.pdf" --data 'v2 longer' -o /dev/null
curl -s -X PUT "$B/docs/old/report-draft.txt" --data 'x' -o /dev/null
curl -s -X DELETE "$B/docs/old/report-draft.txt" -o /dev/null
cur=""; for _ in $(seq 1 50); do cur=$(curl -s "$B/~ui/search?q=report" | jq_py 'print([(r["key"], r.get("match")) for r in d["results"]])'); [ -n "$cur" ] && [ "$cur" != "[]" ] && break; sleep 0.1; done
same "current objects with where they matched, the deleted one left out" "$cur" "[('reports/', [[0, 6]]), ('reports/Quarterly-Report.pdf', [[18, 24]])]"
same "versions=1: every version, newest marked, the delete marker as deleted" "$(curl -s "$B/~ui/search?q=report&versions=1" | jq_py 'print([(r["key"], r["latest"], r["deleted"], r["size"]) for r in d["results"]])')" "[('old/report-draft.txt', True, True, 0), ('old/report-draft.txt', False, False, 1), ('reports/Quarterly-Report.pdf', True, False, 9), ('reports/Quarterly-Report.pdf', False, False, 2)]"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 2 ] || exit 1
