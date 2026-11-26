#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an ES write is seen by the next request as ES's real time sees it, while the queue is held busy
# by a large write -- a second _create of an id is a conflict, if_seq_no of a stale read is a conflict, GET by id
# finds what was just put, and _update finds the document just created.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * two _create of one id both 201 (Logstash and Beats deduplicate with op_type=create)
#   * two writers with if_seq_no of the same read both 200: ES's optimistic locking gone
#   * PUT then GET /_doc/<id> 404 until the task is published
#   * _update right after the create answering document_missing_exception
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_es_realtime
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2003))
trap daemon_stop EXIT

echo "=== Integration: ES writes in real time ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
api "$P" PUT /i/_doc/0?refresh=true --data '{"t":"seed"}' >/dev/null
out=$(python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=120)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
def call(m, p, body=None):
    c.request(m, p, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    return r.status, json.loads(r.read() or b"{}")
# The queue held busy, so the writes below wait as tasks while they are answered.
call("POST", "/indexes/big/documents?primaryKey=id", [{"id": i, "t": "filler %d " % i * 30} for i in range(80000)])
a, _ = call("PUT", "/i/_create/1", {"t": "one"})
b, _ = call("PUT", "/i/_create/1", {"t": "again"})
_, got = call("GET", "/i/_doc/1")
seq = got.get("_seq_no")
x, _ = call("PUT", "/i/_doc/1?if_seq_no=%s&if_primary_term=1" % seq, {"t": "first writer"})
y, _ = call("PUT", "/i/_doc/1?if_seq_no=%s&if_primary_term=1" % seq, {"t": "second writer"})
c2, _ = call("PUT", "/i/_doc/2", {"t": "two"})
g, gd = call("GET", "/i/_doc/2")
u, _ = call("POST", "/i/_update/3", {"doc": {"t": "x"}})
call("PUT", "/i/_doc/4", {"t": "four"})
v, _ = call("POST", "/i/_update/4", {"doc": {"more": 1}})
print(a, b, got.get("found"), x, y, c2, g, gd.get("_source", {}).get("t"), u, v)
PY
)
read -r A B FOUND X Y C2 G GT U V <<<"$out"
same "the first _create is taken, the second of the same id is a conflict" "$A $B" "201 409"
same "GET by id finds the document just created" "$FOUND" "True"
same "two writers of one seq_no: the first is taken, the second is a conflict" "$X $Y" "200 409"
same "PUT then GET by id: found with its source" "$C2 $G $GT" "201 200 two"
same "_update of an id never written is missing, of one just written it updates" "$U $V" "404 200"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
