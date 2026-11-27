#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a db query's page, its `next` and its count are what skip and limit say, on every way a query
# reads its collection: every document in the order of its id, one index's run, a sort no index is in the order of,
# and the documents an `in` names. A count keeps no document and a page read in its order none before it, so what
# they answer is checked against lists worked out here, not against the store.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a page that begins a document early or late once the documents before it are no longer kept
#   * `next` given past the last page, or missing before it
#   * a count that is the page's size
#   * a skip past the end, or one of 2^64 - 1, answering anything but an empty page
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate db_pages
T="$SOCKETLEY_TMPD"
PD=$((SL_PORT_BASE+1995))
trap daemon_stop EXIT

echo "=== Integration: a db query's page, next and count ==="
daemon_start "$BIN"
printf 'items  private  level\n' > "$T/schema"
printf 'backend pagesecret0123456789\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create db data -p "$PD" --schema "$T/schema" --keys "$T/keys" -s >/dev/null 2>&1 || bad "the db starts" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PD/me")" != 000 ] && break; sleep 0.1; done

tally < <(python3 - "$PD" <<'PY'
import http.client, json, sys, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
port = int(sys.argv[1]); KEY = {"Authorization": "Bearer pagesecret0123456789", "Content-Type": "application/json"}
c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
def db(method, path, body=None):
    c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=KEY)
    r = c.getresponse(); text = r.read()
    return r.status, json.loads(text) if text else None
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r want %r" % (got, want))[:600])
N = 1000
ids = ["d%04d" % i for i in range(N)]
# level runs 0..9 a hundred times over, rank is the id's number turned round, which no index holds.
for at in range(0, N, 200):
    st, d = db("POST", "/tx", {"ops": [{"op": "put", "c": "items", "id": ids[i],
                                         "doc": {"level": i % 10, "rank": N - i}} for i in range(at, at + 200)]})
    if st != 200: check("the documents are written", (st, d), 200)
def q(body):
    st, d = db("POST", "/c/items/_query", body)
    return st, [x["_id"] for x in (d or {}).get("docs", [])], (d or {}).get("next"), (d or {}).get("count")
check("a count is of every document", q({"count": True}), (200, [], None, N))
check("a count with a limit and a skip is still of every match", q({"count": True, "limit": 3, "skip": 500}), (200, [], None, N))
check("a count of one index's run", q({"where": {"level": 3}, "count": True}), (200, [], None, 100))
# Every document in the order of its id.
check("the first page", q({"limit": 3}), (200, ids[:3], 3, None))
check("a page in the middle", q({"limit": 5, "skip": 500}), (200, ids[500:505], 505, None))
check("the last whole page says nothing comes after", q({"limit": 5, "skip": 995}), (200, ids[995:], None, None))
check("the page before it says one does", q({"limit": 5, "skip": 994}), (200, ids[994:999], 999, None))
check("a page past the end is empty", q({"limit": 5, "skip": 2000}), (200, [], None, None))
check("and so is one a skip of 2^64 - 1 asks for", q({"limit": 5, "skip": 18446744073709551615}), (200, [], None, None))
# One index's run, which is in the order of its ids.
run3 = [ids[i] for i in range(N) if i % 10 == 3]
check("a page of an index's run", q({"where": {"level": 3}, "limit": 4, "skip": 10}), (200, run3[10:14], 14, None))
check("its last page", q({"where": {"level": 3}, "limit": 4, "skip": 98}), (200, run3[98:], None, None))
# The index's own order.
by_level = sorted(ids, key=lambda i: (int(i[1:]) % 10, i))
check("a page in an index's order", q({"sort": "level", "limit": 4, "skip": 198}), (200, by_level[198:202], 202, None))
# A sort no index is in the order of keeps every match and cuts the page out of them.
by_rank = sorted(ids, key=lambda i: N - int(i[1:]))
check("a page of a sort without an index", q({"sort": "rank", "limit": 4, "skip": 10}), (200, by_rank[10:14], 14, None))
check("its last page", q({"sort": "rank", "limit": 4, "skip": 998}), (200, by_rank[998:], None, None))
# The documents an `in` names, in the order of their ids.
in37 = [ids[i] for i in range(N) if i % 10 in (3, 7)]
check("a page of an in", q({"where": {"level": {"in": [7, 3]}}, "limit": 5, "skip": 100}), (200, in37[100:105], 105, None))
page = q({"sort": "-level", "limit": 3, "skip": 50})
check("a descending page of an index holds its level and no document twice",
      (page[0], len(set(page[1])), all(int(i[1:]) % 10 == 9 for i in page[1]), page[2]), (200, 3, True, 53))
edge = q({"sort": "-level", "limit": 3, "skip": 99})
check("and the page over two levels holds the last of the one and the first of the next",
      (edge[0], [int(i[1:]) % 10 for i in edge[1]], edge[2]), (200, [9, 8, 8], 102))
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -ge 17 ] || exit 1
