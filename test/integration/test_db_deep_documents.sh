#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: how deep a db document may nest -- 16, what db's readers read (json_reader's default) -- held where
# a document can grow past what its request held: a patch's `set` of a dotted path builds the objects along the path,
# so a path of seven fields and a value ten deep make a document seventeen deep out of a request well inside the
# reader.  Measured with json::nesting_depth, the one measure of nesting in shared/ (util/nesting.h).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a document 16 deep refused, or one read back other than it was written
#   * a patch that deepens a document past 16 taken: kept and served as text (a GET answers it), but unreadable to db
#     itself -- the next patch reads its body back at 16 and is refused 503 "unreadable"
#   * a patch refused for its depth that changed the document anyway (its version moved)
#   * the documents at the bound not there after a restart of the runtime
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got $(printf %q "$2") want $(printf %q "$3")"; }

echo "=== Integration: a db document nests at most 16 deep, a patch's paths counted ==="
daemon_isolate db_deep_documents
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1975))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'backend dbdeepsecret0123456789abc\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create db d -p "$P" --keys "$T/keys" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
# up: the runtime answers (any status: a read of nothing is still an answer).
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/c/notes/none")" != 000 ] && return 0; sleep 0.1; done; return 1; }
up

# req <method> <path> [body file]: the status, then the body.
req() {
    local f=()
    [ $# -ge 3 ] && f=(-H 'Content-Type: application/json' --data-binary @"$3")
    curl -s -o "$T/out" -w '%{http_code}' -X "$1" -H 'Authorization: Bearer dbdeepsecret0123456789abc' "${f[@]}" \
        "http://127.0.0.1:$P$2"
    echo " $(head -c 300 "$T/out")"
}
# deep <k>: a value k deep as a reader counts it ({"q": ...} k times around 1).
deep() { python3 -c 'import json,sys; v=1
for i in range(int(sys.argv[1])): v={"q": v}
print(json.dumps(v))' "$1"; }
# depth: how deep the document on stdin nests, its system fields aside.
depth() { python3 -c 'import json,sys
def d(v, n=0):
    k = list(v.values()) if isinstance(v, dict) else v if isinstance(v, list) else []
    return max([n] + [d(x, n + 1) for x in k])
b = json.loads(sys.stdin.read()); print(d({k: v for k, v in b.items() if not k.startswith("_")}))'; }
code() { cut -d' ' -f1; }
err() { cut -d' ' -f2- | python3 -c 'import json,sys
try: print(json.loads(sys.stdin.read()).get("error"))
except Exception: print("?")'; }

deep 15 | python3 -c 'import json,sys; print(json.dumps({"x": json.load(sys.stdin)}))' > "$T/b16"
same "a document 16 deep is written" "$(req PUT /c/notes/n16 "$T/b16" | code)" "201"
same "and read back as written" "$(req GET /c/notes/n16 | cut -d' ' -f2- | depth)" "16"

printf '{"x":1}' > "$T/plain"; req PUT /c/notes/p "$T/plain" >/dev/null
deep 10 | python3 -c 'import json,sys; print(json.dumps({"set": {"p.p.p.p.p.p": json.load(sys.stdin)}}))' > "$T/patch16"
deep 10 | python3 -c 'import json,sys; print(json.dumps({"set": {"r.r.r.r.r.r.r": json.load(sys.stdin)}}))' > "$T/patch17"
same "a patch that makes it 16 deep is taken" "$(req PATCH /c/notes/p "$T/patch16" | code) $(req GET /c/notes/p | cut -d' ' -f2- | depth)" "200 16"
v=$(req GET /c/notes/p | cut -d' ' -f2- | python3 -c 'import json,sys; print(json.load(sys.stdin)["_v"])')
r=$(req PATCH /c/notes/p "$T/patch17")
same "one that would make it 17 deep is refused as too deep" "$(echo "$r" | code) $(echo "$r" | err)" "400 too_deep"
same "and changed nothing: the document reads, at its version" \
    "$(req GET /c/notes/p | code) $(req GET /c/notes/p | cut -d' ' -f2- | python3 -c 'import json,sys; print(json.load(sys.stdin).get("_v"))')" "200 $v"
printf '{"inc":{"x":1}}' > "$T/inc"
same "and a later patch of it reads its body back and is taken" "$(req PATCH /c/notes/p "$T/inc" | code)" "200"

"$BIN" stop d >/dev/null 2>&1; "$BIN" start d >/dev/null 2>&1; up
same "after a restart both documents read as they were" \
    "$(req GET /c/notes/n16 | cut -d' ' -f2- | depth) $(req GET /c/notes/p | cut -d' ' -f2- | depth)" "16 16"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
