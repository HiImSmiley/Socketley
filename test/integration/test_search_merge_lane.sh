#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a partition's merges run beside its writes -- each of many batches written over 2 shards is found on
# both shards the moment its task has succeeded, merges happened meanwhile, and a restart finds every document.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a share answered while the manifest on disk lacks its segment (a merge published while the batch was built), so
#     the other shard, which reads the index again before the task is answered, does not find the document
#   * a merge's sources deleted while a manifest still names them, or a merge never run past the segment bound
#   * a manifest left behind the view, so a start finds fewer documents than were written
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_merge_lane
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2498))
trap daemon_stop EXIT

echo "=== Integration: merges beside the writes ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search two -p "$P" --keys "$T/keys" --dir "$T/two" --shards 2 -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"

# 160 batches of 100 documents, each its own task and segment, built long enough for merges to end meanwhile; the
# batch's last document read on 6 fresh connections once its task succeeded.
missed=$(python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys, time
port, key = int(sys.argv[1]), sys.argv[2]
def call(m, p, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    h = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    c.request(m, p, json.dumps(body) if body is not None else None, h)
    r = c.getresponse(); t = r.read(); c.close()
    return r.status, json.loads(t) if t else None
missed = []
for i in range(160):
    _, t = call("POST", "/indexes/m/documents", [{"id": i * 100 + j, "t": "word%d stone river %s" % (i, " ".join(
        "w%d" % ((i * 7919 + j * 104729 + n * 31) % 5000) for n in range(40)))} for j in range(100)])
    while True:
        _, s = call("GET", "/tasks/%d" % t["taskUid"])
        if s["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.002)
    if s["status"] != "succeeded":
        missed.append("task%d" % i)
        continue
    for _ in range(6):
        st, _d = call("GET", "/indexes/m/documents/%d" % (i * 100 + 99))
        if st != 200:
            missed.append(str(i))
            break
print(" ".join(missed[:10]) or "none")
PY
)
same "every batch is found on every shard once its task succeeded" "$missed" "none"
merges=$("$BIN" stats two 2>/dev/null | awk -F: '$1=="merges" {n+=$2} END {print n+0}')
same "and merges ran meanwhile" "$(( merges > 0 ))" "1"
count() { api "$P" POST /indexes/m/search --data '{"q":"stone","limit":0}' | jq_py 'print(d.get("estimatedTotalHits"))'; }
same "a search counts every document" "$(count)" "16000"
daemon_restart
wait_health "$P"
same "and after a restart too" "$(count)" "16000"
# One partition is the index's directory itself, several are p0, p1...
left=$(find "$T/two/indexes/m" -name 'seg-*' | grep -c '/seg-[0-9]*$')
named=$(python3 -c 'import sys,json; print(sum(len(json.load(open(f))["segments"]) for f in sys.argv[1:]))' $(find "$T/two/indexes/m" -name MANIFEST))
same "no segment file is left that no manifest names" "$left" "$named"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
