#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: making many API keys does not hold back the documents sent after them.
#
# Every key made rewrote keys.json whole, with a sync of the file and of its directory, as a job on the lane that
# also builds every batch of documents.  The answers did not wait for the jobs, so two hundred keys made in a row
# left two hundred rewrites queued, all but the last of a file already replaced, and the first documents waited
# behind them: 4 s where the same batch takes 1 s (measured with 60 keys on a disk whose sync takes 50 ms).
#
#   * wait     a task of two documents, sent right after 200 keys, takes as long as 200 syncs of keys.json
#   * kept     the fix dropping a key: every key made is in the file once the lane is idle, and holds after a restart
#
# The index lies on a disk, not in /tmp: a sync there costs nothing and the test would pass with the defect.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: keys made in a row are written once, not once each before the next batch ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
DISK=$(mktemp -d "${SOCKETLEY_TEST_DISK:-${XDG_CACHE_HOME:-$HOME/.cache}}/socketley-keys-XXXXXX" 2>/dev/null) || { echo "  SKIP: no directory on a disk"; exit 0; }
# What one rewrite costs here: a file written and synced, renamed, its directory synced.
cost_us=$(python3 - "$DISK" <<'PY'
import os, sys, time
d = sys.argv[1]; took = []
for i in range(7):
    t = time.perf_counter()
    fd = os.open(d + "/probe.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, b"x" * 8192); os.fsync(fd); os.close(fd)
    os.rename(d + "/probe.tmp", d + "/probe"); dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    took.append(time.perf_counter() - t)
print(int(sorted(took)[3] * 1e6))
PY
)
if [ "${cost_us:-0}" -lt 3000 ]; then rm -rf "$DISK"; echo "  SKIP: a sync costs ${cost_us:-?} us on $DISK, too little to tell 200 of them from one"; exit 0; fi
daemon_isolate search_keys_once
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1984))
trap 'daemon_stop; rm -rf "$DISK"' EXIT
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search k -p "$P" --keys "$T/keys" --dir "$DISK/idx" --fsync always -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(api "$P" GET /health -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.05; done
wait_task "$P" "$(api "$P" POST '/indexes/warm/documents?primaryKey=id' --data '[{"id":1,"t":"warm"}]' | task_of)" >/dev/null

res=$(python3 - "$P" "$SKEY" <<'PY'
import http.client, json, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=120)
h = {"Authorization": "Bearer " + sys.argv[2], "Content-Type": "application/json"}
def call(m, p, b=None):
    c.request(m, p, json.dumps(b) if b is not None else None, h); r = c.getresponse(); return r.status, json.loads(r.read() or b"null")
made = 0
for i in range(200):
    made += call("POST", "/keys", {"name": "k%d" % i, "actions": ["search"], "indexes": ["*"], "expiresAt": None})[0] == 201
t0 = time.perf_counter()
uid = call("POST", "/indexes/docs/documents?primaryKey=id", [{"id": 1, "t": "one"}, {"id": 2, "t": "two"}])[1]["taskUid"]
while True:
    t = call("GET", "/tasks/%d" % uid)[1]
    if t["status"] in ("succeeded", "failed"):
        break
    time.sleep(0.002)
print(made, t["status"], int((time.perf_counter() - t0) * 1e6))
PY
)
set -- $res
[ "${1:-0}" = 200 ] && [ "${2:-}" = succeeded ] && ok || bad "200 keys are made and the documents after them are taken" "$res"
limit=$((cost_us * 20 + 250000))
[ "${3:-999999999}" -lt "$limit" ] && ok || bad "wait" "the documents after 200 keys took ${3:-?} us; one rewrite of keys.json costs $cost_us us here, 20 of them and a quarter second are $limit us"

# Every key is in the file once nothing is left to write, and holds after a restart.
listed() { api "$P" GET '/keys?limit=1000' | jq_py 'print(sum(1 for k in d["results"] if (k.get("name") or "").startswith("k") and (k.get("name") or "")[1:].isdigit()))'; }
"$BIN" stop k >/dev/null 2>&1
[ "$(grep -o '"name":"k[0-9]*"' "$DISK/idx/keys.json" 2>/dev/null | sort -u | wc -l)" = 200 ] && ok || bad "kept" "keys.json holds $(grep -o '"name":"k[0-9]*"' "$DISK/idx/keys.json" 2>/dev/null | sort -u | wc -l) of the 200 keys after the stop"
"$BIN" start k >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(api "$P" GET /health -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.05; done
[ "$(listed)" = 200 ] && ok || bad "kept" "$(listed) keys are listed after a restart"

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
