#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: multipart uploads left open cost the storage runtime no descriptor each.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   open      with an open-file limit of 1024, 2,000 uploads begun are all begun, and a part each of a few of them,
#             a PUT and a GET after are answered; each upload held its directory open until it ended, so a client
#             could begin uploads until the worker had no descriptor left and every request was a 500
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate stgmpuopen
P1=$((SL_PORT_BASE+1597))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
cleanup() { "$BIN" stop mpo >/dev/null 2>&1; "$BIN" remove mpo >/dev/null 2>&1; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: open multipart uploads and the descriptors ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
# The daemon and its workers under 1024 descriptors, the hard limit too, so nothing raises it.
ulimit -Sn 1024 2>/dev/null; ulimit -Hn 1024 2>/dev/null
[ "$(ulimit -n)" = 1024 ] || { echo "  SKIP: the open-file limit cannot be set to 1024"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_start "$BIN"
"$BIN" create storage mpo -p "$P1" --dir "$SOCKETLEY_TMPD/objects" --anonymous --fsync never -s >/dev/null 2>&1 ||
    { echo "  FATAL: the runtime was not created"; exit 2; }
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P1/" && break; sleep 0.1; done

out=$(python3 - "$P1" <<'PY'
import http.client, sys, threading
port = int(sys.argv[1])
def req(c, m, p, b=b""):
    c.request(m, p, body=b, headers={"Content-Length": str(len(b))})
    r = c.getresponse()
    return r.status, r.read()
c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
print("bucket", req(c, "PUT", "/mpo")[0])
ids, bad, lock = [], [], threading.Lock()
def worker(k):
    cc = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    for i in range(k, 2000, 8):
        st, body = req(cc, "POST", "/mpo/u/%05d?uploads" % i)
        with lock:
            if st == 200:
                ids.append((i, body.split(b"<UploadId>")[1].split(b"</UploadId>")[0].decode()))
            else:
                bad.append(st)
ts = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
for t in ts: t.start()
for t in ts: t.join()
print("begun", len(ids), "refused", len(bad))
parts = sum(req(c, "PUT", "/mpo/u/%05d?partNumber=1&uploadId=%s" % (i, u), b"p" * 1024)[0] == 200 for i, u in ids[:20])
print("parts", parts)
print("put", req(c, "PUT", "/mpo/after", b"after")[0])
st, body = req(c, "GET", "/mpo/after")
print("get", st, body.decode())
PY
)
expect "the bucket is made" "$(sed -n 's/^bucket //p' <<<"$out")" "200"
expect "2000 uploads begun under a limit of 1024 descriptors" "$(sed -n 's/^begun //p' <<<"$out")" "2000 refused 0"
expect "a part each of twenty of them taken" "$(sed -n 's/^parts //p' <<<"$out")" "20"
expect "a PUT after them answered" "$(sed -n 's/^put //p' <<<"$out")" "200"
expect "and read back" "$(sed -n 's/^get //p' <<<"$out")" "200 after"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
