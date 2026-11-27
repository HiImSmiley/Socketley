#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a sync runtime gives up on a storage whose listing names objects without end. It keeps every
# listed object until it has decided what to bring, and took page after page for as long as the storage said there
# was another, so a storage that always had one more filled the worker.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the listing followed past its bound, page after page for as long as the storage gives a new token
#   * the runtime saying nothing of why it brings nothing
#   * a file brought from a listing that was given up on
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

daemon_isolate sync_endless
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1996))
trap 'kill "$FAKE" 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: a sync gives up on a listing without end ==="
# A storage that answers every listing with a thousand objects and the token of another page, and counts its pages.
python3 - "$P" "$T/pages" >/dev/null 2>&1 <<'PY' &
import http.server, sys
port, counted = int(sys.argv[1]), sys.argv[2]
pages = 0
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        global pages
        body = b""
        if "list-type=2" in self.path:
            pages += 1
            open(counted, "w").write(str(pages))
            keys = "".join("<Contents><Key>f%09d.bin</Key><ETag>&quot;%032x&quot;</ETag><Size>5</Size></Contents>"
                           % (pages * 1000 + i, pages * 1000 + i) for i in range(1000))
            body = ("<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>true</IsTruncated>"
                    "<NextContinuationToken>t%d</NextContinuationToken>%s</ListBucketResult>" % (pages, keys)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_HEAD = do_PUT = do_POST = do_DELETE = do_GET
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
FAKE=$!
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$P/" && break; sleep 0.1; done

# The bound is four million objects; five thousand here, so the test is five pages and not four thousand.
export SOCKETLEY_SYNC_MAX_LISTED=5000
daemon_start "$BIN"
mkdir -p "$T/in"
printf 'access_key = AKIASYNCENDLESS00000\nsecret_key = syncendlesssecretsyncendless0000\n' > "$T/creds"; chmod 600 "$T/creds"
"$BIN" create sync down --dir "$T/in" --storage "http://127.0.0.1:$P/media" --credentials "$T/creds" --mode in --every 60s -s \
    >/dev/null 2>&1 || bad "the sync runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
said() { grep -c "lists more than 5000 objects" "$SOCKETLEY_DLOG" 2>/dev/null; }
for _ in $(seq 1 100); do [ "$(said)" -ge 1 ] && break; sleep 0.1; done
[ "$(said)" -ge 1 ] && ok || bad "the runtime says the listing is more than a sync follows" "$(tail -2 "$SOCKETLEY_DLOG")"
first=$(cat "$T/pages" 2>/dev/null || echo 0)
sleep 2
later=$(cat "$T/pages" 2>/dev/null || echo 0)
# Six pages pass five thousand objects; a retry may have asked again, a listing followed on asks for hundreds.
[ "$first" -ge 5 ] && [ "$later" -le 30 ] && ok || bad "the listing is given up after the pages its bound holds" "$first pages, then $later"
[ -z "$(ls -A "$T/in" 2>/dev/null | grep -v '^\.socketley')" ] && ok || bad "nothing is brought from it" "$(ls -A "$T/in" | head -3)"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 3 ] || exit 1
