#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a proxy's backend given by name is asked of the loop's resolver, and its first answer waited for
# before the proxy serves.
#
# What it would catch: a getaddrinfo at setup, which asked the system's resolver and not the one the runtime's other
# lookups ask (SOCKETLEY_RESOLV_CONF here, daemon.resolver's mailbox in use), found nothing, and left the name to the
# idle sweep: the first requests after the start were answered 502 or 503. And the same lookup run from an entrance's
# routes while the proxy served held the loop for the resolver's whole timeout.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a proxy's backend name answered before it serves ==="
daemon_isolate pxname
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1955)); B=$((P + 1)); NS=$((P + 2))
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop' EXIT

# be.test is known to this nameserver alone, and it takes 300 ms to say so.
python3 "$HERE/lib_fake_dns.py" "$NS" 300 normal be.test=127.0.0.1 >/dev/null 2>&1 &
PIDS+=($!)
python3 -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "7"); self.end_headers(); self.wfile.write(b"BACKEND")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()' "$B" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.1 "$B" || bad "the backend listens" "-"
for _ in $(seq 1 100); do ss -Hlun "sport = :$NS" | grep -q . && break; sleep 0.05; done
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
unset SOCKETLEY_CONFIG
daemon_start "$BIN"

"$BIN" create proxy px -p "$P" --backend "be.test:$B" -s >/dev/null 2>&1 || bad "a proxy is made" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$P" || bad "the proxy listens" "$(tail -3 "$SOCKETLEY_DLOG")"
expect "the first request after the start reaches the backend by its name" \
    "$(curl -s -m 5 "http://127.0.0.1:$P/px/")" "BACKEND"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
