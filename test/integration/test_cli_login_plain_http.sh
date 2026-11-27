#!/usr/bin/env bash
# suite: isolated -- its own home and port window; no daemon is asked
# Integration test: `socketley login` sends no sign-in over plain http to another machine.
#
# An idp address is taken with https:// when none is said, and http:// was taken as said: for any host, and for the
# token and device endpoints the provider's own discovery document names. The device code, the access token and the
# refresh token then went over the network in the clear. `mesh join` already refused that; now `login` (and what
# signs in through it: ssh, mesh login) reaches a provider over http:// only on this machine.
#
#   elsewhere   `login http://192.0.2.1:9` is refused at once, saying why, and connects nowhere
#   endpoints   a provider on this machine whose discovery names a token endpoint on another machine over http is
#               refused before the device request is sent
#   here        a provider wholly on 127.0.0.1 over http is asked for its device code, as before
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: login and plain http ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
daemon_isolate login_plain
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1972)); P2=$((SL_PORT_BASE + 1973))
PIDS=""
trap 'kill $PIDS 2>/dev/null; daemon_stop' EXIT

# A provider that answers discovery with the token endpoint it is told, and notes every request it gets.
provider() {   # port token_endpoint log
    python3 - "$1" "$2" "$3" <<'PY' &
import http.server, json, sys
port, token, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
me = "http://127.0.0.1:%d" % port
class H(http.server.BaseHTTPRequestHandler):
    def answer(self, status, doc):
        body = json.dumps(doc).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        open(log, "a").write("GET %s\n" % self.path)
        self.answer(200, {"issuer": me, "token_endpoint": token, "device_authorization_endpoint": me + "/device"})
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        open(log, "a").write("POST %s\n" % self.path)
        self.answer(400, {"error": "invalid_client"})
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
    PIDS="$PIDS $!"
}
: > "$T/log1"; : > "$T/log2"
provider "$P1" "http://198.51.100.9/token" "$T/log1"
provider "$P2" "http://127.0.0.1:$P2/token" "$T/log2"
for p in $P1 $P2; do for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$p/x" && break; sleep 0.1; done; done
: > "$T/log1"; : > "$T/log2"

t0=$(date +%s)
out=$(timeout 60 "$BIN" login "http://192.0.2.1:9" 2>&1); rc=$?
took=$(( $(date +%s) - t0 ))
case "$out" in *"plain http on another machine"*) [ "$rc" -ne 0 ] && [ "$took" -lt 3 ] && ok "http:// to another machine is refused at once, saying why" || bad "http:// to another machine is refused at once, saying why" "rc $rc after $took s" ;;
    *) bad "http:// to another machine is refused at once, saying why" "rc $rc after $took s: $out" ;; esac

out=$(timeout 60 "$BIN" login "http://127.0.0.1:$P1" 2>&1); rc=$?
case "$out" in *"http://198.51.100.9/token is plain http on another machine"*) ok "a token endpoint on another machine over http is refused" ;; *) bad "a token endpoint on another machine over http is refused" "rc $rc: $out" ;; esac
if grep -q '^POST' "$T/log1"; then bad "and no device request is sent before that" "$(tr '\n' ' ' < "$T/log1")"; else ok "and no device request is sent before that"; fi

out=$(timeout 60 "$BIN" login "http://127.0.0.1:$P2" 2>&1); rc=$?
if grep -q '^POST /device' "$T/log2"; then ok "a provider wholly on this machine is asked for its device code over http"; else bad "a provider wholly on this machine is asked for its device code over http" "rc $rc: $out; $(tr '\n' ' ' < "$T/log2")"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
