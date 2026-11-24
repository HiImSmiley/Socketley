#!/usr/bin/env bash
# Integration test: daemon.resolver set, not set and its runtime stopped -- where a runtime's lookups go, and the
# runtime named in the resolver's query log.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   set          with daemon.resolver = "rs", a server runtime's socketley.http() finds a name of the lab through rs's
#                mailbox, and rs's query log gives the runtime that asked: client=runtime:<name>, not client=unix
#                (a worker that never named itself to dns_client was logged as unix)
#   stopped      rs stopped, the next runtime's lookup of a name rs never saw goes to resolv.conf's server and is
#                answered there; rs's log does not have it
#   not set      a daemon with no daemon.resolver: a runtime's lookup goes to resolv.conf, and rs, running beside it,
#                is not asked
#
# Mail's DANE through the mailbox (the AD bit carried across it) is held down by test_resolver_daemon.sh.
#
# resolv.conf names the lab's server of example.lab (127.0.0.42) throughout, so a lookup that does not go to the
# mailbox is still answered and the two ways are told apart by rs's log alone. Nothing goes to the internet.

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: daemon.resolver set, not set, stopped ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
ip addr add 127.0.0.4/32 dev lo 2>/dev/null

daemon_isolate resolver_daemon_resolver
T="$SOCKETLEY_TMPD"
HP=2537
RS="rs fetchset fetchstop fetchnone"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# Three names of the lab, one for each case, all at the origin below.
export LAB_EXAMPLE_EXTRA="viaset IN A 127.0.0.4
viastop IN A 127.0.0.4
vianone IN A 127.0.0.4"
printf 'nameserver 127.0.0.42\noptions timeout:1 attempts:2\n' > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"

python3 -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "6"); self.end_headers(); self.wfile.write(b"ORIGIN")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.4", int(sys.argv[1])), H).serve_forever()' "$HP" >/dev/null 2>&1 &
PIDS+=($!)

# A server runtime whose on_start fetches http://<name>.example.lab/; what it got is in the daemon's log.
fetch() {   # <runtime> <port> <name>
    cat > "$T/$1.lua" <<EOF
function on_start()
    local r = socketley.http({ url = "http://$3.example.lab:$HP/", timeout_ms = 5000 })
    socketley.log("FETCH $1 ok=" .. tostring(r.ok) .. " body=" .. tostring(r.body))
end
EOF
    "$BIN" create server "$1" -p "$2" --lua "$T/$1.lua" -s >/dev/null 2>&1
    for _ in $(seq 1 100); do grep -q "FETCH $1 ok=" "$SOCKETLEY_DLOG" 2>/dev/null && break; sleep 0.1; done
    grep -oE "FETCH $1 ok=.*" "$SOCKETLEY_DLOG" 2>/dev/null | tail -1
}
rs_log() { sleep 1.5; cat $(find "$HOME" -path '*rs.resolver/queries-0/*' -name '*.log' 2>/dev/null) 2>/dev/null | tr -d '\0'; }

# ── set ─────────────────────────────────────────────────────────────────────
printf 'daemon = { resolver = "rs" }\n' > "$T/daemon.lua"
export SOCKETLEY_CONFIG="$T/daemon.lua"
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
ready_tcp 127.0.0.4 "$HP" || bad "the origin listens" "-"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }

has "set: a runtime's lookup is answered" "$(fetch fetchset 2540 viaset)" "ok=true body=ORIGIN"
log=$(rs_log)
expect "and rs's log has it, naming the runtime that asked" \
    "$(grep -a -c "client=runtime:fetchset proto=unix q=viaset.example.lab. t=1" <<<"$log")" 1
expect "not as unix" "$(grep -a -c "client=unix proto=unix q=viaset.example.lab." <<<"$log")" 0

# ── stopped ─────────────────────────────────────────────────────────────────
# A lookup reads its mailbox's place again at most once a second (dns_client::refresh).
"$BIN" stop rs >/dev/null 2>&1
sleep 1.5
has "stopped: the next runtime's lookup is answered by resolv.conf's server" "$(fetch fetchstop 2541 viastop)" \
    "ok=true body=ORIGIN"
expect "and rs's log does not have it" "$(rs_log | grep -a -c "q=viastop.example.lab.")" 0


# ── not set ─────────────────────────────────────────────────────────────────
for r in rs fetchset fetchstop; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done
for r in $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done
daemon_stop
# A daemon of its own, in a directory of its own (daemon_stop took the first one's), with no daemon.resolver.
daemon_isolate resolver_daemon_resolver_unset
T="$SOCKETLEY_TMPD"
printf 'nameserver 127.0.0.42\noptions timeout:1 attempts:2\n' > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
printf '\n' > "$T/daemon.lua"
export SOCKETLEY_CONFIG="$T/daemon.lua"
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up again"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound again"; exit 2; }
has "not set: a runtime's lookup is answered by resolv.conf's server" "$(fetch fetchnone 2542 vianone)" \
    "ok=true body=ORIGIN"
expect "and rs, beside it, is not asked" "$(rs_log | grep -a -c "q=vianone.example.lab.")" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
