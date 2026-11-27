#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --rate-limit and --global-rate-limit on the HTTP runtimes, through the one overload gate.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an HTTP runtime that takes --rate-limit and serves past it: the flag shown but not in force
#   * a rate kept per connection, so a client past it opens another connection and is served again
#   * one client's burst that takes another client's share: the rate is each client address's own
#   * a refusal that is not 429, or not counted as shed_rate / shed_global_rate
#   * --global-rate-limit counted per client, or not at all
#   * an edit that does not reach a running runtime: --rate-limit 0 serves everything again at once
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate http_rate
T="$SOCKETLEY_TMPD"
PW=$((SL_PORT_BASE+2230))
PM=$((SL_PORT_BASE+2231))
trap daemon_stop EXIT

echo "=== Integration: --rate-limit and --global-rate-limit on the HTTP runtimes ==="
daemon_start "$BIN"
mkdir -p "$T/site"; echo hi > "$T/site/a.txt"
"$BIN" create web w -p "$PW" --bind 127.0.0.1 --root "$T/site" --rate-limit 5 -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PW" || bad "the web runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }

# `n` requests from source address `src`, each on a connection of its own; the status codes counted.
burst() {
    python3 - "$1" "$2" "$3" <<'PY'
import socket, sys
port, src, n = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
codes = {}
for _ in range(n):
    s = socket.create_connection(("127.0.0.1", port), 5, source_address=(src, 0))
    s.sendall(b"GET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        data += b
    s.close()
    code = data.split(b" ", 2)[1].decode() if data.startswith(b"HTTP/") else "none"
    codes[code] = codes.get(code, 0) + 1
print(" ".join("%s=%d" % kv for kv in sorted(codes.items())))
PY
}

r=$(burst "$PW" 127.0.0.1 20)
ok_n=$(grep -oP '200=\K[0-9]+' <<<"$r"); lim_n=$(grep -oP '429=\K[0-9]+' <<<"$r")
[ "${ok_n:-0}" -ge 4 ] && [ "${ok_n:-0}" -le 7 ] && ok "a client past --rate-limit 5 is served about five ($r)" \
    || bad "a client past --rate-limit 5 is served about five" "$r"
[ "${lim_n:-0}" -ge 13 ] && ok "and the rest are answered 429, each on a new connection" || bad "and the rest are answered 429" "$r"
r2=$(burst "$PW" 127.0.0.2 3)
check "another client address keeps its own share" "$r2" "200=3"
shed=$(stat_of w shed_rate)
[ "${shed:-0}" -ge 13 ] && ok "the refusals are shed_rate ($shed)" || bad "the refusals are shed_rate" "${shed:-none}"

"$BIN" edit w --rate-limit 0 >/dev/null 2>&1
check "an edit to --rate-limit 0 serves everything at once" "$(burst "$PW" 127.0.0.1 10)" "200=10"

# ─── the global rate, on another HTTP runtime ───────────────────────────────
"$BIN" create metrics m -p "$PM" --bind 127.0.0.1 --every 1s --global-rate-limit 4 -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PM" || bad "the metrics runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"
python3 - "$PM" > "$T/global" <<'PY'
import socket, sys
port = int(sys.argv[1])
codes = {}
for i in range(16):
    src = "127.0.0.%d" % (1 + i % 4)
    s = socket.create_connection(("127.0.0.1", port), 5, source_address=(src, 0))
    s.sendall(b"GET /api/v1/status/buildinfo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        data += b
    s.close()
    code = data.split(b" ", 2)[1].decode() if data.startswith(b"HTTP/") else "none"
    codes[code] = codes.get(code, 0) + 1
print(" ".join("%s=%d" % kv for kv in sorted(codes.items())))
PY
g=$(cat "$T/global")
lim_g=$(grep -oP '429=\K[0-9]+' <<<"$g")
[ "${lim_g:-0}" -ge 9 ] && ok "--global-rate-limit 4 holds four clients together to about four ($g)" \
    || bad "--global-rate-limit 4 holds four clients together to about four" "$g"
gs=$(stat_of m shed_global_rate)
[ "${gs:-0}" -ge 9 ] && ok "counted as shed_global_rate ($gs)" || bad "counted as shed_global_rate" "${gs:-none}"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ]
