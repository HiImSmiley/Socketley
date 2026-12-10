#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a scrape target that answers "Connection: close" is dialled again for the next scrape, even when
# it keeps the socket open after the answer.
#
# What it would catch: an outbound connection kept for reuse though the answer said close. The next scrape is written
# to a socket the target no longer reads, nothing answers, and the target reads as down every second scrape.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a target that says close is dialled again ==="
daemon_isolate scrapeclose
T=$SOCKETLEY_TMPD
PT=$((SL_PORT_BASE + 2498)); PM=$((SL_PORT_BASE + 2499))
ORIGIN_PID=""
unset SOCKETLEY_CONFIG
trap '[ -n "$ORIGIN_PID" ] && kill "$ORIGIN_PID" 2>/dev/null; daemon_stop' EXIT

# Answers each request with Connection: close and a length, then holds the socket open and reads no more from it.
python3 - "$PT" "$T/origin.log" <<'PY' &
import socket, sys, threading, time
port, log = int(sys.argv[1]), sys.argv[2]
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", port)); ls.listen(64)
lock = threading.Lock(); conns = 0
def serve(c, n):
    data = b""
    c.settimeout(5)
    try:
        while b"\r\n\r\n" not in data:
            d = c.recv(4096)
            if not d: return
            data += d
        with lock:
            open(log, "a").write("REQ conn=%d\n" % n)
        body = b"close_target_ok 1\n"
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; version=0.0.4\r\n"
                  b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
        time.sleep(30)
    except Exception:
        pass
    finally:
        c.close()
while True:
    c, _ = ls.accept()
    conns += 1
    threading.Thread(target=serve, args=(c, conns), daemon=True).start()
PY
ORIGIN_PID=$!
: > "$T/origin.log"
daemon_start "$BIN"

printf 'closer http://127.0.0.1:%s/metrics every=1s\n' "$PT" > "$T/scrape"
OUT=$("$BIN" create metrics mc -p "$PM" --every 1s --scrape "$T/scrape" -s 2>&1)
[ -z "$OUT" ] && ok || bad "the metrics runtime starts" "$OUT"

for _ in $(seq 1 80); do
    [ "$(grep -c REQ "$T/origin.log" 2>/dev/null)" -ge 4 ] && break
    sleep 0.1
done
sleep 1.5
REQS=$(grep -c REQ "$T/origin.log" 2>/dev/null); REQS=${REQS:-0}
CONNS=$(sort -u "$T/origin.log" | grep -c REQ); CONNS=${CONNS:-0}
TG=$(curl -s "http://127.0.0.1:$PM/api/v1/targets")

[ "$REQS" -ge 4 ] && ok || bad "the target is scraped every second" "$REQS requests answered in 5 s"
[ "$REQS" -eq "$CONNS" ] && ok || bad "each scrape on a connection of its own" "$REQS requests on $CONNS connections"
grep -qE '"scrapePool":"closer"[^}]*"health":"up"' <<<"$TG" && ok \
    || bad "the target stays up" "$(printf '%s' "$TG" | head -c 400)"
grep -qE '"scrapePool":"closer"[^}]*"lastError":""' <<<"$TG" && ok \
    || bad "and its last scrape has no error" "$(printf '%s' "$TG" | head -c 400)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
