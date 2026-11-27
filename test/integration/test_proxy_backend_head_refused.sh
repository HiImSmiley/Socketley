#!/usr/bin/env bash
# suite: isolated -- a daemon, socket and port window of its own, so it runs beside the others
# Integration test: a backend's answer that no two readers frame alike is refused, not relayed.
#
# ─── THE DEFECT (core audit 3c, P2 and P4) ──────────────────────────────────
#
# The response scan marked a head with a length beside a transfer coding, two lengths, `Content-Length: +5`, a folded
# or non-token field or an unreadable status as "unknown" and the proxy relayed it byte for byte: the client -- or a
# cache in front of the proxy -- framed it by a rule of its own, and the connection stayed up with its next request
# never answered.  A chunk framing that broke mid-body was relayed the same way and the pair waited on the backend.
# Measured on dev 23a6a24fb: each of the six heads below reached the client as sent.  And CONNECT, which HTTP/2
# refuses, was passed to the backend over HTTP/1.1, whose 2xx has no body for the client and one for the proxy.
#
# ─── WHAT IS ASSERTED ───────────────────────────────────────────────────────
#
#   A  each malformed head            -> 502, none of the backend's bytes, and the proxy closes
#   B  a chunk framing broken mid-body -> the pair ends at once, the broken chunk not relayed
#   C  trailers, 103, a 20 KiB head    -> relayed as before (controls)
#   D  CONNECT                         -> 405, never reaches the backend
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_create.sh"

daemon_isolate headrefused
PASS=0; FAIL=0; TOTAL=0
T=$SOCKETLEY_TMPD
BE=$((SL_PORT_BASE+1964)); PX=$((SL_PORT_BASE+1965))
BEPID=""
cleanup() { [ -n "$BEPID" ] && kill "$BEPID" 2>/dev/null; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: a malformed backend answer is refused ==="

python3 "$(dirname "$0")/lib_backend_misbehaves.py" "$BE" "$T/be.log" >"$T/backend.out" 2>&1 &
BEPID=$!

daemon_start "$BIN"
create_ok "proxy created" "$BIN" create proxy hpx -p "$PX" --backend "127.0.0.1:$BE" --protocol http \
    --circuit-threshold 1000 -s
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$PX) 2>/dev/null && break; sleep 0.1; done

python3 - "$PX" "$T/be.log" <<'PYEOF'
import socket, sys, time
port, log = int(sys.argv[1]), sys.argv[2]
P = F = 0
def check(name, cond, got):
    global P, F
    if cond:
        P += 1; print("  PASS: " + name)
    else:
        F += 1; print("  FAIL [%s]: got %r" % (name, got))
def talk(reqs, wait=2.0, gap=0.3):
    s = socket.create_connection(("127.0.0.1", port)); s.settimeout(wait)
    got = b""; closed = False
    for r in reqs:
        try: s.sendall(r)
        except OSError: break
        time.sleep(gap)
    try:
        while True:
            d = s.recv(65536)
            if not d:
                closed = True; break
            got += d
    except socket.timeout:
        pass
    except OSError:
        closed = True
    s.close()
    return got, closed
def G(p, m="GET"): return ("%s /hpx%s HTTP/1.1\r\nHost: x\r\n\r\n" % (m, p)).encode()

for p in ["/te-cl", "/cl-cl", "/cl-plus", "/fold", "/pseudo", "/status-99"]:
    got, closed = talk([G(p), G("/next")])
    check("A: %s is answered 502" % p, got.startswith(b"HTTP/1.1 502"), got[:80])
    check("A: %s: none of the backend's answer is relayed, and the proxy closes" % p,
          b"hello" not in got and b"ok /next" not in got and closed, (got[:160], closed))

t0 = time.time()
got, closed = talk([G("/chunk-bad")], wait=4.0)
check("B: a chunk framing that breaks ends the pair at once", closed and time.time() - t0 < 3.0,
      (closed, round(time.time() - t0, 1)))
check("B: the broken chunk is not relayed", b"ZZ" not in got, got[:160])

got, closed = talk([G("/trailers"), G("/next")])
check("C: a chunked answer with trailers passes and the connection is kept",
      b"X-T: v\r\n\r\n" in got and b"ok /next" in got, got[:200])
got, closed = talk([G("/early-hints"), G("/next")])
check("C: a 103 and its final answer pass", b"103 Early Hints" in got and b"hinted" in got and b"ok /next" in got,
      got[:200])
got, closed = talk([G("/long-head")])
check("C: a head longer than the scan keeps is relayed as it was", got.startswith(b"HTTP/1.1 200") and
      got.endswith(b"long\n"), (got[:40], got[-20:]))

got, closed = talk([b"CONNECT /hpx/tunnel HTTP/1.1\r\nHost: x\r\n\r\n"])
check("D: CONNECT is answered 405", got.startswith(b"HTTP/1.1 405"), got[:80])
check("D: CONNECT never reaches the backend", "CONNECT" not in open(log).read(), open(log).read()[-200:])

print("Results: %d passed, %d failed" % (P, F))
sys.exit(1 if F else 0)
PYEOF
