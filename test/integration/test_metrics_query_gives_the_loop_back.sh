#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a metrics runtime answers its other clients while a costly query is evaluated. The runtime is one
# loop: it scrapes, takes remote_write and answers every client there, and a query was evaluated on it from its first
# series to its last, so for as long as one took nobody else was answered and nothing was written.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a query of seconds holding every other request for as long: a second client's `1` and its remote_write answered
#     only once the query is, where a slice of the query at a time leaves them a few milliseconds
#   * the costly query cut short or answered wrong because it was evaluated in slices
#   * what was written while the query ran not being there after it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# A sanitized build takes several times as long for each slice's work, which this file's bound is not about.
if build_sanitized; then echo "  SKIP: the bound is a Release build's"; exit 0; fi

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate metrics_slices
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1997))
trap daemon_stop EXIT

echo "=== Integration: a metrics runtime answers beside a costly query ==="
daemon_start "$BIN"
"$BIN" create metrics m -p "$P" --receive --query-timeout 2m -s >/dev/null 2>&1 || bad "the metrics runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/-/ready")" = 200 ] && break; sleep 0.1; done

tally < <(python3 - "$P" <<'PY'
import json, struct, sys, threading, time, traceback, urllib.parse, urllib.request, http.client
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
port = int(sys.argv[1])
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:500])); sys.stdout.flush()
def varint(n):
    out = b""
    while True:
        b = n & 0x7f; n >>= 7
        if n: out += bytes([b | 0x80])
        else: return out + bytes([b])
def field(num, wt, data): return varint((num << 3) | wt) + data
def ld(num, data): return field(num, 2, varint(len(data)) + data)
def series(labels, samples):
    ts = b"".join(ld(1, ld(1, k.encode()) + ld(2, v.encode())) for k, v in labels)
    return ld(1, ts + b"".join(ld(2, field(1, 1, struct.pack("<d", v)) + field(2, 0, varint(t))) for t, v in samples))
def write(conn, req):
    # Snappy with the whole request as one literal, which every reader takes.
    body = varint(len(req)) + bytes([0xFC]) + struct.pack("<I", len(req) - 1) + req
    conn.request("POST", "/api/v1/write", body=body, headers={"Content-Type": "application/x-protobuf", "Content-Encoding": "snappy"})
    r = conn.getresponse(); r.read(); return r.status
now = int(time.time() * 1000)
c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
# 400 series of an hour at ten seconds: what a median over half an hour, asked 4000 times a series, has to sort.
N, STEPS = 400, 4000
for at in range(0, N, 50):
    req = b"".join(series([("__name__", "big"), ("i", "%04d" % i)],
                          [(now - 3600_000 + k * 10_000, float((i * 7 + k) % 100)) for k in range(360)]) for i in range(at, at + 50))
    st = write(c, req)
    if st != 204: say("the series are written", False, st)
heavy = {}
def ask_heavy():
    q = urllib.parse.urlencode({"query": "sum(quantile_over_time(0.5, big[30m]))", "start": (now - 1800_000) / 1000,
                                "end": now / 1000, "step": "%.3f" % (1800 / STEPS)})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/v1/query_range?%s" % (port, q), timeout=120) as r:
            heavy["body"] = json.loads(r.read()); heavy["status"] = r.status
    except urllib.error.HTTPError as e:
        heavy["status"] = e.code; heavy["body"] = e.read()[:300]
    heavy["took"] = time.perf_counter() - t0
th = threading.Thread(target=ask_heavy); th.start()
time.sleep(0.2)
# A second client beside it: the cheapest query there is, and one sample written, in turn.
b = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
lat_q, lat_w, wrote = [], [], 0
while th.is_alive() and len(lat_q) < 2000:
    t0 = time.perf_counter()
    b.request("GET", "/api/v1/query?query=1"); r = b.getresponse(); body = r.read()
    lat_q.append(time.perf_counter() - t0)
    if r.status != 200 or b'"1"' not in body: say("the second client's query is answered", False, (r.status, body[:100])); break
    t0 = time.perf_counter()
    st = write(b, series([("__name__", "beside"), ("n", "x")], [(now + wrote, float(wrote))]))
    lat_w.append(time.perf_counter() - t0); wrote += 1
    if st != 204: say("the second client's write is taken", False, st); break
    time.sleep(0.005)
th.join()
def p99(xs): return sorted(xs)[min(len(xs) - 1, int(len(xs) * 0.99))] * 1000 if xs else 1e9
res = heavy.get("body", {})
pts = res.get("data", {}).get("result", [{}])[0].get("values", []) if isinstance(res, dict) else []
say("the costly query is answered whole", heavy.get("status") == 200 and len(pts) == STEPS + 1, (heavy.get("status"), len(pts), str(res)[:200]))
say("and was costly enough to show anything", heavy.get("took", 0) >= 0.5 and len(lat_q) >= 20, "it took %.2f s, %d requests beside it" % (heavy.get("took", 0), len(lat_q)))
say("a second client's query beside it is answered within 50 ms at its 99th percentile", p99(lat_q) < 50,
    "p99 %.1f ms, worst %.1f ms of %d while the query took %.2f s" % (p99(lat_q), max(lat_q or [0]) * 1000, len(lat_q), heavy.get("took", 0)))
say("and so is its remote_write", p99(lat_w) < 50, "p99 %.1f ms, worst %.1f ms of %d" % (p99(lat_w), max(lat_w or [0]) * 1000, len(lat_w)))
b.request("GET", "/api/v1/query?" + urllib.parse.urlencode({"query": "count_over_time(beside[10m])", "time": (now + wrote) / 1000 + 1}))
r = b.getresponse(); got = json.loads(r.read())
vals = got.get("data", {}).get("result", [])
say("what was written beside the query is there after it", bool(vals) and int(float(vals[0]["value"][1])) == wrote, (wrote, str(got)[:200]))
print("ok the figures: the query %.2f s, beside it %d queries p99 %.1f ms and %d writes p99 %.1f ms" % (heavy.get("took", 0), len(lat_q), p99(lat_q), len(lat_w), p99(lat_w)), file=sys.stderr)
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -ge 5 ] || exit 1
