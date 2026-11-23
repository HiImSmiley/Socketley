#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# --notify-targets on a stream: its own events (stream.topic.created, .grown, .deleted, stream.storage.full, .freed)
# POSTed to a webhook this test serves and published to another stream's topic, each once, in order, and none sent
# again after a restart.
#
# What each part would catch:
#   * an event missing, sent twice, or with a field other than the plan's (event, stream, time, topic, partitions...)
#   * storage.full sent on every refused produce instead of once, or freed never sent
#   * a stream:// target not receiving the events as records
#   * a restart sending again what the outbox had already delivered
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's --notify-targets ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamnotify
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1870))
PO=$((SL_PORT_BASE + 1875))
HOOK=$((SL_PORT_BASE + 1879))
SINK_PID=""
trap '[ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null; daemon_stop' EXIT

# The webhook: every POST body a line of $T/hook.log.
python3 - "$HOOK" "$T/hook.log" <<'PY' &
import http.server, sys
port, path = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        with open(path, "ab") as f:
            f.write(body.replace(b"\n", b" ") + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
SINK_PID=$!
for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$HOOK " && break; sleep 0.1; done
: > "$T/hook.log"
daemon_start "$BIN"

"$BIN" create stream other -p "$PO" --anonymous --dir "$T/o" -s >/dev/null 2>&1 || bad "the other stream is made" ""
"$BIN" other topic create events >/dev/null 2>&1
cat > "$T/targets" <<EOF
hook http://127.0.0.1:$HOOK/x
log  stream://other/events
EOF
"$BIN" create stream s -p "$P" --anonymous --max-bytes 1M --notify-targets "$T/targets" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --notify-targets is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

"$BIN" s topic create a --partitions 2 >/dev/null 2>&1
"$BIN" s topic alter a --partitions 3 >/dev/null 2>&1
"$BIN" s topic delete a >/dev/null 2>&1
"$BIN" s topic create big >/dev/null 2>&1
# 1.5 MB into a stream of 1 MB: the produces past it are refused, and the event comes once.
blob=$(head -c 30000 /dev/zero | tr '\0' x)
for i in $(seq 1 50); do "$BIN" s produce big "$blob" >/dev/null 2>&1; done
# Deleting the topic frees the bytes.
"$BIN" s topic delete big >/dev/null 2>&1

events() { python3 -c '
import json, sys
for l in open(sys.argv[1]):
    l = l.strip()
    if l: print(json.loads(l)["event"])' "$T/hook.log" 2>/dev/null; }
want=$(printf 'stream.topic.created\nstream.topic.grown\nstream.topic.deleted\nstream.topic.created\nstream.storage.full\nstream.topic.deleted\nstream.storage.freed')
for _ in $(seq 1 150); do [ "$(events | grep -v '^stream.topic.created$' | wc -l)" -ge 5 ] && [ "$(events | tail -1)" = stream.storage.freed ] && break; sleep 0.1; done
sleep 1
got=$(events)
[ "$got" = "$want" ] && ok || bad "the webhook gets each event once, in order" "$(diff <(echo "$want") <(echo "$got"))"

python3 - "$T/hook.log" <<'PY' && ok || bad "each event carries event, stream, time and its own fields" "$(cat "$T/hook.log")"
import json, sys, time
ev = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
for e in ev:
    assert e["stream"] == "s" and abs(e["time"] / 1000 - time.time()) < 300, e
c, g, d = ev[0], ev[1], ev[2]
assert c["event"] == "stream.topic.created" and c["topic"] == "a" and c["partitions"] == 2, c
assert g["event"] == "stream.topic.grown" and g["topic"] == "a" and g["partitions"] == 3 and g["before"] == 2, g
assert d["event"] == "stream.topic.deleted" and d["topic"] == "a", d
full = [e for e in ev if e["event"] == "stream.storage.full"][0]
assert full["max_bytes"] == 1 << 20 and full["bytes"] >= 0 and "shard" in full, full
PY

# The stream:// target: the same events as records of other's topic, in the same order.
recs=$("$BIN" other consume events --from earliest 2>/dev/null | python3 -c '
import json, sys
for l in sys.stdin:
    l = l.strip()
    if l: print(json.loads(l)["event"])' 2>&1)
[ "$recs" = "$want" ] && ok || bad "a stream:// target gets them as records" "$(diff <(echo "$want") <(echo "$recs"))"

# A restart sends nothing it had sent.
n=$(wc -l < "$T/hook.log")
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
sleep 3
[ "$(wc -l < "$T/hook.log")" = "$n" ] && ok || bad "a restart sends nothing again" "$(tail -n +$((n + 1)) "$T/hook.log")"
"$BIN" s topic create after >/dev/null 2>&1
for _ in $(seq 1 50); do [ "$(wc -l < "$T/hook.log")" -gt "$n" ] && break; sleep 0.1; done
[ "$(events | tail -1)" = stream.topic.created ] && [ "$(wc -l < "$T/hook.log")" = $((n + 1)) ] && ok \
    || bad "and sends what comes after once" "$(tail -n +$((n + 1)) "$T/hook.log")"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
